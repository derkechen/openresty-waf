package anubis

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"om/pkg/db"
	"om/pkg/util"

	log "github.com/sirupsen/logrus"
)

// 进程监督状态。全部受 mu 保护;watchExit goroutine 只做 Wait 与关闭通道,
// 不回调进本包其它函数,避免与 Ensure 形成死锁。
var (
	mu          sync.Mutex
	cmd         *exec.Cmd
	done        chan struct{} // 进程退出时关闭
	lastDesired string        // 当前运行进程对应的期望态指纹;"" 表示不应运行
	lastErr     string
	failCount   int
	holdUntil   time.Time // 连续失败后的退避闸门
	cachedBin   string
	cachedVer   string
	verTakenAt  time.Time
)

// StatusInfo 是后台展示的人机验证运行态。字段与 Settings 页状态条一一对应。
type StatusInfo struct {
	Installed      bool   `json:"installed"`
	Enabled        bool   `json:"enabled"`
	Managed        string `json:"managed"`
	Running        bool   `json:"running"`
	Pid            int    `json:"pid"`
	Version        string `json:"version"`
	Bind           string `json:"bind"`
	ProtectedHosts int64  `json:"protected_hosts"`
	// State: off(未启用/不应运行) | running | error(启动失败) | external(外部实例)
	State     string `json:"state"`
	LastError string `json:"last_error"`
	LogTail   string `json:"log_tail"`
	Desired   string `json:"desired"`
}

// logRing 是进程 stderr 的有界环形缓冲(仅保留尾部),供状态页排障。
// 64KB 足够看清一次启动失败的原因,又不会让长期运行的进程吃满内存。
type logRing struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

const logRingCap = 64 * 1024

func (r *logRing) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf.Write(p)
	if r.buf.Len() > logRingCap {
		r.buf.Next(r.buf.Len() - logRingCap)
	}
	return len(p), nil
}

func (r *logRing) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

func (r *logRing) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf.Reset()
}

var stderrRing = &logRing{}

// PolicyPath 是同步器渲染出的策略文件绝对路径,也是进程启动参数的一部分。
func PolicyPath() string { return filepath.Join(util.AnubisDir, "policy.yaml") }

// Ensure 让 Anubis 进程处于期望态。由 waf 同步器在文件落盘后调用,
// 也被 cron 每分钟兜底调用;内部按 args+policy 指纹幂等,零变化时零重启。
func Ensure() error { return ensure(false) }

// EnsureForce 忽略指纹强制重启一次,对应后台「重启」运维按钮。
func EnsureForce() error { return ensure(true) }

func ensure(force bool) error {
	mu.Lock()
	defer mu.Unlock()

	acfg := db.AnubisConfig{}
	if err := acfg.Get(); err != nil {
		log.Warnf("anubis ensure: config get: %v", err)
	}

	args, reason, shouldRun := desiredArgs(acfg)
	if !shouldRun {
		lastDesired = ""
		if cmd != nil && running() {
			stopLocked()
			log.Infof("anubis: 停止托管进程(%s)", reason)
		}
		lastErr = ""
		failCount = 0
		return nil
	}

	if err := EnsureKey(acfg.KeyPath); err != nil {
		lastErr = err.Error()
		return fmt.Errorf("anubis key: %w", err)
	}

	policyBytes, perr := os.ReadFile(PolicyPath())
	if perr != nil {
		// 策略文件缺失:同步器还没跑过。不视为致命,下个周期再试。
		lastErr = perr.Error()
		return fmt.Errorf("anubis policy not ready: %w", perr)
	}

	// 指纹必须含 args + 策略字节 + 密钥指纹:三者任一变了都必须重启(Anubis 无热加载)。
	// 注意不要拿「仅 args」的指纹与 lastDesired 比 —— 那两者永不相等,会导致每次调用都重启。
	fp := fingerprintWith(args, policyBytes, acfg.KeyPath)
	if !force && fp == lastDesired && running() {
		return nil // 幂等早退:期望态未变且进程存活
	}
	if !force && fp == lastDesired && !running() && time.Now().Before(holdUntil) {
		return fmt.Errorf("anubis: 退避中,%s 后重试;最近错误: %s",
			time.Until(holdUntil).Truncate(time.Second), lastErr)
	}

	log.Infof("anubis: 启动/重启进程(force=%v) %s", force, strings.Join(args[1:], " "))
	stderrRing.Reset()
	stopLocked()
	if err := startLocked(args); err != nil {
		lastErr = err.Error()
		failCount++
		holdUntil = time.Now().Add(backoff(failCount))
		return err
	}

	// keep-last-good:Anubis 在策略非法时是 log.Fatalf 直接退出,而不是返回错误码,
	// 唯一可观测信号就是「刚启动就秒退」。此时回滚上一份可用策略并重启,
	// 让站点继续按旧规则受保护,同时把错误抛给上层落进 WafSyncState.Error。
	if exitedWithin(1500 * time.Millisecond) {
		last := PolicyPath() + ".lastgood"
		if _, err := os.Stat(last); err == nil {
			log.Warnf("anubis: 新策略下进程 1.5s 内退出,回滚 last-good 重试")
			if data, rerr := os.ReadFile(last); rerr == nil {
				_ = os.WriteFile(PolicyPath(), data, 0o644)
			}
		}
		stopLocked()
		if err := startLocked(args); err != nil {
			lastErr = err.Error()
			failCount++
			holdUntil = time.Now().Add(backoff(failCount))
			return err
		}
		lastErr = "策略文件疑似非法,已回滚 last-good 后重启"
		failCount++
		holdUntil = time.Now().Add(backoff(failCount))
		return errors.New(lastErr)
	}

	lastDesired = fp
	lastErr = ""
	failCount = 0
	holdUntil = time.Time{}
	return nil
}

// defaultBinaryHint 与 db.AnubisConfig.applyDefaults 保持一致,仅在配置读取失败时兜底。
const defaultBinaryHint = "/opt/om/bin/anubis"

// desiredArgs 依据全局配置推导启动参数。返回 (args, 不启动的原因, 是否应启动)。
//
// 只有「托管模式 + 已启用 + 至少一个站点开了人机验证 + 二进制存在」四者齐备才启动。
// 用「至少一条非 off 的策略」而不是「至少一条绑定」来判定,是为了在观察模式上线前
// 也先把进程拉起来,让 observe 能真的产生事件。
func desiredArgs(acfg db.AnubisConfig) ([]string, string, bool) {
	bin := strings.TrimSpace(acfg.Binary)
	if bin == "" {
		bin = defaultBinaryHint
	}
	if !acfg.Enabled {
		return nil, "全局未启用", false
	}
	switch strings.ToLower(strings.TrimSpace(acfg.Managed)) {
	case "external":
		// 外部实例:OM 只渲染 upstream 地址,不代管进程。
		return nil, "外部实例(不由 OM 托管)", false
	case "", "managed":
	default:
		return nil, "托管形态为 " + acfg.Managed, false
	}
	if n, err := protectedSiteCount(); err == nil && n == 0 {
		return nil, "没有站点启用人机验证", false
	}
	if _, err := os.Stat(bin); err != nil {
		return nil, "二进制不存在: " + bin, false
	}

	policy := PolicyPath()
	args := []string{
		bin,
		// --target= 置空即进入 subrequest 认证模式(Anubis 只发挑战,不做反代)。
		"--target=",
		"--bind=" + acfg.Bind,
		"--policy-fname=" + policy,
		"--difficulty=" + fmt.Sprintf("%d", acfg.DefaultDifficulty),
		"--ed25519-private-key-hex-file=" + acfg.KeyPath,
		"--cookie-expiration-time=" + acfg.CookieExpiration,
		"--cookie-secure=" + fmt.Sprintf("%t", acfg.CookieSecure),
		"--cookie-same-site=" + acfg.CookieSameSite,
		"--cookie-http-only=" + fmt.Sprintf("%t", acfg.CookieHttpOnly),
		"--cookie-dynamic-domain=true",
		"--slog-level=" + acfg.LogLevel,
	}
	if mb := strings.TrimSpace(acfg.MetricsBind); mb != "" {
		args = append(args, "--metrics-bind="+mb)
	}
	return args, "", true
}

// protectedSiteCount 统计当前启用了人机验证的站点数(去重)。
func protectedSiteCount() (int64, error) {
	if db.Db == nil {
		return 0, errors.New("db not ready")
	}
	var n int64
	err := db.Db.Table("waf_site_bindings").
		Joins("JOIN waf_policies ON waf_policies.id = waf_site_bindings.policy_id").
		Where("waf_site_bindings.enabled = ? AND waf_policies.enabled = ?", true, true).
		Where("waf_policies.challenge_mode IN ?", []string{"observe", "enforce"}).
		Distinct("waf_site_bindings.site_id").Count(&n).Error
	return n, err
}

func fingerprintWith(args []string, policy []byte, keyPath string) string {
	h := sha256.New()
	h.Write([]byte(strings.Join(args, "\x00")))
	h.Write([]byte{0})
	h.Write(policy)
	h.Write([]byte{0})
	h.Write([]byte(KeyFingerprint(keyPath)))
	return hex.EncodeToString(h.Sum(nil))
}

func startLocked(args []string) error {
	if len(args) == 0 {
		return errors.New("anubis: empty args")
	}
	c := exec.Command(args[0], args[1:]...)
	c.Stderr = stderrRing
	c.Stdout = io.Discard // Anubis 的 slog 走 stderr,stdout 无需采集
	if err := c.Start(); err != nil {
		return fmt.Errorf("start anubis: %w", err)
	}
	cmd = c
	done = make(chan struct{})
	go func(d chan struct{}, cc *exec.Cmd) {
		_ = cc.Wait()
		close(d)
	}(done, c)
	return nil
}

// exitedWithin 在给定窗口内观测进程是否已退出。
// 可以在持有 mu 的情况下阻塞:关闭 done 的 watch goroutine 不取 mu,不会死锁。
func exitedWithin(d time.Duration) bool {
	if done == nil {
		return false
	}
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

func running() bool {
	if cmd == nil || cmd.Process == nil {
		return false
	}
	if done == nil {
		return true
	}
	// done 由 watchExit 在 Wait 返回时关闭 —— 比依赖 pid 存活更准,
	// 因为 Wait 已回收 zombie后,Signal(0) 会因 pid 复用给出假阳性。
	select {
	case <-done:
		return false
	default:
		return true
	}
}

// stopLocked 优雅停止:SIGTERM → 最多 5s → SIGKILL。
func stopLocked() {
	if cmd == nil || cmd.Process == nil {
		cmd = nil
		return
	}
	p := cmd.Process
	d := done
	terminate(p)
	if d != nil {
		select {
		case <-d:
		case <-time.After(5 * time.Second):
			_ = p.Kill()
			select {
			case <-d:
			case <-time.After(2 * time.Second):
			}
		}
	}
	cmd = nil
	done = nil
}

// Stop 停止进程并清除期望态,供 OM 退出钩子使用(避免留下孤儿进程)。
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
	lastDesired = ""
}

func backoff(fails int) time.Duration {
	switch {
	case fails <= 1:
		return time.Minute
	case fails == 2:
		return 5 * time.Minute
	default:
		return 10 * time.Minute
	}
}

// Status 返回运行态快照,不触发任何进程动作。
func Status() StatusInfo {
	mu.Lock()
	defer mu.Unlock()

	acfg := db.AnubisConfig{}
	if err := acfg.Get(); err != nil {
		log.Warnf("anubis status: config get: %v", err)
	}
	bin := strings.TrimSpace(acfg.Binary)
	if bin == "" {
		bin = defaultBinaryHint
	}
	_, statErr := os.Stat(bin)

	st := StatusInfo{
		Installed: statErr == nil,
		Enabled:   acfg.Enabled,
		Managed:   strings.ToLower(strings.TrimSpace(acfg.Managed)),
		Bind:      acfg.Bind,
		Running:   running(),
		LastError: lastErr,
		LogTail:   stderrRing.String(),
		Desired:   lastDesired,
	}
	if st.Running && cmd != nil && cmd.Process != nil {
		st.Pid = cmd.Process.Pid
	}
	if n, err := protectedSiteCount(); err == nil {
		st.ProtectedHosts = n
	}
	switch {
	case st.Managed == "external":
		st.State = "external"
	case st.Running:
		st.State = "running"
	case lastErr != "":
		st.State = "error"
	default:
		st.State = "off"
	}
	st.Version = versionLocked(bin, st.Installed)
	return st
}

// versionLocked 取一次 anubis --version 并缓存 10 分钟(避免每次状态刷新都起进程)。
func versionLocked(bin string, installed bool) string {
	if !installed {
		return ""
	}
	if cachedVer != "" && cachedBin == bin && time.Since(verTakenAt) < 10*time.Minute {
		return cachedVer
	}
	cachedBin, verTakenAt = bin, time.Now()
	cachedVer = queryVersion(bin)
	return cachedVer
}

func queryVersion(bin string) string {
	c, err := exec.Command(bin, "--version").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(c))
}

func terminate(p *os.Process) {
	if p == nil {
		return
	}
	if runtime.GOOS == "windows" {
		// Windows 不支持向外部进程发 SIGTERM;容器目标是 Linux,这里直接 Kill 兜底。
		_ = p.Kill()
		return
	}
	// Anubis 是单个静态二进制、不自带子进程,因此直接对 pid 发 SIGTERM 即可。
	_ = p.Signal(syscall.SIGTERM)
}
