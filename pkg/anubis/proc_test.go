package anubis

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"om/pkg/db"
	"om/pkg/util"
)

// 进程监督单测(方案 §12.2 L0)。
//
// 这里守住两条会直接导致线上事故的不变量:
//   - 期望态指纹必须同时覆盖 args + policy 字节 + 密钥,否则策略改了进程不重启
//     (Anubis 无 fsnotify 也无 SIGHUP,不重启就等于没生效);
//   - 不该启动时必须坚决不启动(全局关闭 / 外部实例 / 无站点启用 / 二进制缺失),
//     且要能把已跑着的进程收掉,不留孤儿。

// setupAnubisDirs 把 Anubis 相关目录与数据库都指向临时目录,避免污染真实 /opt/om。
func setupAnubisDirs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := db.InitDB("sqlite", filepath.Join(dir, "data.db")); err != nil {
		t.Fatalf("init db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	oldAnubis, oldData := util.AnubisDir, util.DataDir
	util.AnubisDir = filepath.Join(dir, "anubis") + string(os.PathSeparator)
	util.DataDir = filepath.Join(dir, "data") + string(os.PathSeparator)
	if err := os.MkdirAll(util.AnubisDir, 0o755); err != nil {
		t.Fatalf("mkdir anubis dir: %v", err)
	}
	t.Cleanup(func() {
		util.AnubisDir, util.DataDir = oldAnubis, oldData
		Stop()
	})
	return dir
}

func baseCfg() db.AnubisConfig {
	return db.AnubisConfig{
		Enabled: true, Managed: "managed",
		Binary:            "/nonexistent/anubis-for-test",
		Bind:              "127.0.0.1:8923",
		MetricsBind:       "127.0.0.1:9091",
		DefaultDifficulty: 4,
		CookieExpiration:  "168h", CookieSameSite: "None",
		KeyPath: filepath.Join(util.DataDir, "anubis_ed25519.hex"),
	}
}

// TestDesiredArgsGating 校验四个必须启动的前置条件,任一不满足都得给出可读原因
// (状态页要把它显示给用户,否则"为什么没生效"只能靠猜)。
func TestDesiredArgsGating(t *testing.T) {
	setupAnubisDirs(t)

	// 造一个"存在"的二进制,让门禁只由配置决定。
	dir := t.TempDir()
	bin := filepath.Join(dir, "anubis")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write fake bin: %v", err)
	}
	// 没有站点启用人机验证时不该起进程 → 先插一条,让计数 >0。
	pol := db.WafPolicy{Name: "p", Enabled: true, ChallengeMode: "enforce"}
	if err := pol.Insert(); err != nil {
		t.Fatalf("policy: %v", err)
	}
	site := db.Site{Name: "s", Domains: `["a.example.com"]`}
	if err := site.Insert(); err != nil {
		t.Fatalf("site: %v", err)
	}
	b := db.WafSiteBinding{SiteId: site.ID, NodeId: 1, PolicyId: pol.ID, Enabled: true}
	if err := b.Insert(); err != nil {
		t.Fatalf("binding: %v", err)
	}
	if n, err := protectedSiteCount(); err != nil || n != 1 {
		t.Fatalf("protectedSiteCount=%d err=%v want 1", n, err)
	}

	acfg := baseCfg()
	acfg.Binary = bin
	args, reason, ok := desiredArgs(acfg)
	if !ok || reason != "" {
		t.Fatalf("fully configured managed instance must run: ok=%v reason=%q", ok, reason)
	}
	joined := strings.Join(args, " ")
	// 必须真正进入 subrequest 模式:--target= 紧跟等号且为空。
	if args[1] != "--target=" {
		t.Fatalf("--target must stay empty for subrequest mode, got %q", args[1])
	}
	// 这些参数缺一个就会静默改变 Anubis 行为,必须在产物里逐条钉住。
	for _, want := range []string{
		"--bind=127.0.0.1:8923", "--metrics-bind=127.0.0.1:9091",
		"--policy-fname=" + PolicyPath(),
		"--difficulty=4", "--ed25519-private-key-hex-file=" + acfg.KeyPath,
		"--cookie-expiration-time=168h", "--cookie-secure=false",
		"--cookie-same-site=None", "--cookie-http-only=false",
		"--cookie-dynamic-domain=true",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("args missing %q: %s", want, joined)
		}
	}
	// 不设 --public-url:设了之后 check 会返回 307+Location 而不是 401,
	// Lua 侧就拿不到「需要挑战」的确切信号。
	if strings.Contains(joined, "--public-url") || strings.Contains(joined, "--use-remote-address") {
		t.Fatalf("public-url / use-remote-address must stay unset: %s", joined)
	}

	// 全局关闭 → 不启动。
	off := acfg
	off.Enabled = false
	if _, reason, ok := desiredArgs(off); ok || reason == "" {
		t.Fatalf("disabled global config must not start: ok=%v reason=%q", ok, reason)
	}
	// 外部实例 → OM 只渲染 upstream,不代管进程。
	ext := acfg
	ext.Managed = "external"
	if _, reason, ok := desiredArgs(ext); ok || !strings.Contains(reason, "外部") {
		t.Fatalf("external instance must not be managed: ok=%v reason=%q", ok, reason)
	}
	// 托管形态非法 → 明确拒绝,不能退回 managed 悄悄起进程。
	bogus := acfg
	bogus.Managed = "auto"
	if _, reason, ok := desiredArgs(bogus); ok || reason == "" {
		t.Fatalf("unknown managed value must not start: ok=%v reason=%q", ok, reason)
	}
	// 二进制缺失 → 不启动(UI 据此提示"人机验证不可用")。
	missing := acfg
	missing.Binary = filepath.Join(dir, "nope")
	if _, reason, ok := desiredArgs(missing); ok || !strings.Contains(reason, "二进制不存在") {
		t.Fatalf("missing binary must not start: ok=%v reason=%q", ok, reason)
	}

	// 没有任何站点启用人机验证 → 不启动(即使全局已开)。
	pol.ChallengeMode = "off"
	if err := pol.Update(); err != nil {
		t.Fatalf("policy update: %v", err)
	}
	if _, reason, ok := desiredArgs(acfg); ok || !strings.Contains(reason, "没有站点") {
		t.Fatalf("zero protected sites must not start: ok=%v reason=%q", ok, reason)
	}
}

// TestDesiredFingerprint 校验进程期望态指纹的三个输入维度。
// 漏掉任何一个都会出现"改了却没重启"的静默失效。
func TestDesiredFingerprint(t *testing.T) {
	setupAnubisDirs(t)
	key := filepath.Join(t.TempDir(), "k.hex")
	if err := os.WriteFile(key, []byte("aa\n"), 0o600); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	args := []string{"/bin/anubis", "--difficulty=4"}
	policy := []byte("status_codes:\n  DENY: 403\n")

	base := fingerprintWith(args, policy, key)
	if base == "" || len(base) != 64 {
		t.Fatalf("fingerprint must be sha256 hex, got %q", base)
	}
	if again := fingerprintWith(args, policy, key); again != base {
		t.Fatal("fingerprint must be deterministic for identical inputs")
	}
	// args 变(改难度/监听地址/Cookie 属性)必须换指纹。
	if fingerprintWith([]string{"/bin/anubis", "--difficulty=6"}, policy, key) == base {
		t.Fatal("fingerprint must change when args change")
	}
	// policy 字节变(改策略文件)必须换指纹 —— Anubis 只能靠重启读新盘。
	if fingerprintWith(args, []byte("status_codes:\n  DENY: 200\n"), key) == base {
		t.Fatal("fingerprint must change when policy bytes change")
	}
	// 密钥变(重置签名密钥)必须换指纹,否则不会带新密钥重启。
	if err := os.WriteFile(key, []byte("bb\n"), 0o600); err != nil {
		t.Fatalf("rewrite key: %v", err)
	}
	if fingerprintWith(args, policy, key) == base {
		t.Fatal("fingerprint must change when the signing key changes")
	}
	// 密钥文件缺失要有确定值,不能与"存在"撞成同一个指纹。
	if KeyFingerprint(filepath.Join(t.TempDir(), "absent.hex")) != "missing" {
		t.Fatal("missing key must fingerprint as \"missing\"")
	}
}

// TestEnsureKey 校验 ED25519 密钥的生成/复用/重置。密钥必须持久化:Anubis 不带
// --ed25519-private-key-hex-file 时每次启动随机生成,重启即作废全部 pass Cookie。
func TestEnsureKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "anubis_ed25519.hex")

	if err := EnsureKey(path); err != nil {
		t.Fatalf("ensure key: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	hexSeed := strings.TrimSpace(string(data))
	// 必须是 ed25519.SeedSize(32) 字节的十六进制 = 64 个字符。
	if len(hexSeed) != 64 {
		t.Fatalf("key must be a 64-char hex seed, got %d chars", len(hexSeed))
	}
	if _, derr := hex.DecodeString(hexSeed); derr != nil {
		t.Fatalf("key must be hex: %v", derr)
	}
	if runtime.GOOS != "windows" {
		// 私钥文件绝不能全局可读。
		if st, serr := os.Stat(path); serr == nil && st.Mode().Perm()&0o077 != 0 {
			t.Fatalf("key file must not be group/other accessible, mode=%v", st.Mode())
		}
	}

	// 二次调用不得重新生成(否则每次 sync 都会作废所有 pass)。
	if err := EnsureKey(path); err != nil {
		t.Fatalf("ensure key again: %v", err)
	}
	again, _ := os.ReadFile(path)
	if string(again) != string(data) {
		t.Fatal("EnsureKey must not regenerate an existing key")
	}

	// ResetKey 必须换钥匙(所有已发 pass 立即失效,UI 有二次确认)。
	before := KeyFingerprint(path)
	if err := ResetKey(path); err != nil {
		t.Fatalf("reset key: %v", err)
	}
	if after := KeyFingerprint(path); after == before || after == "missing" {
		t.Fatalf("ResetKey must produce a new key: %s -> %s", before, after)
	}

	// 空路径与目录都要报错,不能静默"成功"后让 Anubis 拿不到密钥。
	if err := EnsureKey("   "); err == nil {
		t.Fatal("empty key path must error")
	}
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	if err := EnsureKey(filepath.Join(blocker, "k.hex")); err == nil {
		t.Fatal("uncreatable key dir must error (a regular file sits on the parent path)")
	}
}

// TestDisabledNoStart 校验 Ensure 在关闭态下既不启动进程也不报错,且状态可解释。
// 这是「升级零影响」红线的代码级保证:默认配置必须与今天的部署行为完全一致。
func TestDisabledNoStart(t *testing.T) {
	setupAnubisDirs(t)

	acfg := baseCfg()
	acfg.Enabled = false
	if err := acfg.Save(); err != nil {
		t.Fatalf("save acfg: %v", err)
	}
	if err := Ensure(); err != nil {
		t.Fatalf("Ensure with disabled config must be a no-op, got %v", err)
	}
	st := Status()
	if st.Running || st.Pid != 0 {
		t.Fatalf("disabled config must not run a process: %+v", st)
	}
	if st.State != "off" {
		t.Fatalf("state must be off, got %q", st.State)
	}
	if st.Installed {
		t.Fatal("binary is a non-existent path in this fixture; Installed must be false")
	}
	// 未安装/未启用时版本查询必须短路,不能去 exec 一个不存在的文件。
	if st.Version != "" {
		t.Fatalf("version must stay empty when not installed, got %q", st.Version)
	}

	// external 形态:进程不归 OM 管,状态要报 external 而不是 error。
	ext := baseCfg()
	ext.Enabled = true
	ext.Managed = "external"
	if err := ext.Save(); err != nil {
		t.Fatalf("save ext: %v", err)
	}
	if err := Ensure(); err != nil {
		t.Fatalf("Ensure for external instance must not error, got %v", err)
	}
	if s := Status(); s.Running || s.State != "external" {
		t.Fatalf("external instance must report state=external, got %+v", s)
	}

	// managed 但策略文件尚未渲染(首次同步前)→ 返回可理解的错误而不是崩溃。
	ready := baseCfg()
	ready.Binary = createFakeExit0Bin(t)
	if err := ready.Save(); err != nil {
		t.Fatalf("save ready: %v", err)
	}
	// 必须真有一个站点启用人机验证,否则期望态就是"不该跑",走不到读策略这一步。
	rp := db.WafPolicy{Name: "ready", Enabled: true, ChallengeMode: "enforce"}
	if err := rp.Insert(); err != nil {
		t.Fatalf("policy: %v", err)
	}
	rs := db.Site{Name: "rs", Domains: `["r.example.com"]`}
	if err := rs.Insert(); err != nil {
		t.Fatalf("site: %v", err)
	}
	rb := db.WafSiteBinding{SiteId: rs.ID, NodeId: 1, PolicyId: rp.ID, Enabled: true}
	if err := rb.Insert(); err != nil {
		t.Fatalf("binding: %v", err)
	}
	if err := Ensure(); err == nil || !strings.Contains(err.Error(), "policy not ready") {
		t.Fatalf("missing policy.yaml must surface a bounded error, got %v", err)
	}
	if s := Status(); s.State != "error" || s.LastError == "" {
		t.Fatalf("failed ensure must be visible via Status: %+v", s)
	}
}

func createFakeExit0Bin(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "anubis")
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write bin: %v", err)
	}
	return p
}

// TestBackoffMonotonic 校验连续失败时的退避递增,避免崩溃循环打满 CPU。
func TestBackoffMonotonic(t *testing.T) {
	if !(backoff(1) < backoff(2) && backoff(2) < backoff(3)) {
		t.Fatalf("backoff must grow with failures: %v %v %v", backoff(1), backoff(2), backoff(3))
	}
	if backoff(0) <= 0 {
		t.Fatal("backoff must be positive")
	}
}

// TestLogRingBounded 校验 stderr 环形缓冲只保留尾部:长期运行的进程不能把日志
// 无界堆进内存,但又要足够看清一次启动失败的原因。
func TestLogRingBounded(t *testing.T) {
	r := &logRing{}
	chunk := strings.Repeat("x", 1024)
	for i := 0; i < logRingCap/1024+20; i++ {
		_, _ = r.Write([]byte(chunk))
	}
	if r.buf.Len() > logRingCap {
		t.Fatalf("ring grew past cap: %d > %d", r.buf.Len(), logRingCap)
	}
	r.Reset()
	if r.String() != "" {
		t.Fatal("Reset must clear the buffer")
	}
}
