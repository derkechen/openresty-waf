package web

// 访问日志与日志保留设置。
//
//   - GET/PUT /api/v1/admin/log_config   读/写日志保留窗口单行配置(拦截事件 + 访问日志);
//   - GET     /api/v1/admin/logs/access  只读拉取 nginx access.log 尾部若干行并按 proxy
//     日志格式解析成结构化字段,供「访问日志」页展示。
//
// 访问日志保留天数落到底层的 logrotate 配置:nginx 的 access.log 由 logrotate 每天轮转、
// rotate N 保留 N 份(≈N 天),故把「保留天数」翻译成改写 logrotate.d/nginx 里的 `rotate N`。
// 该文件在容器内为 /opt/om/nginx/logrotate.d/nginx,由 pkg/task 的午夜景期调用;
// 本地/CI 环境可能不存在,此时静默跳过并回一个提示,不影响数据库配置落库。

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"om/pkg/db"
	"om/pkg/util"

	"github.com/labstack/echo/v4"
	log "github.com/sirupsen/logrus"
)

// accessLogPath 是 nginx 主访问日志路径,与 conf/log.conf 的 access_log 指令一致。
func accessLogPath() string {
	return util.NginxDir + "logs/access.log"
}

// logrotatePath 是控制访问日志轮转与保留的文件,由 pkg/task logrotate() 每天强制运行。
func logrotatePath() string {
	return util.NginxDir + "logrotate.d/nginx"
}

// logRotateRe 匹配 logrotate 配置里的 `rotate <N>` 行(允许前导空白)。
var logRotateRe = regexp.MustCompile(`(?m)^([ \t]*rotate[ \t]+)\d+([ \t]*\r?$)`)

// accessLogRe 解析 log_format proxy 的一行:
//
//	$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent
//	"$http_referer" "$http_user_agent" upstream: $upstream_addr
//	request_time=$request_time upstream_time=$upstream_response_time
var accessLogRe = regexp.MustCompile(
	`^(\S+) - (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+) "([^"]*)" "([^"]*)" upstream: (\S+) request_time=(\S+) upstream_time=(\S+)\s*$`)

// accessLogView 是一行解析结果;解析失败时只填 raw,其余留空由前端按原始行展示。
type accessLogView struct {
	Raw         string `json:"raw"`
	Time        string `json:"time"`
	Ip          string `json:"ip"`
	Request     string `json:"request"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Status      string `json:"status"`
	Bytes       string `json:"bytes"`
	Referer     string `json:"referer"`
	UserAgent   string `json:"user_agent"`
	Upstream    string `json:"upstream"`
	RequestTime string `json:"request_time"`
	UpTime      string `json:"upstream_time"`
}

// tailLines 从文件末尾反向按块读取,返回最后 maxLines 行(不含末尾空行)。
// 直接读尾部而非整文件,避免访问日志体积过大时打爆内存。
func tailLines(path string, maxLines int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	const chunk = 64 * 1024
	size := fi.Size()
	var buf []byte
	offset := size
	for offset > 0 && bytes.Count(buf, []byte{'\n'}) <= maxLines {
		read := int64(chunk)
		if offset < read {
			read = offset
		}
		offset -= read
		tmp := make([]byte, read)
		if _, rerr := f.ReadAt(tmp, offset); rerr != nil && rerr != io.EOF {
			return nil, rerr
		}
		buf = append(tmp, buf...)
	}
	lines := strings.Split(string(buf), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines, nil
}

// listAccessLogs 拉取访问日志尾部并按 proxy 格式解析。参数:lines(默认 200,上限 2000)、
// keyword(大小写不敏感的子串过滤)。文件不存在不算错误,返回空列表。
func listAccessLogs(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	linesN := atoiOr(c.QueryParam("lines"), 200)
	if linesN < 1 {
		linesN = 200
	}
	if linesN > 2000 {
		linesN = 2000
	}
	keyword := strings.TrimSpace(c.QueryParam("keyword"))

	//有关键字时多扫一些尾部再过滤,避免过滤后所剩无几。
	fetchN := linesN
	if keyword != "" {
		fetchN = linesN * 10
		if fetchN > 20000 {
			fetchN = 20000
		}
	}

	rawLines, err := tailLines(accessLogPath(), fetchN)
	if err != nil {
		if os.IsNotExist(err) {
			return c.JSON(http.StatusOK, echo.Map{
				"path": accessLogPath(), "total": 0, "data": []accessLogView{},
				"note": "访问日志文件尚未生成(尚无流量或引擎未启动)。",
			})
		}
		return wafErr(c, err)
	}

	kl := strings.ToLower(keyword)
	out := make([]accessLogView, 0, linesN)
	for i := len(rawLines) - 1; i >= 0; i-- {
		line := rawLines[i]
		if line == "" {
			continue
		}
		if keyword != "" && !strings.Contains(strings.ToLower(line), kl) {
			continue
		}
		out = append(out, parseAccessLine(line))
		if len(out) >= linesN {
			break
		}
	}
	// 收集顺序是自新到旧,翻转成时间正序(旧→新)展示更符合日志阅读习惯。
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}

	return c.JSON(http.StatusOK, echo.Map{
		"path":  accessLogPath(),
		"total": len(out),
		"data":  out,
	})
}

// parseAccessLine 用 proxy 正则拆行,任何不匹配都退化为只带 raw 的一行。
func parseAccessLine(line string) accessLogView {
	m := accessLogRe.FindStringSubmatch(line)
	if m == nil {
		return accessLogView{Raw: line}
	}
	v := accessLogView{
		Raw:         line,
		Time:        m[3],
		Ip:          m[1],
		Request:     m[4],
		Status:      m[5],
		Bytes:       m[6],
		Referer:     m[7],
		UserAgent:   m[8],
		Upstream:    m[9],
		RequestTime: m[10],
		UpTime:      m[11],
	}
	// request 形如 "GET /path HTTP/1.1",拆出 method / path;拆分失败则整体留空。
	if parts := strings.SplitN(v.Request, " ", 3); len(parts) >= 2 {
		v.Method = parts[0]
		v.Path = parts[1]
	}
	return v
}

// getLogConfig 返回日志保留配置单行;首次访问会自动建单并回落默认值。
func getLogConfig(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	lc := db.LogConfig{}
	if err := lc.Get(); err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{"config": lc})
}

// setLogConfig 保存日志保留配置,并把访问日志保留天数同步落到 logrotate 的 rotate 值。
func setLogConfig(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	var lc db.LogConfig
	if err := c.Bind(&lc); err != nil {
		return wafErr(c, err)
	}
	// 合理的保留窗口:1..3650 天(十年上限),避免误填 0 或负数把日志立即清空。
	if lc.EventRetentionDays < 1 || lc.EventRetentionDays > 3650 {
		return c.JSON(http.StatusOK, echo.Map{"error": "拦截事件保留天数需在 1-3650 之间"})
	}
	if lc.AccessLogRetentionDays < 1 || lc.AccessLogRetentionDays > 3650 {
		return c.JSON(http.StatusOK, echo.Map{"error": "访问日志保留天数需在 1-3650 之间"})
	}
	if err := lc.Save(); err != nil {
		return wafErr(c, err)
	}
	note := applyAccessRetention(lc.AccessLogRetentionDays)
	// 改完 rotate 值后立刻强制跑一次 logrotate,让保留策略无需等到次日午夜即收敛
	// (旧归档超量会被删除)。失败只记日志、不影响配置落库,故不阻断返回。
	if err := runLogrotate(); err != nil {
		log.Warnf("run logrotate after retention change: %s", err.Error())
	}
	return c.JSON(http.StatusOK, echo.Map{"config": lc, "note": note})
}

// applyAccessRetention 把保留天数写进 logrotate 配置的 rotate 指令。返回一句人类可读的
// 落盘结果说明。文件不存在/无 rotate 行时不改文件,仅回提示(容器外开发环境的常态)。
func applyAccessRetention(days int) string {
	path := logrotatePath()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "已保存;当前环境未找到 logrotate 配置,访问日志保留将在容器内下次轮转时生效。"
		}
		return "已保存;读取 logrotate 配置失败:" + err.Error()
	}
	if !logRotateRe.Match(data) {
		return "已保存;但 logrotate 配置未找到 `rotate` 行,访问日志保留需手动调整轮转策略。"
	}
	patched := logRotateRe.ReplaceAll(data, []byte("${1}"+strconv.Itoa(days)+"${2}"))
	if werr := os.WriteFile(path, patched, 0644); werr != nil {
		return "已保存;写入 logrotate 配置失败:" + werr.Error()
	}
	return "已保存;访问日志保留天数已写入 logrotate(rotate " + strconv.Itoa(days) + ")。"
}

// runLogrotate 尽力触发一次轮转收敛;命令不存在或权限不足时返回 error 由上层降级为日志。
// bin 与配置路径都是镜像内固定常量,不拼接任何用户输入。
func runLogrotate() error {
	bin := "/usr/bin/logrotate"
	if _, err := os.Stat(bin); err != nil {
		return err
	}
	return exec.Command(bin, "-f", logrotatePath()).Run()
}
