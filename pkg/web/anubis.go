package web

// 人机验证(Anubis)控制面。
//
// 两条刻意分开的生效路径,是全节实现的核心不变量:
//
//	全局配置 / 站点策略  → triggerWafSync():重渲染 policy.yaml + human-*.lua + anubis.conf
//	                     → 指纹变则 reload openresty,并 anubis.Ensure() 按指纹重启进程
//	挑战页内容          → 只调 waf.SyncPages():写磁盘 HTML,不算指纹、不 reload、不重启
//
// 把后者也接到 triggerWafSync 上是最省事的写法,但会让「改一句文案 → 全量 nginx reload」,
// 直接违背实时生效的硬性要求,因此严禁在此处给页面路由加 triggerWafSync()。

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"om/pkg/anubis"
	"om/pkg/db"
	"om/pkg/util"
	"om/pkg/waf"

	"github.com/labstack/echo/v4"
	log "github.com/sirupsen/logrus"
)

// ---------- 校验 ----------

// validListenHostPort 校验 host:port 形态,并拒绝通配地址。
//
// 为什么必须拒绝 0.0.0.0 / :: / 空 host:Anubis 自带 / 挑战页与静态资源,它一旦监听
// 非回环地址就等于把内部引擎直接暴露到公网,而本方案的所有安全假设(check 端点只由
// nginx 内部子请求访问、X-Real-IP 由 nginx 强制覆写)都会失效。
func validListenHostPort(field, v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "" // 空值由 applyDefaults 回落默认,不算用户输入错误
	}
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return field + " 必须形如 host:port(" + err.Error() + ")"
	}
	if port == "" {
		return field + " 缺少端口"
	}
	h := strings.ToLower(strings.Trim(host, "[]"))
	if h == "" || h == "0.0.0.0" || h == "::" || h == "*" {
		return field + " 不允许通配地址(人机验证引擎只应监听回环或内网地址)"
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsUnspecified() {
		return field + " 不允许未指定地址(0.0.0.0/::)"
	}
	return ""
}

// validateAnubisConfig 归一化并校验全局配置。返回非空字符串即为错误信息。
// 每一项白名单都与渲染侧(pkg/waf/anubis_render.go)的回落逻辑一致:
// 宁可拒收,也不要「存进去了但渲染时被改掉」。
func validateAnubisConfig(a *db.AnubisConfig) string {
	switch strings.ToLower(strings.TrimSpace(a.Managed)) {
	case "managed", "external", "disabled", "":
		a.Managed = strings.ToLower(strings.TrimSpace(a.Managed))
		if a.Managed == "" {
			a.Managed = "managed"
		}
	default:
		return "managed 只能是 managed / external / disabled"
	}

	switch strings.ToLower(strings.TrimSpace(a.PolicyPreset)) {
	case "minimal", "default", "":
		a.PolicyPreset = strings.ToLower(strings.TrimSpace(a.PolicyPreset))
		if a.PolicyPreset == "" {
			a.PolicyPreset = "minimal"
		}
	default:
		return "policy_preset 只能是 minimal / default"
	}

	// 难度必须落在 [1,12]:resolveDifficulty 会把越界值静默裁剪,若此处放行,UI 就会
	// 出现「填 20 实际生效 12」的不一致。
	if a.DefaultDifficulty < 1 || a.DefaultDifficulty > 12 {
		return "default_difficulty 取值范围是 1-12"
	}
	if !waf.ValidChallengeAlgorithm(a.DefaultAlgorithm) {
		return "default_algorithm 不受支持(fast/slow/sha256/hashx/argon2id/metarefresh/preact)"
	}
	a.DefaultAlgorithm = waf.NormalizeChallengeAlgorithm(a.DefaultAlgorithm)

	if d, err := time.ParseDuration(strings.TrimSpace(a.CookieExpiration)); err != nil || d <= 0 {
		return "cookie_expiration 必须是合法的 Go 时长且大于 0(例:24h、168h、30m)"
	}
	a.CookieExpiration = strings.TrimSpace(a.CookieExpiration)

	switch strings.TrimSpace(a.CookieSameSite) {
	case "None", "Lax", "Strict", "Default":
	default:
		return "cookie_same_site 只能是 None / Lax / Strict / Default"
	}

	switch strings.ToUpper(strings.TrimSpace(a.LogLevel)) {
	case "DEBUG", "INFO", "WARN", "ERROR", "":
		a.LogLevel = strings.ToUpper(strings.TrimSpace(a.LogLevel))
		if a.LogLevel == "" {
			a.LogLevel = "INFO"
		}
	default:
		return "log_level 只能是 DEBUG / INFO / WARN / ERROR"
	}

	if msg := validListenHostPort("bind", a.Bind); msg != "" {
		return msg
	}
	if msg := validListenHostPort("metrics_bind", a.MetricsBind); msg != "" {
		return msg
	}

	switch strings.ToLower(strings.TrimSpace(a.PageRewrite)) {
	case "off", "native", "custom":
		a.PageRewrite = strings.ToLower(strings.TrimSpace(a.PageRewrite))
	default:
		return "page_rewrite 只能是 off / native / custom"
	}
	switch strings.ToLower(strings.TrimSpace(a.PageSync)) {
	case "db", "disk":
		a.PageSync = strings.ToLower(strings.TrimSpace(a.PageSync))
	default:
		return "page_sync 只能是 db / disk"
	}
	// 允许 0:每请求读盘,仅供排障(见 docs/anubis-challenge-page.md 生效时间说明)。
	if a.PageCacheTtl < 0 || a.PageCacheTtl > 60 {
		return "page_cache_ttl 取值范围是 0-60 秒(0 = 每请求读盘)"
	}

	if len(a.Binary) > 256 {
		return "binary 路径过长"
	}
	if len(a.KeyPath) > 256 {
		return "key_path 路径过长"
	}
	return ""
}

// validateChallengePolicyFields 校验 WafPolicy 上的人机验证字段。
// 由 addWafPolicy / setWafPolicy 共用,返回非空字符串视为错误信息。
func validateChallengePolicyFields(p *db.WafPolicy) string {
	if !waf.ValidChallengeMode(p.ChallengeMode) {
		return "challenge_mode 只能是 off / observe / enforce"
	}
	p.ChallengeMode = strings.ToLower(strings.TrimSpace(p.ChallengeMode))
	if !waf.ValidChallengeDifficulty(p.ChallengeDifficulty) {
		return "challenge_difficulty 取值范围是 0-12(0 = 沿用全局默认)"
	}
	if !waf.ValidChallengeAlgorithm(p.ChallengeAlgorithm) {
		return "challenge_algorithm 不受支持,留空表示沿用全局默认"
	}
	p.ChallengeAlgorithm = waf.NormalizeChallengeAlgorithm(p.ChallengeAlgorithm)

	for _, e := range []struct {
		name string
		text *string
	}{
		{"challenge_exempt_paths", &p.ChallengeExemptPaths},
		{"challenge_exempt_ua", &p.ChallengeExemptUA},
		{"challenge_exempt_ip", &p.ChallengeExemptIP},
	} {
		lines := 0
		for _, line := range strings.Split(*e.text, "\n") {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if line == "" || strings.HasPrefix(line, "#") {
				continue // 与渲染侧 splitList 完全一致:空行与 # 注释不计入条数
			}
			if len(line) > waf.MaxExemptEntryChars {
				return e.name + " 单条不能超过 " + fmt.Sprint(waf.MaxExemptEntryChars) + " 字符"
			}
			lines++
		}
		if lines > waf.MaxExemptEntries {
			return e.name + " 最多 " + fmt.Sprint(waf.MaxExemptEntries) + " 条(过多会拖慢每请求执行)"
		}
	}
	return ""
}

// ---------- 全局配置与进程状态 ----------

func getAnubisConfig(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	acfg := db.AnubisConfig{}
	if err := acfg.Get(); err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{"config": acfg})
}

func setAnubisConfig(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	var acfg db.AnubisConfig
	if err := c.Bind(&acfg); err != nil {
		return wafErr(c, err)
	}
	if msg := validateAnubisConfig(&acfg); msg != "" {
		return c.JSON(http.StatusOK, echo.Map{"error": msg})
	}
	// Enabled/RequireHttps/FailOpen/CookieSecure 是布尔,无"未填"与"填 false"之分,
	// 因此这里不做任何回落,完全以请求体为准(BodyLimit 已保证不会是空 body 误清)。
	if err := acfg.Save(); err != nil {
		return wafErr(c, err)
	}
	// 走完整同步:policy.yaml / human-*.lua / anubis.conf 都可能变,必须 reload + Ensure。
	// 注意 page_rewrite / page_sync / page_cache_ttl 虽也在此表单里,但它们只影响磁盘页
	// 与 Lua 运行时读盘,不改进程指纹 —— Sync 内部的 Ensure 本身是幂等的,因此不会有副作用。
	triggerWafSync()
	go func() {
		// PageRewrite 从 off 切回 native/custom 时 pages/ 里可能还没有文件;
		// 而切到 off 时无需清理(无人引用)。这里补一次落盘,避免用户等下一轮 cron。
		if err := waf.SyncPages(); err != nil {
			log.Warnf("anubis sync pages after config save: %v", err)
		}
	}()
	return c.JSON(http.StatusOK, "OK")
}

func getAnubisStatus(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	acfg := db.AnubisConfig{}
	if err := acfg.Get(); err != nil {
		return wafErr(c, err)
	}
	// page_dir 与 page_rewrite/page_sync 一并回给前端:page_sync=disk 时 UI 要提示
	// “以磁盘为准,请编辑这个文件”,否则会变成“保存了怎么没变”的工单。
	return c.JSON(http.StatusOK, echo.Map{
		"status":    anubis.Status(),
		"page_dir":  util.HumanPageDir,
		"asset_dir": util.HumanAssetDir,
		"rewrite":   acfg.PageRewrite,
		"page_sync": acfg.PageSync,
	})
}

// restartAnubis 是运维兜底:忽略指纹强制重启一次(不改配置、不重渲染)。
func restartAnubis(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	if err := anubis.EnsureForce(); err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{"ok": true, "status": anubis.Status()})
}

// resetAnubisKey 重新生成 ED25519 签名密钥。
//
// 后果必须让运维清楚:所有已发放的 pass Cookie 立即失效,在线客户端会被重新挑战一次。
// 因此前端要求二次确认,且本接口在重启进程后立即生效(Anubis 只在启动时读密钥文件)。
func resetAnubisKey(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	acfg := db.AnubisConfig{}
	if err := acfg.Get(); err != nil {
		return wafErr(c, err)
	}
	if err := anubis.ResetKey(acfg.KeyPath); err != nil {
		return wafErr(c, err)
	}
	// 指纹包含密钥内容,Ensure 因此会自然重启;这里强制确保点了就有动作。
	if err := anubis.EnsureForce(); err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{"ok": true, "status": anubis.Status()})
}

// ---------- 挑战页 CRUD ----------

// pageView 是给前端的页面视图:DB 内容 + 该站点的磁盘落点 + 是否参与渲染。
type pageView struct {
	db.WafChallengePage
	Path       string `json:"path"`
	Active     bool   `json:"active"`      // 是否已渲染到磁盘(Enabled 且校验通过)
	SiteName   string `json:"site_name"`   // 0 号页固定为"全局默认"
	FieldsUsed string `json:"fields_used"` // native|custom:告诉前端哪些字段此刻不生效
}

func newPageView(p db.WafChallengePage, siteName string) pageView {
	v := pageView{
		WafChallengePage: p,
		Path:             waf.ChallengePagePath(p.SiteId),
		Active:           p.Enabled && waf.ValidateChallengePage(&p) == nil,
		SiteName:         siteName,
		FieldsUsed:       waf.NormalizePageMode(p.Mode),
	}
	return v
}

func siteNameById(id uint) string {
	if id == 0 {
		return "全局默认"
	}
	var s db.Site
	if err := s.Get(id); err != nil {
		return fmt.Sprintf("站点 #%d(已删除?)", id)
	}
	return s.Name
}

func listChallengePages(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	pages, err := (&db.WafChallengePage{}).List()
	if err != nil {
		return wafErr(c, err)
	}
	sites, err := (&db.Site{}).GetAll()
	if err != nil {
		return wafErr(c, err)
	}
	nameByID := map[uint]string{0: "全局默认"}
	for _, s := range sites {
		nameByID[s.ID] = s.Name
	}
	out := make([]pageView, 0, len(pages))
	for _, p := range pages {
		out = append(out, newPageView(p, nameByID[p.SiteId]))
	}
	return c.JSON(http.StatusOK, echo.Map{"pages": out, "sites": optionsFromSites(sites)})
}

func getChallengePage(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	siteId, err := parseSiteIdQuery(c)
	if err != nil {
		return c.JSON(http.StatusOK, echo.Map{"error": err.Error()})
	}
	p := db.WafChallengePage{SiteId: siteId, Enabled: true, Mode: "native"}
	if gerr := p.GetBySite(siteId); gerr != nil {
		// 不存在不是错误:返回一份可直接编辑的默认表单,避免前端为"新建/编辑"写两套逻辑。
		return c.JSON(http.StatusOK, echo.Map{"page": newPageView(p, siteNameById(siteId)), "existing": false})
	}
	return c.JSON(http.StatusOK, echo.Map{"page": newPageView(p, siteNameById(siteId)), "existing": true})
}

func parseSiteIdQuery(c echo.Context) (uint, error) {
	raw := strings.TrimSpace(c.QueryParam("site_id"))
	if raw == "" {
		return 0, nil
	}
	var id uint
	if _, err := fmt.Sscanf(raw, "%d", &id); err != nil {
		return 0, fmt.Errorf("site_id 必须是非负整数")
	}
	return id, nil
}

func setChallengePage(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	// 只 Bind 一次:echo 的默认 binder 会消费 request body,第二次 Bind 拿到的是空值,
	// 会静默把刚校验过的内容刷成空(并且还会“保存成功”)。
	var req struct {
		db.WafChallengePage
	}
	if err := c.Bind(&req); err != nil {
		return wafErr(c, err)
	}
	page := req.WafChallengePage
	if raw := strings.TrimSpace(c.QueryParam("site_id")); raw != "" {
		if id, err := parseSiteIdQuery(c); err != nil {
			return c.JSON(http.StatusOK, echo.Map{"error": err.Error()})
		} else if page.SiteId == 0 {
			page.SiteId = id
		}
	}
	if msg := validateChallengePageInput(&page); msg != "" {
		return c.JSON(http.StatusOK, echo.Map{"error": msg})
	}
	if err := page.Save(); err != nil {
		return wafErr(c, err)
	}
	// 同步调用 SyncPages:接口返回时磁盘文件一定已是新内容,剩下的只有 worker 缓存 TTL。
	// 这里绝不能改成 triggerWafSync() —— 那会引入 reload,把“零 reload 实时生效”打掉。
	if err := waf.SyncPages(); err != nil {
		return wafErr(c, err)
	}
	acfg := db.AnubisConfig{}
	if err := acfg.Get(); err == nil && strings.EqualFold(strings.TrimSpace(acfg.PageRewrite), "off") {
		// 页面已存库,但改写层整体关闭 → 磁盘上不会有文件。必须显式告知,
		// 否则用户会以为“保存了怎么没变”(本项目严禁的静默失效)。
		return c.JSON(http.StatusOK, echo.Map{
			"ok":      true,
			"path":    "",
			"warning": "系统设置里 page_rewrite 当前为 off,挑战页不会被接管;改为 native 或 custom 后本页立即生效。",
		})
	}
	return c.JSON(http.StatusOK, echo.Map{"ok": true, "path": waf.ChallengePagePath(page.SiteId)})
}

// validateChallengePageInput 是入库前的校验,与 waf.ValidateChallengePage 共用阈值,
// 额外负责“site_id 必须真实存在”与模式归一化(渲染侧不做 DB 语义判定)。
func validateChallengePageInput(p *db.WafChallengePage) string {
	switch strings.ToLower(strings.TrimSpace(p.Mode)) {
	case "native", "custom":
		p.Mode = strings.ToLower(strings.TrimSpace(p.Mode))
	default:
		return "mode 只能是 native / custom"
	}
	if p.SiteId != 0 {
		var s db.Site
		if err := s.Get(p.SiteId); err != nil {
			return fmt.Sprintf("站点 %d 不存在,无法保存定制页", p.SiteId)
		}
	}
	if len([]rune(p.Title)) > 128 {
		return "title 最长 128 字符"
	}
	if len([]rune(p.Remark)) > 256 {
		return "remark 最长 256 字符"
	}
	total := len(p.Title) + len(p.HeadHtml) + len(p.BodyTop) + len(p.BodyFoot) + len(p.Css) + len(p.Template)
	if total > waf.MaxPageTotalBytes {
		return fmt.Sprintf("各字段合计不能超过 %d KB", waf.MaxPageTotalBytes/1024)
	}
	if p.Mode != "custom" {
		return ""
	}
	if len(p.Template) > waf.MaxPageTemplateBytes {
		return fmt.Sprintf("custom 模板不能超过 %d KB", waf.MaxPageTemplateBytes/1024)
	}
	// 下面两条是“存了不生效”的高发区,必须硬拒:缺占位符的模板会让改写层直接回退官方页。
	if !strings.Contains(p.Template, "{{ANUBIS_HEAD}}") || !strings.Contains(p.Template, "{{ANUBIS_BODY}}") {
		return "custom 模板必须同时包含 {{ANUBIS_HEAD}} 与 {{ANUBIS_BODY}} 两个占位符,否则挑战数据无处注入,PoW 将不可解"
	}
	return ""
}

func delChallengePage(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	siteId, err := parseSiteIdQuery(c)
	if err != nil {
		return c.JSON(http.StatusOK, echo.Map{"error": err.Error()})
	}
	if err := (&db.WafChallengePage{}).DeleteBySite(siteId); err != nil {
		return wafErr(c, err)
	}
	if err := waf.SyncPages(); err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{"ok": true})
}

// ---------- 挑战页原始页快照 ----------

// maxNativePageBytes 限制一次能拉回多少字节。Anubis 的挑战页只有几 KB,
// 上限只是防止外部异常响应把后台内存吃掉。
const maxNativePageBytes = 1 << 20

// getNativeChallengePage 取一次 Anubis **未经改写**的挑战页 HTML。
//
// 两个细节不能省:
//   - 必须带 Accept-Encoding: gzip —— Anubis 在看到这个头之前会以 1/64 概率直接返回
//     “不支持 gzip” 的 DENY 页;Go 的 http.Client 默认就自动协商 gzip 并透明解压。
//   - 必须带 X-Real-IP —— 引擎对该头缺失的 check 请求会 500;这里访问的是 / 而非 check,
//     但一并带上可保证在任何版本下行为一致。
func getNativeChallengePage(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	acfg := db.AnubisConfig{}
	if err := acfg.Get(); err != nil {
		return wafErr(c, err)
	}
	url := "http://" + strings.TrimSpace(acfg.Bind) + "/"
	req, err := http.NewRequestWithContext(c.Request().Context(), http.MethodGet, url, nil)
	if err != nil {
		return wafErr(c, err)
	}
	req.Header.Set("User-Agent", "openresty-manager/preview")
	req.Header.Set("X-Real-IP", "127.0.0.1")
	cli := &http.Client{Timeout: 5 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return wafErr(c, fmt.Errorf("无法从引擎取得原始挑战页(引擎未运行或地址不可达): %w", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return wafErr(c, fmt.Errorf("引擎返回状态码 %d,不能用作模板起点", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxNativePageBytes))
	if err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{"html": string(body), "status": resp.StatusCode})
}

// ---------- 挑战页预览 ----------

// previewSkeleton 是一份与 Anubis 官方页结构同构的示例骨架(不依赖 Anubis 进程)。
//
// 它存在的意义只有一个:让用户在保存前看到自己的标题/样式/文案叠上去的效果。因此它
// 必须复现改写层真正依赖的全部锚点 —— </head>、<body>、<title>、Anubis 自带的内联
// <style> 与 #status/#progress/.bar-inner DOM。它不是官方页的镜像,预览里的进度条也不
// 会真的跑(没有真 challenge 数据),响应里因此固定带一句 disclaimer。
const previewSkeleton = `<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Making sure you're not a bot!</title>
<script type="application/json" id="anubis_challenge">{"challenge":"<sample>"}</script>
<script type="application/json" id="anubis_version">{"version":"sample"}</script>
<style>#anubis_logo{display:inline-block}#status{font-family:sans-serif}#progress{height:8px;background:#eee}.bar-inner{height:100%;background:#4b3fbf;width:0}</style>
</head>
<body id="top">
<main>
<img id="anubis_logo" alt="Anubis" width="72" height="72">
<h1 id="status">Making sure you're not a bot!</h1>
<div id="progress"><div class="bar-inner"></div></div>
<p id="emojis">&#9203;</p>
</main>
</body></html>`

func previewChallengePage(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{"error": "Not allowed"})
	}
	var req struct {
		db.WafChallengePage
	}
	if err := c.Bind(&req); err != nil {
		return wafErr(c, err)
	}
	p := req.WafChallengePage
	if p.Mode == "" {
		p.Mode = "native"
	}
	html, msg := renderPreview(&p)
	if msg != "" {
		return c.JSON(http.StatusOK, echo.Map{"error": msg})
	}
	return c.JSON(http.StatusOK, echo.Map{
		"html":       html,
		"disclaimer": "预览仅供样式参考:里面是示例骨架,没有真实 challenge 数据,进度条不会真的跑完。",
	})
}

// renderPreview 用与 nginx/lua/om_challenge_page.lua 相同的规则套示例骨架。
// 两边必须同步;任何一侧改了锚点,回归用例 21(非法模板不白屏)会抓到。
func renderPreview(p *db.WafChallengePage) (string, string) {
	if msg := validateChallengePageInput(p); msg != "" {
		return "", msg
	}
	if p.Mode == "custom" {
		r := strings.NewReplacer(
			"{{ANUBIS_HEAD}}", previewInner(previewSkeleton, "<head", ">", "</head>"),
			"{{ANUBIS_BODY}}", previewInner(previewSkeleton, "<body", ">", "</body>"),
			"{{TITLE}}", htmlEscapeText(p.Title),
			"{{REDIR}}", "https://example.com/",
			"{{HOST}}", "example.com",
		)
		return r.Replace(p.Template), ""
	}

	out := previewSkeleton
	// 与 Lua 侧一致:从后往前插,避免前面的插入使后面的偏移失效。
	if s := strings.TrimSpace(p.BodyFoot); s != "" {
		out = strings.Replace(out, "</body>", s+"\n</body>", 1)
	}
	if s := strings.TrimSpace(p.BodyTop); s != "" {
		out = insertAfterFirstTag(out, "<body", s)
	}
	if css := strings.TrimSpace(p.Css); css != "" {
		// CSS 必须排在 Anubis 自带 <style> 之后,同优先级选择器才能覆盖它。
		out = strings.Replace(out, "</head>", "<style id=\"om-challenge-css\">"+css+"</style>\n</head>", 1)
	}
	if s := strings.TrimSpace(p.HeadHtml); s != "" {
		out = strings.Replace(out, "</head>", s+"\n</head>", 1)
	}
	if t := strings.TrimSpace(p.Title); t != "" {
		out = previewReplaceTitle(out, t)
	}
	return out, ""
}

// previewInner 取出 openTag(含)与 closeTag 之间的内层内容。
func previewInner(html, openPrefix, openClose, closeTag string) string {
	i := strings.Index(html, openPrefix)
	if i < 0 {
		return ""
	}
	j := strings.Index(html[i:], openClose)
	if j < 0 {
		return ""
	}
	start := i + j + len(openClose)
	k := strings.Index(html[start:], closeTag)
	if k < 0 {
		return ""
	}
	return html[start : start+k]
}

// insertAfterFirstTag 在形如 <body ...> 的开标签之后插入内容。
func insertAfterFirstTag(html, openPrefix, text string) string {
	i := strings.Index(html, openPrefix)
	if i < 0 {
		return html
	}
	j := strings.Index(html[i:], ">")
	if j < 0 {
		return html
	}
	at := i + j + 1
	return html[:at] + "\n" + text + "\n" + html[at:]
}

func previewReplaceTitle(html, title string) string {
	lo := strings.ToLower(html)
	i := strings.Index(lo, "<title")
	if i < 0 {
		return insertAfterFirstTag(html, "<head", "<title>"+htmlEscapeText(title)+"</title>")
	}
	j := strings.Index(lo[i:], ">")
	if j < 0 {
		return html
	}
	open := i + j + 1
	k := strings.Index(lo[open:], "</title>")
	if k < 0 {
		return html
	}
	end := open + k + len("</title>")
	return html[:i] + "<title>" + htmlEscapeText(title) + "</title>" + html[end:]
}

// htmlEscapeText 用于把用户输入的标题当作文本插入,避免预览页本身被一个 "<" 打碎。
func htmlEscapeText(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;")
	return r.Replace(s)
}
