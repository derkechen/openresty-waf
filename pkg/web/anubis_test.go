package web

// 人机验证(Anubis)控制面单测(方案 §12.2 L0 清单)。
//
// 这一层最要紧的不是"能不能存",而是两条生效路径必须严格分开:
// 全局配置/站点策略走 triggerWafSync(重渲染 + 可能 reload + 重启进程),
// 挑战页内容只走 SyncPages(写磁盘 HTML)。一旦后者被接到前者上,"改一句文案
// 就要全量 reload",实时生效的硬性要求当场作废。因此 TestSetPageNoReload 用
// waf.SetAnubis 计数器来观测"有没有发生同步"—— Sync 的每个分支(含指纹未变的
// 早退分支)都会调 Ensure 钩子,所以计数器只要 +1 就说明页面保存触发了同步链路。

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"om/pkg/db"
	"om/pkg/util"
	"om/pkg/waf"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
)

const (
	roleAdmin  = 0
	roleViewer = 1
)

// setupAnubisWeb 建 SQLite 并把三个派生目录重定向到 t.TempDir。
// 不做这件事的话,测试会把 policy.yaml / anubis.conf / 挑战页 HTML 写进构建缓存目录。
func setupAnubisWeb(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := db.InitDB("sqlite", filepath.Join(dir, "data.db")); err != nil {
		t.Fatalf("init db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	// 钩子是包级变量,测试之间必须互相看不见。
	t.Cleanup(func() { waf.SetAnubis(nil); waf.SetReload(nil) })

	sep := string(os.PathSeparator)
	oldPages, oldAnubis, oldNginx, oldAssets :=
		util.HumanPageDir, util.AnubisDir, util.NginxDir, util.HumanAssetDir
	util.HumanPageDir = filepath.Join(dir, "human", "pages") + sep
	util.AnubisDir = filepath.Join(dir, "anubis") + sep
	util.HumanAssetDir = filepath.Join(dir, "human", "assets") + sep
	util.NginxDir = filepath.Join(dir, "nginx") + sep
	for _, d := range []string{util.HumanPageDir, util.AnubisDir, util.HumanAssetDir,
		filepath.Join(dir, "nginx", "conf")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	t.Cleanup(func() {
		util.HumanPageDir, util.AnubisDir, util.NginxDir, util.HumanAssetDir =
			oldPages, oldAnubis, oldNginx, oldAssets
	})
	return dir
}

// newCtx 造一个带 JWT 上下文的请求:isAdmin 直接断言 c.Get("user") 的类型链,
// 因此这里必须塞真实的 *jwt.Token,否则 handler 会在类型断言上 panic。
func newCtx(method, target, body string, role int) (echo.Context, *httptest.ResponseRecorder) {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	e := echo.New()
	req := httptest.NewRequest(method, target, r)
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.Set("user", &jwt.Token{Claims: &jwtCustomClaims{Uid: 1, Username: "tester", Role: role}})
	return c, rec
}

func jsonBody(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

func decodeJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return out
}

// errOf 返回响应里的 error 字段(无则空串)。本项目约定 HTTP 恒 200 + error 字段,
// 成功则回 "OK" 字符串(与 pkg/web 其余写接口一致),所以这里必须容忍非对象 body。
func errOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var out map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		return ""
	}
	if e, ok := out["error"].(string); ok {
		return e
	}
	return ""
}

func validAnubisBody() map[string]interface{} {
	return map[string]interface{}{
		"enabled":             true,
		"managed":             "managed",
		"bind":                "127.0.0.1:8923",
		"metrics_bind":        "127.0.0.1:9091",
		"policy_preset":       "minimal",
		"default_difficulty":  4,
		"default_algorithm":   "fast",
		"cookie_expiration":   "168h",
		"cookie_secure":       true,
		"cookie_same_site":    "None",
		"cookie_http_only":    false,
		"require_https":       true,
		"fail_open":           true,
		"log_level":           "INFO",
		"page_rewrite":        "native",
		"page_sync":           "db",
		"page_cache_ttl":      1,
	}
}

func pageBody(siteId uint, mode, template, title string) map[string]interface{} {
	return map[string]interface{}{
		"site_id": siteId,
		"enabled": true,
		"mode":    mode,
		"template": template,
		"title":   title,
	}
}

// TestSetAnubisConfigBindGuard 校验控制面是后端第二道防线。
// 通配监听地址必须拒收:Anubis 自带 / 挑战页与静态资源,一旦绑到 0.0.0.0
// 就等于把内部引擎直接暴露公网,整份方案的安全假设随之失效。
func TestSetAnubisConfigBindGuard(t *testing.T) {
	setupAnubisWeb(t)
	waf.SetAnubis(func() error { return nil })

	cases := []struct {
		name  string
		patch map[string]interface{}
		want  string // 期望 error 里出现的关键词
	}{
		{"bind 0.0.0.0", map[string]interface{}{"bind": "0.0.0.0:8923"}, "通配地址"},
		{"bind IPv6 any", map[string]interface{}{"bind": "[::]:8923"}, "通配地址"},
		{"bind 无端口", map[string]interface{}{"bind": "127.0.0.1"}, "host:port"},
		{"metrics 通配", map[string]interface{}{"metrics_bind": "0.0.0.0:9091"}, "通配地址"},
		{"非法时长", map[string]interface{}{"cookie_expiration": "168"}, "cookie_expiration"},
		{"零时长", map[string]interface{}{"cookie_expiration": "0s"}, "cookie_expiration"},
		{"白名单外算法", map[string]interface{}{"default_algorithm": "quantum"}, "default_algorithm"},
		{"难度 0", map[string]interface{}{"default_difficulty": 0}, "default_difficulty"},
		{"难度 13", map[string]interface{}{"default_difficulty": 13}, "default_difficulty"},
		{"非法 managed", map[string]interface{}{"managed": "auto"}, "managed"},
		{"非法 preset", map[string]interface{}{"policy_preset": "aggressive"}, "policy_preset"},
		{"非法 same_site", map[string]interface{}{"cookie_same_site": "nobody"}, "cookie_same_site"},
		{"非法 log_level", map[string]interface{}{"log_level": "SHOUT"}, "log_level"},
		{"非法 page_rewrite", map[string]interface{}{"page_rewrite": "yes"}, "page_rewrite"},
		{"非法 page_sync", map[string]interface{}{"page_sync": "both"}, "page_sync"},
		{"page_cache_ttl 越界", map[string]interface{}{"page_cache_ttl": 61}, "page_cache_ttl"},
		{"page_cache_ttl 负数", map[string]interface{}{"page_cache_ttl": -1}, "page_cache_ttl"},
	}
	for _, tc := range cases {
		body := validAnubisBody()
		for k, v := range tc.patch {
			body[k] = v
		}
		c, rec := newCtx(http.MethodPut, "/anubis/config", jsonBody(t, body), roleAdmin)
		if err := setAnubisConfig(c); err != nil {
			t.Fatalf("%s: handler: %v", tc.name, err)
		}
		msg := errOf(t, rec)
		if msg == "" {
			t.Fatalf("%s: must be rejected, got %s", tc.name, rec.Body.String())
		}
		if !strings.Contains(msg, tc.want) {
			t.Fatalf("%s: error %q must mention %q", tc.name, msg, tc.want)
		}
	}

	// 合法值必须原样落库,不能被静默改写(「保存成功但不生效」是本项目严禁的缺陷)。
	c, rec := newCtx(http.MethodPut, "/anubis/config", jsonBody(t, validAnubisBody()), roleAdmin)
	if err := setAnubisConfig(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if msg := errOf(t, rec); msg != "" {
		t.Fatalf("valid config rejected: %s", msg)
	}
	var acfg db.AnubisConfig
	if err := acfg.Get(); err != nil {
		t.Fatalf("get: %v", err)
	}
	if acfg.Bind != "127.0.0.1:8923" || acfg.DefaultAlgorithm != "fast" ||
		acfg.DefaultDifficulty != 4 || acfg.PageRewrite != "native" ||
		acfg.PageSync != "db" || acfg.CookieSameSite != "None" || !acfg.FailOpen {
		t.Fatalf("persisted config differs from submitted: %+v", acfg)
	}
	// page_cache_ttl=0 是合法用户意图(每请求读盘排障),不得被默认值 1 覆盖。
	body := validAnubisBody()
	body["page_cache_ttl"] = 0
	c, rec = newCtx(http.MethodPut, "/anubis/config", jsonBody(t, body), roleAdmin)
	if err := setAnubisConfig(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if msg := errOf(t, rec); msg != "" {
		t.Fatalf("ttl=0 must be accepted: %s", msg)
	}
	if err := acfg.Get(); err != nil || acfg.PageCacheTtl != 0 {
		t.Fatalf("ttl=0 must stay 0, got %+v err=%v", acfg, err)
	}
}

// TestSetAnubisConfigRequiresAdmin 校验所有写接口都过 isAdmin:注入的用户 HTML 只能
// 由管理员改,与既有拦截页定制同权限模型。
func TestSetAnubisConfigRequiresAdmin(t *testing.T) {
	setupAnubisWeb(t)
	for _, tc := range []struct {
		name string
		call func(echo.Context) error
	}{
		{"getAnubisConfig", getAnubisConfig},
		{"setAnubisConfig", setAnubisConfig},
		{"getAnubisStatus", getAnubisStatus},
		{"restartAnubis", restartAnubis},
		{"resetAnubisKey", resetAnubisKey},
		{"listChallengePages", listChallengePages},
		{"getChallengePage", getChallengePage},
		{"setChallengePage", setChallengePage},
		{"delChallengePage", delChallengePage},
		{"previewChallengePage", previewChallengePage},
	} {
		c, rec := newCtx(http.MethodPost, "/anubis/x", "{}", roleViewer)
		if err := tc.call(c); err != nil {
			t.Fatalf("%s: handler: %v", tc.name, err)
		}
		if msg := errOf(t, rec); msg != "Not allowed" {
			t.Fatalf("%s: non-admin must be refused, got %q", tc.name, rec.Body.String())
		}
	}
	// 越权路径绝不能已经把页面写进了库。
	var p db.WafChallengePage
	if err := p.GetBySite(0); err == nil {
		t.Fatal("non-admin request must not persist a page")
	}
}

// TestValidateChallengePolicyFields 校验策略表单上人机验证字段的后端白名单。
func TestValidateChallengePolicyFields(t *testing.T) {
	good := db.WafPolicy{ChallengeMode: " enforce ", ChallengeDifficulty: 6,
		ChallengeAlgorithm: " SHA256 "}
	if msg := validateChallengePolicyFields(&good); msg != "" {
		t.Fatalf("valid policy rejected: %s", msg)
	}
	if good.ChallengeMode != "enforce" || good.ChallengeAlgorithm != "sha256" {
		t.Fatalf("fields must be normalized in place: %+v", good)
	}
	// 留空的难度/算法合法:语义是「沿用全局默认」,不是「未填」。
	if msg := validateChallengePolicyFields(&db.WafPolicy{ChallengeMode: "off"}); msg != "" {
		t.Fatalf("off with empty extras must pass: %s", msg)
	}
	for _, bad := range []db.WafPolicy{
		{ChallengeMode: "on"},
		{ChallengeMode: ""},
		{ChallengeMode: "enforce", ChallengeDifficulty: 13},
		{ChallengeMode: "enforce", ChallengeDifficulty: -1},
		{ChallengeMode: "enforce", ChallengeAlgorithm: "quantum"},
	} {
		p := bad
		if msg := validateChallengePolicyFields(&p); msg == "" {
			t.Fatalf("policy %+v must be rejected", bad)
		}
	}

	// 豁免表条数与单条长度都要设上限:这些串会内联进每条 Lua 并在每个请求上执行。
	over := strings.Repeat("/p\n", waf.MaxExemptEntries+1)
	p := db.WafPolicy{ChallengeMode: "enforce", ChallengeExemptPaths: over}
	if msg := validateChallengePolicyFields(&p); msg == "" {
		t.Fatalf("more than %d exempt paths must be rejected", waf.MaxExemptEntries)
	}
	// 空行与 # 注释不计入条数,必须与渲染侧 splitList 的口径一致,否则 UI 与后端
	// 会对同一段输入给出不同结论。
	lines := strings.Repeat("#c\n\n", waf.MaxExemptEntries+2)
	p = db.WafPolicy{ChallengeMode: "enforce", ChallengeExemptUA: lines}
	if msg := validateChallengePolicyFields(&p); msg != "" {
		t.Fatalf("blank/comment lines must not count as entries: %s", msg)
	}
	p = db.WafPolicy{ChallengeMode: "enforce",
		ChallengeExemptIP: strings.Repeat("x", waf.MaxExemptEntryChars+1)}
	if msg := validateChallengePolicyFields(&p); msg == "" {
		t.Fatalf("oversize single entry must be rejected")
	}
}

// TestSetChallengePagePlaceholderRequired 是方案点名的断言:custom 模板缺任一占位符
// 都必须拒存。缺了它,改写层会把 Anubis 的 challenge 数据整段丢掉,PoW 永远解不完,
// 而用户在后台看到的却是「保存成功」。
func TestSetChallengePagePlaceholderRequired(t *testing.T) {
	setupAnubisWeb(t)

	for _, tpl := range []string{
		`<html><head>{{ANUBIS_HEAD}}</head><body>{{ANUBIS_BODY}}</body></html>`,
		"",
		`<html><body>{{ANUBIS_BODY}}</body></html>`,
		`<html><head>{{ANUBIS_HEAD}}</head></html>`,
		`{{anubis_head}}{{anubis_body}}`, // 大小写敏感:占位符是固定字面量
	} {
		if tpl == `<html><head>{{ANUBIS_HEAD}}</head><body>{{ANUBIS_BODY}}</body></html>` {
			continue
		}
		c, rec := newCtx(http.MethodPut, "/anubis/page",
			jsonBody(t, pageBody(0, "custom", tpl, "t")), roleAdmin)
		if err := setChallengePage(c); err != nil {
			t.Fatalf("handler: %v", err)
		}
		msg := errOf(t, rec)
		if msg == "" {
			t.Fatalf("template %q must be rejected", tpl)
		}
		if !strings.Contains(msg, "ANUBIS_HEAD") || !strings.Contains(msg, "ANUBIS_BODY") {
			t.Fatalf("error must name both placeholders: %q", msg)
		}
	}

	// 完整占位符 → 收下,且磁盘上立刻能看到新内容(同步落盘是「≤1s 生效」的前提)。
	const tpl = `<html><head>{{ANUBIS_HEAD}}</head><body>{{ANUBIS_BODY}}{{TITLE}}</body></html>`
	c, rec := newCtx(http.MethodPut, "/anubis/page",
		jsonBody(t, pageBody(0, "custom", tpl, "品牌页")), roleAdmin)
	if err := setChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if msg := errOf(t, rec); msg != "" {
		t.Fatalf("valid custom template rejected: %s", msg)
	}
	out := decodeJSON(t, rec)
	path, _ := out["path"].(string)
	if path == "" {
		t.Fatalf("response must report the disk path, got %v", out)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("page file must exist right after save: %v", err)
	}
	// custom 模式磁盘上就是模板本身,占位符原样保留(替换发生在 Lua 运行时)。
	if string(data) != tpl+"\n" && !strings.Contains(string(data), "{{ANUBIS_HEAD}}") {
		t.Fatalf("custom template must be stored verbatim:\n%s", data)
	}
	if !strings.Contains(string(data), "{{ANUBIS_BODY}}") {
		t.Fatalf("custom template lost the body placeholder:\n%s", data)
	}
	// 磁盘页里绝不能出现 OM:HEAD 之类的 native 锚点 —— 那是 native 模式的产物形态。
	if strings.Contains(string(data), "OM:HEAD") {
		t.Fatalf("custom page must not be wrapped in native section markers:\n%s", data)
	}
}

// TestSetChallengePageInputGuards 校验页面表单的其余拒收条件。
func TestSetChallengePageInputGuards(t *testing.T) {
	dir := setupAnubisWeb(t)
	_ = dir

	// mode 白名单。
	c, rec := newCtx(http.MethodPut, "/anubis/page",
		jsonBody(t, pageBody(0, "hybrid", "", "x")), roleAdmin)
	if err := setChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if msg := errOf(t, rec); !strings.Contains(msg, "mode") {
		t.Fatalf("unknown mode must be rejected, got %q", msg)
	}

	// site_id 必须真实存在:否则磁盘上会出现一个永远命中不到的孤儿页。
	c, rec = newCtx(http.MethodPut, "/anubis/page",
		jsonBody(t, pageBody(4242, "native", "", "x")), roleAdmin)
	if err := setChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if msg := errOf(t, rec); !strings.Contains(msg, "4242") {
		t.Fatalf("missing site must be reported by id, got %q", msg)
	}

	// 标题超长拒收(varchar(128) 会被数据库静默截断,不如直接拒绝)。
	c, rec = newCtx(http.MethodPut, "/anubis/page",
		jsonBody(t, pageBody(0, "native", "", strings.Repeat("标", 129))), roleAdmin)
	if err := setChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if msg := errOf(t, rec); msg == "" {
		t.Fatal("oversize title must be rejected")
	}

	// 各字段合计体积上限。
	c, rec = newCtx(http.MethodPut, "/anubis/page", jsonBody(t, map[string]interface{}{
		"site_id": 0, "enabled": true, "mode": "native",
		"css": strings.Repeat("a", waf.MaxPageTotalBytes+1),
	}), roleAdmin)
	if err := setChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if msg := errOf(t, rec); msg == "" {
		t.Fatal("oversize page must be rejected")
	}

	// custom 模板单字段上限(比合计上限更严,方便定位)。
	c, rec = newCtx(http.MethodPut, "/anubis/page", jsonBody(t, map[string]interface{}{
		"site_id": 0, "enabled": true, "mode": "custom",
		"template": "{{ANUBIS_HEAD}}{{ANUBIS_BODY}}" +
			strings.Repeat("t", waf.MaxPageTemplateBytes),
	}), roleAdmin)
	if err := setChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if msg := errOf(t, rec); msg == "" {
		t.Fatal("oversize custom template must be rejected")
	}
}

// TestGetChallengePageDefaults 校验「不存在」不是错误:返回一份可直接编辑的默认表单,
// 前端因此不需要为新建/编辑写两套逻辑。
func TestGetChallengePageDefaults(t *testing.T) {
	setupAnubisWeb(t)
	c, rec := newCtx(http.MethodGet, "/anubis/page?site_id=0", "", roleAdmin)
	if err := getChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	out := decodeJSON(t, rec)
	if msg, ok := out["error"].(string); ok && msg != "" {
		t.Fatalf("missing page must not be an error: %s", msg)
	}
	if existing, _ := out["existing"].(bool); existing {
		t.Fatal("existing must be false for a fresh page")
	}
	page, _ := out["page"].(map[string]interface{})
	if page == nil {
		t.Fatalf("no page payload: %v", out)
	}
	if mode, _ := page["mode"].(string); mode != "native" {
		t.Fatalf("default mode must be native, got %v", page["mode"])
	}
	if name, _ := page["site_name"].(string); name != "全局默认" {
		t.Fatalf("site 0 must be labelled 全局默认, got %q", name)
	}
	if used, _ := page["fields_used"].(string); used != "native" {
		t.Fatalf("fields_used must tell the UI which fields take effect, got %q", used)
	}

	// site_id 非法要报错,而不是静默当成全局页去覆盖全局配置。
	c, rec = newCtx(http.MethodGet, "/anubis/page?site_id=abc", "", roleAdmin)
	if err := getChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if msg := errOf(t, rec); msg == "" {
		t.Fatal("non numeric site_id must be rejected")
	}
}

// TestSetPageNoReload 是「实时生效」的架构保证,也是本节最重要的一条回归:
// 保存挑战页只允许写磁盘 HTML,绝不能触发同步链路(那会带来 reload 与进程重启)。
func TestSetPageNoReload(t *testing.T) {
	dir := setupAnubisWeb(t)

	node := db.WafNode{Name: "local", ConfigDir: filepath.Join(dir, "conf"), Enabled: true}
	if err := node.Insert(); err != nil {
		t.Fatalf("node: %v", err)
	}
	site := db.Site{Name: "s9", Domains: `["h.example.com"]`}
	if err := site.Insert(); err != nil {
		t.Fatalf("site: %v", err)
	}
	pol := db.WafPolicy{Name: "p9", Enabled: true, ChallengeMode: "enforce"}
	if err := pol.Insert(); err != nil {
		t.Fatalf("policy: %v", err)
	}
	bind := db.WafSiteBinding{SiteId: site.ID, NodeId: node.ID, PolicyId: pol.ID, Enabled: true}
	if err := bind.Insert(); err != nil {
		t.Fatalf("binding: %v", err)
	}

	// Sync 的每个分支都会调 Ensure 钩子(含指纹未变的早退分支),因此它是
	// 「有没有发生过同步」最灵敏的探针。
	var ensures, reloads int32
	waf.SetAnubis(func() error { atomic.AddInt32(&ensures, 1); return nil })
	waf.SetReload(func() error { atomic.AddInt32(&reloads, 1); return nil })

	st, err := waf.Sync(node)
	if err != nil {
		t.Fatalf("baseline sync: %v", err)
	}
	baseFp, baseAt := st.Fingerprint, st.SyncedAt
	if atomic.LoadInt32(&ensures) != 1 || atomic.LoadInt32(&reloads) != 1 {
		t.Fatalf("baseline sync must reload once and ensure once: ensures=%d reloads=%d",
			ensures, reloads)
	}

	// 保存全局挑战页:必须同步落盘,且不得再进同步链路。
	c, rec := newCtx(http.MethodPut, "/anubis/page",
		jsonBody(t, pageBody(0, "native", "", "保存后的标题")), roleAdmin)
	if err := setChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if msg := errOf(t, rec); msg != "" {
		t.Fatalf("page save failed: %s", msg)
	}
	// 给一个可能存在的异步 triggerWafSync 留出运行时间,再断言计数器没动。
	time.Sleep(200 * time.Millisecond)
	if got := atomic.LoadInt32(&ensures); got != 1 {
		t.Fatalf("saving a page must not run the sync pipeline (ensure calls %d)", got)
	}
	if got := atomic.LoadInt32(&reloads); got != 1 {
		t.Fatalf("saving a page must not reload openresty (reload calls %d)", got)
	}

	after := db.WafSyncState{}
	if err := after.GetByNode(node.ID); err != nil {
		t.Fatalf("state: %v", err)
	}
	if after.Fingerprint != baseFp || !after.SyncedAt.Equal(baseAt) {
		t.Fatalf("sync state moved: fp %s->%s, synced_at %s->%s",
			baseFp, after.Fingerprint, baseAt, after.SyncedAt)
	}

	// 与此同时,磁盘上的产物必须已经是新内容 —— 这才是「零 reload 也零等待」。
	// native 模式的 HTML 只放锚点,title 由同目录 index.lua 携带给改写层。
	idx, err := os.ReadFile(filepath.Join(util.HumanPageDir, "index.lua"))
	if err != nil {
		t.Fatalf("pages index must be on disk synchronously: %v", err)
	}
	if !strings.Contains(string(idx), "保存后的标题") {
		t.Fatalf("index.lua not updated:\n%s", idx)
	}
	if !strings.Contains(string(idx), `rewrite = "native"`) {
		t.Fatalf("index.lua must carry the rewrite mode:\n%s", idx)
	}

	// 删除定制页同样只走磁盘,不碰同步链路。
	c, rec = newCtx(http.MethodDelete, "/anubis/page?site_id=0", "", roleAdmin)
	if err := delChallengePage(c); err != nil {
		t.Fatalf("delete handler: %v", err)
	}
	if msg := errOf(t, rec); msg != "" {
		t.Fatalf("page delete failed: %s", msg)
	}
	time.Sleep(200 * time.Millisecond)
	if got := atomic.LoadInt32(&ensures); got != 1 {
		t.Fatalf("deleting a page must not run the sync pipeline (ensure calls %d)", got)
	}
	if _, err := os.Stat(waf.ChallengePagePath(0)); !os.IsNotExist(err) {
		t.Fatalf("deleted page must be pruned from disk, stat err=%v", err)
	}
}

// TestSetChallengePageWarnsWhenRewriteOff 覆盖一个静默失效场景:改写层整体关掉时,
// 页面存了库但磁盘上不会有文件,必须把这句话回给前端,而不是让用户猜。
func TestSetChallengePageWarnsWhenRewriteOff(t *testing.T) {
	setupAnubisWeb(t)
	acfg := db.AnubisConfig{}
	if err := acfg.Get(); err != nil {
		t.Fatalf("get config: %v", err)
	}
	acfg.PageRewrite = "off"
	if err := acfg.Save(); err != nil {
		t.Fatalf("save config: %v", err)
	}

	c, rec := newCtx(http.MethodPut, "/anubis/page",
		jsonBody(t, pageBody(0, "native", "", "关掉改写时的标题")), roleAdmin)
	if err := setChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	out := decodeJSON(t, rec)
	if msg, ok := out["error"].(string); ok && msg != "" {
		t.Fatalf("save must still succeed: %s", msg)
	}
	if path, _ := out["path"].(string); path != "" {
		t.Fatalf("path must be empty when rewrite is off, got %q", path)
	}
	warning, _ := out["warning"].(string)
	if !strings.Contains(warning, "page_rewrite") {
		t.Fatalf("response must warn about the disabled rewrite layer: %v", out)
	}
	if _, err := os.Stat(waf.ChallengePagePath(0)); !os.IsNotExist(err) {
		t.Fatalf("rewrite off must produce no disk page, stat err=%v", err)
	}
}

// TestPreviewChallengePage 覆盖预览:它不依赖 Anubis 进程,但必须复用与 Lua 侧
// 相同的改写规则,尤其不能丢掉 PoW 依赖的 JSONScript 锚点。
func TestPreviewChallengePage(t *testing.T) {
	setupAnubisWeb(t)

	c, rec := newCtx(http.MethodPost, "/anubis/page/preview", jsonBody(t, map[string]interface{}{
		"mode": "native", "title": "人工核验中", "css": "#status{color:red}",
		"head_html": `<meta name="om" content="1">`,
		"body_top":  `<p id="om-top">top</p>`,
		"body_foot": `<p id="om-foot">foot</p>`,
	}), roleAdmin)
	if err := previewChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	out := decodeJSON(t, rec)
	if msg, ok := out["error"].(string); ok && msg != "" {
		t.Fatalf("preview failed: %s", msg)
	}
	html, _ := out["html"].(string)
	for _, want := range []string{
		"人工核验中", `id="om-challenge-css"`, "#status{color:red}",
		`name="om"`, `id="om-top"`, `id="om-foot"`,
		`id="anubis_challenge"`, `id="anubis_version"`, `id="progress"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("preview lost %q:\n%s", want, html)
		}
	}
	if strings.Count(strings.ToLower(html), "<title>") != 1 {
		t.Fatalf("preview must keep exactly one <title>:\n%s", html)
	}
	// 用户 CSS 必须排在 Anubis 自带样式之后,同优先级选择器才覆盖得到。
	if strings.Index(html, "om-challenge-css") < strings.Index(html, "#anubis_logo") {
		t.Fatalf("user css must come after the engine's own style:\n%s", html)
	}
	if d, _ := out["disclaimer"].(string); !strings.Contains(d, "预览仅供样式参考") {
		t.Fatalf("preview must be labelled as style-only sample: %v", out)
	}

	// custom 模式:占位符必须被替换掉,不能把字面量吐给浏览器。
	c, rec = newCtx(http.MethodPost, "/anubis/page/preview", jsonBody(t, map[string]interface{}{
		"mode":     "custom",
		"template": `<html><head>{{ANUBIS_HEAD}}</head><body>{{ANUBIS_BODY}}{{HOST}}</body></html>`,
	}), roleAdmin)
	if err := previewChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	out = decodeJSON(t, rec)
	html, _ = out["html"].(string)
	if strings.Contains(html, "{{ANUBIS_HEAD}}") || strings.Contains(html, "{{ANUBIS_BODY}}") {
		t.Fatalf("placeholders must be substituted:\n%s", html)
	}
	if !strings.Contains(html, "anubis_challenge") || !strings.Contains(html, "bar-inner") {
		t.Fatalf("extracted head/body inner content must be present:\n%s", html)
	}

	// 缺占位符的模板在预览阶段就该被拒,而不是等保存时才说。
	c, rec = newCtx(http.MethodPost, "/anubis/page/preview", jsonBody(t, map[string]interface{}{
		"mode": "custom", "template": "<html><body>x</body></html>",
	}), roleAdmin)
	if err := previewChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if msg := errOf(t, rec); msg == "" {
		t.Fatal("preview must apply the same placeholder rule as save")
	}
}

// TestGetNativeChallengePageHeaders 校验控制面取原始页时的两个契约头。
// Accept-Encoding: gzip 不是性能优化 —— Anubis 在缺它时以 1/64 概率直接返回
// 「不支持 gzip」的 DENY 页;X-Real-IP 缺失则 check 类端点会 500。
func TestGetNativeChallengePageHeaders(t *testing.T) {
	setupAnubisWeb(t)

	var gotUA, gotRealIP, gotEncoding string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotRealIP = r.Header.Get("X-Real-IP")
		gotEncoding = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<html><head><title>native</title></head><body id="top"></body></html>`)
	}))
	defer srv.Close()

	acfg := db.AnubisConfig{}
	if err := acfg.Get(); err != nil {
		t.Fatalf("get config: %v", err)
	}
	acfg.Bind = strings.TrimPrefix(srv.URL, "http://")
	if err := acfg.Save(); err != nil {
		t.Fatalf("save config: %v", err)
	}

	c, rec := newCtx(http.MethodGet, "/anubis/page/native", "", roleAdmin)
	if err := getNativeChallengePage(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	out := decodeJSON(t, rec)
	html, _ := out["html"].(string)
	if !strings.Contains(html, "native") {
		t.Fatalf("html not returned: %v", out)
	}
	if !strings.Contains(gotEncoding, "gzip") {
		t.Fatalf("request must advertise gzip (1/64 random DENY otherwise), got %q", gotEncoding)
	}
	if gotRealIP != "127.0.0.1" {
		t.Fatalf("X-Real-IP must be set, got %q", gotRealIP)
	}
	if !strings.Contains(gotUA, "openresty-manager") {
		t.Fatalf("request should be identifiable, got %q", gotUA)
	}
}

// TestGetAnubisStatusShape 校验状态接口把「页面真相源」一并回给前端:
// page_sync=disk 时 UI 要指名磁盘路径,否则就会变成「保存了怎么没变」的工单。
func TestGetAnubisStatusShape(t *testing.T) {
	setupAnubisWeb(t)
	c, rec := newCtx(http.MethodGet, "/anubis/status", "", roleAdmin)
	if err := getAnubisStatus(c); err != nil {
		t.Fatalf("handler: %v", err)
	}
	out := decodeJSON(t, rec)
	for _, k := range []string{"status", "page_dir", "asset_dir", "rewrite", "page_sync"} {
		if _, ok := out[k]; !ok {
			t.Fatalf("status response missing %q: %v", k, out)
		}
	}
	if pd, _ := out["page_dir"].(string); pd != util.HumanPageDir {
		t.Fatalf("page_dir must reflect the effective directory, got %q want %q", pd, util.HumanPageDir)
	}
	if _, ok := out["status"].(map[string]interface{}); !ok {
		t.Fatalf("status must be an object: %v", out["status"])
	}
}
