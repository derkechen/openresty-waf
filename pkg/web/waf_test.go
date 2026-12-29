package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"om/pkg/db"
	"om/pkg/rules"

	"github.com/labstack/echo/v4"
)

// embeddedRuleCount 返回 go:embed 内嵌规则库(不含外部目录)的规则条数。
// 播种测试用它作为期望值,避免再依赖已删除的硬编码 presetRules()。
func embeddedRuleCount(t *testing.T) int {
	t.Helper()
	lib, err := rules.Load("")
	if err != nil {
		t.Fatalf("load rule library: %v", err)
	}
	return len(lib)
}

// TestAddWafRuleFlow exercises the new two-step flow: add a global rule to the
// library, then have a policy reference it. Only after both library.enabled and
// link.enabled are true should the syncer render the rule file.
func TestAddWafRuleFlow(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = db.Close() }()

	node := db.WafNode{Name: "local", Enabled: true, ConfigDir: filepath.Join(dir, "lua")}
	if err := node.Insert(); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	pol := db.WafPolicy{Name: "std", Enabled: true, CCWindow: 60, CCThreshold: 300, CCBlockTime: 300}
	if err := pol.Insert(); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	site := db.Site{Name: "demo", Domains: `["a.example.com"]`}
	if err := site.Insert(); err != nil {
		t.Fatalf("seed site: %v", err)
	}
	bind := db.WafSiteBinding{SiteId: site.ID, NodeId: node.ID, PolicyId: pol.ID, Enabled: true}
	if err := bind.Insert(); err != nil {
		t.Fatalf("seed bind: %v", err)
	}

	e := echo.New()
	ag := e.Group("/api/v1/admin")
	ag.POST("/waf/rules", addWafRule)
	ag.GET("/waf/rules", getWafRules)
	ag.POST("/waf/policy-rules", addPolicyRules)

	// 1) 新增全局规则(不再选策略),返回体带 id。
	content := "if waf.startWith(waf.uri, \"/admin/\") then return waf.RULE_BLOCK end\nreturn false"
	b, _ := json.Marshal(map[string]any{"name": "deny-admin", "content": content, "enabled": true})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/waf/rules", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "\"error\"") {
		t.Fatalf("add rule failed: %d %s", rec.Code, rec.Body.String())
	}
	var addResp struct {
		Id uint `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &addResp)
	if addResp.Id == 0 {
		t.Fatalf("add rule returned no id: %s", rec.Body.String())
	}

	// 2) 让策略引用该规则并启用。
	lb, _ := json.Marshal(map[string]any{"policy_id": pol.ID, "rule_ids": []uint{addResp.Id}, "enabled": true})
	lreq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/waf/policy-rules", bytes.NewReader(lb))
	lreq.Header.Set("Content-Type", "application/json")
	lrec := httptest.NewRecorder()
	e.ServeHTTP(lrec, lreq)
	if lrec.Code != http.StatusOK || strings.Contains(lrec.Body.String(), "\"error\"") {
		t.Fatalf("link failed: %d %s", lrec.Code, lrec.Body.String())
	}

	// 3) 列表回读:全局规则库应含该规则。
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/admin/waf/rules", nil)
	rec2 := httptest.NewRecorder()
	e.ServeHTTP(rec2, req2)
	var out struct {
		Rules []db.WafRule `json:"rules"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &out); err != nil {
		t.Fatalf("list decode: %v body=%s", err, rec2.Body.String())
	}
	if len(out.Rules) != 1 || out.Rules[0].Name != "deny-admin" || !out.Rules[0].Enabled {
		t.Fatalf("bound fields mismatch: %+v", out.Rules)
	}

	// 4) 等待异步 triggerWafSync 落盘,断言渲染出带域限定 guard 的 custom 文件。
	var rendered string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		candidates, _ := filepath.Glob(filepath.Join(node.ConfigDir, "om_waf", "rules", "custom-*.lua"))
		for _, p := range candidates {
			data, err := os.ReadFile(p)
			if err == nil && strings.Contains(string(data), "waf.startWith") {
				rendered = string(data)
				break
			}
		}
		if rendered != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if rendered == "" {
		t.Fatalf("custom rule not rendered after add+link")
	}
	if !strings.Contains(rendered, "__om_domains = {\"a.example.com\"}") {
		t.Fatalf("rendered rule missing host guard:\n%s", rendered)
	}
}

// TestWafRuleValidation guards the specific reported failure mode: submitting an
// empty rule (no name / no content) must not silently insert a broken record that
// renders into a no-op lua file. Policy ownership is no longer validated here.
func TestWafRuleValidation(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = db.Close() }()

	e := echo.New()
	ag := e.Group("/api/v1/admin")
	ag.POST("/waf/rules", addWafRule)

	cases := []struct {
		name string
		body map[string]any
		want string
	}{
		{"empty name", map[string]any{"content": "return false"}, "规则名称不能为空"},
		{"empty content", map[string]any{"name": "x", "content": "   "}, "规则内容不能为空"},
	}
	for _, tc := range cases {
		b, _ := json.Marshal(tc.body)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/waf/rules", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("case %q: response %q missing %q", tc.name, rec.Body.String(), tc.want)
		}
	}

	var count int64
	if err := db.Db.Model(&db.WafRule{}).Count(&count).Error; err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Fatalf("invalid submissions leaked %d rows", count)
	}
}

// TestSeedDefaultPolicyAndRules verifies the library is seeded as global rules
// (library-disabled by default) and the default policy references them all,
// idempotently surviving a second call.
func TestSeedDefaultPolicyAndRules(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = db.Close() }()

	seedDefaultPolicyAndRules()
	seedDefaultPolicyAndRules() // idempotency

	want := embeddedRuleCount(t)
	if want < 20 {
		t.Fatalf("rule library shrank to %d; expected at least 20 common WAF rules", want)
	}

	var libRules []db.WafRule
	if err := db.Db.Find(&libRules).Error; err != nil {
		t.Fatalf("list global rules: %v", err)
	}
	if len(libRules) != want {
		t.Fatalf("want %d global rules, got %d", want, len(libRules))
	}
	for _, r := range libRules {
		if r.Enabled {
			t.Errorf("preset rule %q should be library-disabled by default", r.Name)
		}
		if strings.TrimSpace(r.Content) == "" {
			t.Errorf("preset rule %q has empty content", r.Name)
		}
	}

	var pol db.WafPolicy
	if err := db.Db.First(&pol, "name = ?", "默认策略").Error; err != nil {
		t.Fatalf("load default policy: %v", err)
	}
	links, err := (&db.WafPolicyRule{}).GetByPolicy(pol.ID)
	if err != nil {
		t.Fatalf("list links: %v", err)
	}
	if len(links) != want {
		t.Fatalf("want default policy to reference %d rules, got %d", want, len(links))
	}
	for _, l := range links {
		if l.Enabled {
			t.Errorf("seeded link to rule %d should be disabled by default", l.RuleId)
		}
	}
}

// TestPresetRulesRenderClean: 启用「库级 + 关联级」两层后,预置规则应实际产出
// 含域限定 guard 的 lua 文件,避免未来 DSL/渲染器修改默默让内置模板失效。
func TestPresetRulesRenderClean(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = db.Close() }()

	seedDefaultPolicyAndRules()
	var pol db.WafPolicy
	if err := db.Db.First(&pol, "name = ?", "默认策略").Error; err != nil {
		t.Fatalf("load policy: %v", err)
	}
	if err := db.Db.Model(&db.WafRule{}).Where("1 = 1").
		Update("enabled", true).Error; err != nil {
		t.Fatalf("enable global rules: %v", err)
	}
	if err := db.Db.Model(&db.WafPolicyRule{}).Where("policy_id = ?", pol.ID).
		Update("enabled", true).Error; err != nil {
		t.Fatalf("enable links: %v", err)
	}

	node := db.WafNode{Name: "local", Enabled: true, ConfigDir: filepath.Join(dir, "lua")}
	if err := node.Insert(); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	site := db.Site{Name: "demo", Domains: `["a.example.com"]`}
	if err := site.Insert(); err != nil {
		t.Fatalf("seed site: %v", err)
	}
	bind := db.WafSiteBinding{SiteId: site.ID, NodeId: node.ID, PolicyId: pol.ID, Enabled: true}
	if err := bind.Insert(); err != nil {
		t.Fatalf("seed bind: %v", err)
	}

	e := echo.New()
	ag := e.Group("/api/v1/admin")
	ag.POST("/waf/sync", syncWaf)
	body, _ := json.Marshal(map[string]any{"node_id": node.ID})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/waf/sync", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync status %d body %s", rec.Code, rec.Body.String())
	}

	want := embeddedRuleCount(t)
	files, _ := filepath.Glob(filepath.Join(node.ConfigDir, "om_waf", "rules", "custom-*.lua"))
	if len(files) != want {
		t.Fatalf("want %d custom rule files, got %d", want, len(files))
	}
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		if !strings.Contains(string(data), "__om_domains") {
			t.Fatalf("file %s missing host-scope guard", p)
		}
	}

	markers := map[string]string{
		"brute-force": "brute-force-login:",
		"dyn-protect": "dyn-protect-",
		"blocked":     "blocked-",
		"sqli":        "union select",
		"xss":         "<script",
		"log4j":       "${jndi:",
		"thinkphp":    "invokefunction",
	}
	joined := strings.Builder{}
	for _, p := range files {
		b, _ := os.ReadFile(p)
		joined.Write(b)
		joined.WriteByte('\n')
	}
	blob := joined.String()
	for name, m := range markers {
		if !strings.Contains(blob, m) {
			t.Errorf("preset rule marker %q not found in rendered files", name)
		}
	}
}

// TestSeedRulesFallbackToExistingPolicy 复现线上现场:旧部署已经建了一个不叫
// “默认策略”的策略(如“基础防护”)。新模型下 seed 应把库规则作为全局资产播种,
// 并让既有策略回落引用它们,而不是直接 return 导致规则页空。
func TestSeedRulesFallbackToExistingPolicy(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = db.Close() }()

	legacy := db.WafPolicy{Name: "基础防护", Enabled: true, CCWindow: 60, CCThreshold: 120, CCBlockTime: 300}
	if err := legacy.Insert(); err != nil {
		t.Fatalf("insert legacy policy: %v", err)
	}

	seedDefaultPolicyAndRules()

	// 不应新建「默认策略」。
	var defCount int64
	if err := db.Db.Model(&db.WafPolicy{}).Where("name = ?", "默认策略").Count(&defCount).Error; err != nil {
		t.Fatalf("count default: %v", err)
	}
	if defCount != 0 {
		t.Fatalf("seed should not create 默认策略 when another policy exists, got %d", defCount)
	}

	want := embeddedRuleCount(t)
	links, err := (&db.WafPolicyRule{}).GetByPolicy(legacy.ID)
	if err != nil {
		t.Fatalf("list legacy links: %v", err)
	}
	if len(links) != want {
		t.Fatalf("want %d links under fallback policy, got %d", want, len(links))
	}

	// 幂等:再跑一次,库规则与关联都不重复。
	seedDefaultPolicyAndRules()
	var libCount int64
	if err := db.Db.Model(&db.WafRule{}).Count(&libCount).Error; err != nil {
		t.Fatalf("count lib: %v", err)
	}
	if int(libCount) != want {
		t.Fatalf("second seed leaked duplicate global rules: %d", libCount)
	}
	links2, _ := (&db.WafPolicyRule{}).GetByPolicy(legacy.ID)
	if len(links2) != want {
		t.Fatalf("second seed leaked duplicate links: %d", len(links2))
	}
}

// TestMigrateRulesToLibrary 复现旧部署:waf_rule 带 policy_id 列。迁移应把这些
// 归属关系转成 waf_policy_rule 关联记录(保留 enabled),且幂等(重复运行不翻倍)。
func TestMigrateRulesToLibrary(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = db.Close() }()

	pol := db.WafPolicy{Name: "std", Enabled: true}
	if err := pol.Insert(); err != nil {
		t.Fatalf("seed policy: %v", err)
	}

	// 新库默认无 policy_id 列;手动补列并塞入带归属的旧规则,模拟升级前现场。
	if err := db.Db.Exec("ALTER TABLE waf_rules ADD COLUMN policy_id INTEGER DEFAULT 0").Error; err != nil {
		t.Fatalf("alter add policy_id: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := db.Db.Exec(
			"INSERT INTO waf_rules (name, kind, enabled, policy_id, created_at, updated_at) VALUES (?, ?, ?, ?, datetime('now'), datetime('now'))",
			fmt.Sprintf("legacy-rule-%d", i), "lua", 1, pol.ID,
		).Error; err != nil {
			t.Fatalf("insert legacy rule: %v", err)
		}
	}

	migrateRulesToLibrary()

	links, err := (&db.WafPolicyRule{}).GetByPolicy(pol.ID)
	if err != nil {
		t.Fatalf("list links: %v", err)
	}
	if len(links) != 3 {
		t.Fatalf("want 3 migrated links, got %d", len(links))
	}
	for _, l := range links {
		if !l.Enabled {
			t.Errorf("migrated link to rule %d should preserve enabled=true", l.RuleId)
		}
	}

	// 幂等:再跑一次不应重复搬运(关联表非空即短路)。
	migrateRulesToLibrary()
	links2, _ := (&db.WafPolicyRule{}).GetByPolicy(pol.ID)
	if len(links2) != 3 {
		t.Fatalf("second migrate changed link count: %d", len(links2))
	}
}
