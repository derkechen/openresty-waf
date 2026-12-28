package web

import (
	"bytes"
	"encoding/json"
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

// TestAddWafRuleFlow exercises add/update/delete of a WafRule against a real
// SQLite DB and asserts the syncer actually renders the rule file. This is a
// regression guard for the reported "custom rule add" breakage.
func TestAddWafRuleFlow(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = db.Close() }()

	// Seed a node + policy + site + binding so rendering has real inputs.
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
	ag.PUT("/waf/rules", setWafRule)
	ag.DELETE("/waf/rules", delWafRules)
	ag.GET("/waf/rules", getWafRules)

	body := map[string]any{
		"policy_id":    pol.ID,
		"name":         "deny-admin",
		"stage":        "request",
		"threat_level": "high",
		"content":      "if waf.startWith(waf.uri, \"/admin/\") then return waf.RULE_BLOCK end\nreturn false",
		"enabled":      true,
	}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/waf/rules", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("add status: %d body: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "\"error\"") {
		t.Fatalf("add returned error: %s", rec.Body.String())
	}

	// List rules back and validate fields.
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/admin/waf/rules", nil)
	rec2 := httptest.NewRecorder()
	e.ServeHTTP(rec2, req2)
	var out struct {
		Rules []db.WafRule `json:"rules"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &out); err != nil {
		t.Fatalf("list decode: %v body=%s", err, rec2.Body.String())
	}
	if len(out.Rules) != 1 {
		t.Fatalf("want 1 rule, got %d", len(out.Rules))
	}
	got := out.Rules[0]
	if got.PolicyId != pol.ID || got.Name != "deny-admin" || got.ThreatLevel != "high" || !got.Enabled {
		t.Fatalf("bound fields mismatch: %+v", got)
	}
	if !strings.Contains(got.Content, "waf.startWith") {
		t.Fatalf("content lost: %+v", got)
	}

	// Wait for the async triggerWafSync to run and assert the rule lands on disk.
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
		t.Fatalf("custom rule not rendered after add")
	}
	if !strings.Contains(rendered, "__om_domains = {\"a.example.com\"}") {
		t.Fatalf("rendered rule missing host guard:\n%s", rendered)
	}
}

// TestWafRuleValidation guards the specific reported failure mode: submitting
// an empty rule (no policy / no name / no content) must not silently insert a
// broken record that renders into a no-op lua file.
func TestWafRuleValidation(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = db.Close() }()

	pol := db.WafPolicy{Name: "p1", Enabled: true, CCWindow: 60, CCThreshold: 100, CCBlockTime: 60}
	if err := pol.Insert(); err != nil {
		t.Fatalf("seed policy: %v", err)
	}

	e := echo.New()
	ag := e.Group("/api/v1/admin")
	ag.POST("/waf/rules", addWafRule)

	cases := []struct {
		name string
		body map[string]any
		want string
	}{
		{"missing policy", map[string]any{"name": "x", "content": "return false"}, "必须选择所属策略"},
		{"unknown policy", map[string]any{"policy_id": 999, "name": "x", "content": "return false"}, "不存在"},
		{"empty name", map[string]any{"policy_id": pol.ID, "content": "return false"}, "规则名称不能为空"},
		{"empty content", map[string]any{"policy_id": pol.ID, "name": "x", "content": "   "}, "Lua 规则内容不能为空"},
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

	// After all rejects, no rule should be persisted.
	var count int64
	if err := db.Db.Model(&db.WafRule{}).Count(&count).Error; err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Fatalf("invalid submissions leaked %d rows", count)
	}
}

// TestSeedDefaultPolicyAndRules verifies all preset rules are seeded exactly once,
// disabled by default, and survive a second call without duplicating (important
// for container restarts and for future presetRules expansion).
func TestSeedDefaultPolicyAndRules(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = db.Close() }()

	seedDefaultPolicyAndRules()
	seedDefaultPolicyAndRules() // idempotency

	var pols []db.WafPolicy
	if err := db.Db.Where("name = ?", "默认策略").Find(&pols).Error; err != nil {
		t.Fatalf("list policies: %v", err)
	}
	if len(pols) != 1 {
		t.Fatalf("want 1 default policy, got %d", len(pols))
	}
	dbRules, err := (&db.WafRule{}).GetByPolicy(pols[0].ID)
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	want := embeddedRuleCount(t)
	if len(dbRules) != want {
		t.Fatalf("want %d preset rules, got %d", want, len(dbRules))
	}
	if want < 20 {
		t.Fatalf("rule library shrank to %d; expected at least 20 common WAF rules", want)
	}
	for _, r := range dbRules {
		if r.Enabled {
			t.Errorf("preset rule %q should be disabled", r.Name)
		}
		if strings.TrimSpace(r.Content) == "" {
			t.Errorf("preset rule %q has empty content", r.Name)
		}
	}
}

// TestPresetRulesRenderClean: 确保默认播种的 4 条规则在启用后能实际产出 lua
// 文件且包含 guard,避免未来 DSL/渲染器修改默默把内置模板失效。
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
	if err := db.Db.Model(&db.WafRule{}).Where("policy_id = ?", pol.ID).
		Update("enabled", true).Error; err != nil {
		t.Fatalf("enable rules: %v", err)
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

	// 全部预置规则启用后,应在 om_waf/rules/ 下产出同数目的 custom-*.lua,
	// 且每条都包含 __om_domains 域限定 guard。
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

	// 关键特征片段仍需保留(确保后续 DSL/渲染器修改不会默默失效模板)。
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
// “默认策略”的策略(如“基础防护”)。新镜像升级后 seed 应回落到这个策略上,把
// 参考规则补种进去,而不是直接 return 导致规则页空。旧版行为会回归。
func TestSeedRulesFallbackToExistingPolicy(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = db.Close() }()

	// 先建一个不叫「默认策略」的旧策略,模拟已部署实例的现场。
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

	// 规则应落在旧策略下。
	rules, err := (&db.WafRule{}).GetByPolicy(legacy.ID)
	if err != nil {
		t.Fatalf("list legacy rules: %v", err)
	}
	want := embeddedRuleCount(t)
	if len(rules) != want {
		t.Fatalf("want %d seeded rules under fallback policy, got %d", want, len(rules))
	}

	// 幂等:再跑一次不重复。
	seedDefaultPolicyAndRules()
	rules2, _ := (&db.WafRule{}).GetByPolicy(legacy.ID)
	if len(rules2) != want {
		t.Fatalf("second seed leaked duplicates: %d", len(rules2))
	}
}
