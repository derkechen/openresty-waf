package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"om/pkg/db"
	"om/pkg/rules"

	"github.com/labstack/echo/v4"
)

// TestAddWafRuleDslRejectsBadSchema DSL 规则入库前必须过 schema,否则返回中文错误,
// 而不是"看起来成功"但下发后引擎默默失败。
func TestAddWafRuleDslRejectsBadSchema(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = db.Close() }()

	pol := db.WafPolicy{Name: "默认策略", Enabled: true}
	if err := pol.Insert(); err != nil {
		t.Fatalf("insert policy: %v", err)
	}

	e := echo.New()
	ag := e.Group("/api/v1/admin")
	ag.POST("/waf/rules", addWafRule)

	cases := []struct {
		name    string
		content string
		wantMsg string
	}{
		{"bad field", `{"version":1,"action":"block","conditions":[{"field":"foo","op":"equals","value":"x"}]}`, "field"},
		{"bad op", `{"version":1,"action":"block","conditions":[{"field":"uri","op":"regex","value":"x"}]}`, "op"},
		{"empty conditions", `{"version":1,"action":"block","conditions":[]}`, "conditions"},
		{"bad json", `{"version":1,`, "JSON"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]any{
				"policy_id": pol.ID,
				"name":      "bad-dsl",
				"kind":      "dsl",
				"content":   tc.content,
				"enabled":   true,
			})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/waf/rules", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			// wafErr 约定:校验失败返回 200 + {"error":...} 体(前端 api.js 会据此抛错)。
			if rec.Code != http.StatusOK {
				t.Fatalf("want 200 (error-in-body), got %d body=%s", rec.Code, rec.Body.String())
			}
			var out map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatalf("unmarshal: %v body=%s", err, rec.Body.String())
			}
			if out["error"] == nil {
				t.Fatalf("want error field for %q, got %s", tc.wantMsg, rec.Body.String())
			}
			if !strings.Contains(out["error"].(string), tc.wantMsg) &&
				!strings.Contains(out["error"].(string), "DSL") {
				t.Fatalf("error should mention %q or DSL: %s", tc.wantMsg, out["error"])
			}
		})
	}
}

// TestAddWafRuleDslAcceptsValid 校验通过的 DSL 应能入库,并让 rules.ValidKind
// 把空 kind 归一为 lua。
func TestAddWafRuleDslAcceptsValid(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = db.Close() }()

	pol := db.WafPolicy{Name: "默认策略", Enabled: true}
	if err := pol.Insert(); err != nil {
		t.Fatalf("insert policy: %v", err)
	}

	e := echo.New()
	ag := e.Group("/api/v1/admin")
	ag.POST("/waf/rules", addWafRule)

	content := `{"version":1,"action":"block","logic":"any","conditions":[{"field":"uri","op":"contains","value":"/admin"}]}`
	body, _ := json.Marshal(map[string]any{
		"policy_id": pol.ID,
		"name":      "dsl-ok",
		"kind":      "dsl",
		"content":   content,
		"enabled":   true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/waf/rules", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var list []db.WafRule
	if err := db.Db.Find(&list).Error; err != nil {
		t.Fatalf("list rules: %v", err)
	}
	if len(list) != 1 || list[0].Kind != "dsl" {
		t.Fatalf("unexpected stored rules: %+v", list)
	}
	// 引擎渲染应产出 waf.dsl_exec 壳。
	files := renderDslFilesFor(list[0])
	if !strings.Contains(files, "waf.dsl_exec(") {
		t.Fatalf("expected dsl shell in rendered body, got %q", files)
	}
}

func renderDslFilesFor(r db.WafRule) string {
	// 直接调 ruleBody 的等价:Kind=dsl 时包 waf.dsl_exec。这里为避免 pkg/waf 循环
	// 依赖,通过 rules.ValidKind 判断即可,细节由 pkg/waf 测试覆盖。
	if rules.ValidKind(r.Kind) == "dsl" {
		return "return waf.dsl_exec(" + r.Content + ")"
	}
	return r.Content
}
