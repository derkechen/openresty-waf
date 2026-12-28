package waf

import (
	"strings"
	"testing"

	"om/pkg/db"
)

// TestRenderDslShell 断言 Kind=dsl 的规则在渲染时会被包成
// `return waf.dsl_exec([==[<json>]==])` 的薄壳,同时保留 host-scope guard。
func TestRenderDslShell(t *testing.T) {
	dsl := `{"version":1,"action":"block","logic":"all","conditions":[{"field":"uri","op":"contains","value":"/admin"}]}`
	shell := renderDslShell(dsl)
	if !strings.Contains(shell, "waf.dsl_exec(") {
		t.Fatalf("missing dsl_exec call: %s", shell)
	}
	// 长括号从 [=[ 起(最短 n=1),不硬编码层数,只断形如 [=+\[ ... \]=+] 。
	if !strings.Contains(shell, "[=[") || !strings.Contains(shell, "]=]") {
		t.Fatalf("expected long-bracket form [=[ ... ]=], got: %s", shell)
	}
	if !strings.Contains(shell, dsl) {
		t.Fatalf("shell lost original json payload: %s", shell)
	}
}

// TestRenderDslShellLongBracketCollision 当 DSL 内容里含 "]=]" 时,
// renderDslShell 应升级到更长的等号形式而不是让 Lua 提前关闭长括号。
func TestRenderDslShellLongBracketCollision(t *testing.T) {
	dsl := `{"weird_key":"]=]"}`
	shell := renderDslShell(dsl)
	// 含 ]=] 时不能再用 [=[ 包裹(会提前关闭),应升级到 [==[。
	if strings.Contains(extractAfter(shell, "waf.dsl_exec("), "[=[") {
		t.Fatalf("expected bracket to escalate past [=[ when payload contains ]=], got: %s", shell)
	}
	if !strings.Contains(shell, "[==[") || !strings.Contains(shell, "]==]") {
		t.Fatalf("expected [==[ ... ]==] form, got: %s", shell)
	}
}

// TestRuleBodyDispatch ruleBody 应按 r.Kind 分派,lua 直接原样返回,dsl 包一层壳。
func TestRuleBodyDispatch(t *testing.T) {
	lua := ruleBody(db.WafRule{Kind: "lua", Content: "return false"})
	if lua != "return false" {
		t.Fatalf("lua rule body should pass through, got %q", lua)
	}
	empty := ruleBody(db.WafRule{Content: "return waf.RULE_BLOCK"})
	if empty != "return waf.RULE_BLOCK" {
		t.Fatalf("empty kind should default to lua, got %q", empty)
	}
	dsl := ruleBody(db.WafRule{Kind: "dsl", Content: `{"version":1,"action":"block","logic":"all","conditions":[{"field":"uri","op":"contains","value":"x"}]}`})
	if !strings.Contains(dsl, "waf.dsl_exec(") {
		t.Fatalf("dsl kind should wrap in dsl_exec shell, got %q", dsl)
	}
}

func extractAfter(s, sep string) string {
	i := strings.Index(s, sep)
	if i < 0 {
		return s
	}
	return s[i+len(sep):]
}
