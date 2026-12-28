package rules

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestValidateDSLOk 校验一份合规 DSL 应无错误返回。
func TestValidateDSLOk(t *testing.T) {
	raw := `{"version":1,"action":"block","logic":"any","conditions":[
		{"field":"uri","op":"rgx","value":"^/admin"},
		{"field":"userAgent","op":"contains","value":"sqlmap","ci":true,"transform":["lower"]}
	]}`
	if err := ValidateDSL([]byte(raw)); err != nil {
		t.Fatalf("expected ok, got %v", err)
	}
}

// TestValidateDSLErrors 覆盖 5 类高频错误:version/action/logic/field/op 白名单 +
// transform 白名单 + pm/in 数组要求 + 数值 op 数字要求。
func TestValidateDSLErrors(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"empty", "   ", "empty dsl content"},
		{"bad json", `{`, "json"},
		{"bad version", `{"version":2,"conditions":[{"field":"uri","op":"equals","value":"x"}]}`, "unsupported version"},
		{"bad action", `{"version":1,"action":"drop","conditions":[{"field":"uri","op":"equals","value":"x"}]}`, "action"},
		{"bad logic", `{"version":1,"action":"block","logic":"xor","conditions":[{"field":"uri","op":"equals","value":"x"}]}`, "logic"},
		{"empty conditions", `{"version":1,"action":"block","conditions":[]}`, "conditions must not be empty"},
		{"bad field", `{"version":1,"action":"block","conditions":[{"field":"foo","op":"equals","value":"x"}]}`, "field"},
		{"bad op", `{"version":1,"action":"block","conditions":[{"field":"uri","op":"regex","value":"x"}]}`, "op"},
		{"bad transform", `{"version":1,"action":"block","conditions":[{"field":"uri","op":"equals","value":"x","transform":["foo"]}]}`, "transform"},
		{"pm needs array", `{"version":1,"action":"block","conditions":[{"field":"uri","op":"pm","value":"x"}]}`, "array"},
		{"in needs array", `{"version":1,"action":"block","conditions":[{"field":"uri","op":"in","value":"x"}]}`, "array"},
		{"gt needs numeric", `{"version":1,"action":"block","conditions":[{"field":"contentLength","op":"gt","value":"abc"}]}`, "numeric"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateDSL([]byte(tc.raw))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

// TestEmbeddedLibraryIncludesDslRules 断言内嵌库里至少包含 6 条 kind=dsl 的参考规则,
// 覆盖 SQLi / XSS / 目录遍历 / 空 UA / 方法白名单 / 扫描器 6 类典型场景。
func TestEmbeddedLibraryIncludesDslRules(t *testing.T) {
	lib, err := Load("")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	var dslCount, luaCount int
	byName := map[string]Rule{}
	for _, r := range lib {
		byName[r.Name] = r
		if r.Kind == "dsl" {
			dslCount++
		} else {
			luaCount++
		}
	}
	if dslCount < 6 {
		t.Fatalf("want >=6 dsl rules in embedded library, got %d", dslCount)
	}
	if luaCount < 32 {
		t.Fatalf("want >=32 lua rules in embedded library, got %d", luaCount)
	}
	// 抽一条断言 content 已归一为紧凑 JSON 字符串,可再被 json.Unmarshal 解析。
	r, ok := byName["[DSL] SQLi 关键字 (union select / information_schema / sleep)"]
	if !ok {
		t.Fatalf("expected SQLi dsl rule present; got %d dsl rules", dslCount)
	}
	var probe map[string]interface{}
	if err := json.Unmarshal([]byte(r.Content), &probe); err != nil {
		t.Fatalf("dsl content should be valid JSON string, got %v (raw=%s)", err, r.Content)
	}
	if probe["version"] == nil || probe["action"] == nil {
		t.Fatalf("dsl content missing top-level fields: %v", probe)
	}
}

// TestParseFileLuaContentMustBeString 锁死旧契约:kind=lua 时 content 是 JSON
// 字符串不能是对象,否则用户会把 DSL 结构塞进 Lua 规则文件里。
func TestParseFileLuaContentMustBeString(t *testing.T) {
	raw := `{"name":"bad","kind":"lua","content":{"version":1,"action":"block"}}`
	_, err := parseFile([]byte(raw))
	if err == nil || !strings.Contains(err.Error(), "must be a string") {
		t.Fatalf("want lua-must-be-string error, got %v", err)
	}
}

// TestParseFileDslObjectForm 支持 kind=dsl 且 content 是对象,避免双重转义。
func TestParseFileDslObjectForm(t *testing.T) {
	raw := `{
		"name":"test dsl object",
		"kind":"dsl",
		"level":"high",
		"content":{"version":1,"action":"block","logic":"all","conditions":[{"field":"uri","op":"contains","value":"/admin"}]}
	}`
	r, err := parseFile([]byte(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.Kind != "dsl" {
		t.Fatalf("want kind=dsl, got %s", r.Kind)
	}
	if !strings.Contains(r.Content, `"action":"block"`) {
		t.Fatalf("content should be compact JSON string, got %q", r.Content)
	}
}
