package crs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 样例统一采用单行形式,方便直接喂给 ParseSecRule;Convert 端到端测试里再
// 用带 "\\" 续行的多行形式验证合并逻辑。
const sqlOneLine = `SecRule ARGS "@rx (?i)union\s+all\s+select" "id:942100,phase:2,block,t:none,t:lowercase,msg:'SQL Injection: UNION SELECT',tag:attack-sqli,tag:OWASP_CRS,ver:3.3.0"`

const xssOneLine = `SecRule REQUEST_URI "@pm <script javascript: onerror" "id:941100,phase:1,block,t:none,t:htmlEntityDecode,msg:'XSS Attack Detected',tag:attack-xss"`

const responseLine = `SecRule RESPONSE_BODY "@rx secret" "id:999000,phase:3,block,tag:leak"`

const chainLine = `SecRule REQUEST_URI "@rx /admin" "id:900100,phase:1,chain,block,tag:attack-xss"`

const unknownOpLine = `SecRule REQUEST_URI "@streq /foo" "id:900200,phase:1,block,tag:attack-sqli"`

// TestParseSecRuleSQLi 校验 phase:2 + @rx + tag:attack-sqli 生成 Lua 完整闭环。
func TestParseSecRuleSQLi(t *testing.T) {
	r, ok := ParseSecRule(sqlOneLine)
	if !ok {
		t.Fatalf("expected rule parsed, got ok=false")
	}
	if r.Category != "injection" || r.Level != "high" {
		t.Fatalf("category/level mismatch: %+v", r)
	}
	if r.Phase != "request" || r.Enabled {
		t.Fatalf("phase/enabled mismatch: %+v", r)
	}
	if !strings.Contains(r.Content, "waf.queryString") {
		t.Fatalf("content missing subject mapping: %s", r.Content)
	}
	// Go fmt %q 会把每个反斜杠转成两个,因此断言里 \\ 对应原串里的 \。
	if !strings.Contains(r.Content, `union\\s+all\\s+select`) {
		t.Fatalf("regex not embedded verbatim: %s", r.Content)
	}
	if !strings.Contains(r.Name, "942100") {
		t.Fatalf("name should include rule id: %s", r.Name)
	}
}

func TestParseSecRuleXSS(t *testing.T) {
	r, ok := ParseSecRule(xssOneLine)
	if !ok {
		t.Fatalf("expected rule parsed, got ok=false")
	}
	if r.Category != "xss" || r.Level != "high" {
		t.Fatalf("category/level mismatch: %+v", r)
	}
	if !strings.Contains(r.Content, "waf.pmMatch") {
		t.Fatalf("pm operator should call waf.pmMatch: %s", r.Content)
	}
	if !strings.Contains(r.Content, "waf.uri") {
		t.Fatalf("REQUEST_URI should map to waf.uri: %s", r.Content)
	}
}

func TestParseSecRuleSkips(t *testing.T) {
	cases := map[string]string{
		"response phase":   responseLine,
		"chained rule":     chainLine,
		"unknown operator": unknownOpLine,
	}
	for name, src := range cases {
		if _, ok := ParseSecRule(src); ok {
			t.Fatalf("%s: expected skip, got parsed", name)
		}
	}
}

// TestConvertEndToEnd 用带 "\\" 续行的多行形式模拟真实 CRS 文件,校验:
//   - joinContinuations 能把续行合并;
//   - 只有两条 SQLi/XSS 通过过滤;
//   - 其它三条(phase 3 / chain / @streq)记为 skipped;
//   - Write 落盘产生两个 JSON 文件,内容包含关键字段。
func TestConvertEndToEnd(t *testing.T) {
	srcDir := t.TempDir()
	outDir := t.TempDir()
	body := strings.Join([]string{
		`SecRule ARGS "@rx (?i)union\s+all\s+select" \`,
		`    "id:942100,phase:2,block,\`,
		`    msg:'SQL Injection: UNION SELECT',\`,
		`    tag:attack-sqli"`,
		``,
		``,
		`SecRule REQUEST_URI "@pm <script javascript: onerror" "id:941100,phase:1,block,tag:attack-xss"`,
		``,
		responseLine,
		chainLine,
		unknownOpLine,
	}, "\n")
	if err := os.WriteFile(filepath.Join(srcDir, "crs-setup.conf"), []byte(body), 0o644); err != nil {
		t.Fatalf("write sample: %v", err)
	}
	rules, skipped, err := Convert(srcDir)
	if err != nil {
		t.Fatalf("convert: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("want 2 rules, got %d (skipped=%d, rules=%+v)", len(rules), skipped, rules)
	}
	if skipped != 3 {
		t.Fatalf("want 3 skipped, got %d", skipped)
	}
	if err := Write(rules, outDir); err != nil {
		t.Fatalf("write: %v", err)
	}
	entries, rerr := os.ReadDir(outDir)
	if rerr != nil {
		t.Fatalf("readdir: %v", rerr)
	}
	if len(entries) != 2 {
		t.Fatalf("want 2 output files, got %d", len(entries))
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			t.Fatalf("unexpected file: %s", e.Name())
		}
		raw, _ := os.ReadFile(filepath.Join(outDir, e.Name()))
		s := string(raw)
		if !strings.Contains(s, `"name":`) || !strings.Contains(s, `"content":`) {
			t.Fatalf("output missing fields: %s", s)
		}
	}
}
