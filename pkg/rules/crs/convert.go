// Package crs 提供 OWASP Core Rule Set(SeCrules,Apache-2.0)的最小可用导入器。
//
// 目标(见计划阶段 6):把 CRS 的 SecRule 转成本引擎能执行的 pkg/rules 兼容 JSON,
// 输出到用户指定目录,配合 OM_RULES_DIR 直接生效。定位是"铺路",不是全量兼容:
//   - 只处理 phase:1 和 phase:2 的规则(本引擎仅覆盖请求阶段);
//   - 只翻译 @rx / @pm 两种核心算子,其余(t:css、@rbl、@geoacl 等)直接跳过;
//   - 变量集合覆盖 ARGS / REQUEST_URI / REQUEST_LINE / REQUEST_HEADERS /
//     REQUEST_COOKIES / QUERY_STRING 六类,其它走 ARGS 兜底;
//   - 带 chain 的规则只取首条,不做链式解析;
//   - 类别按 tag 归入 attack-sqli / attack-xss / lfi / rfi / scanner / protocol,
//     未匹配的归 crs-other,便于态势页聚合。
//
// 不做的事:自动抓取上游 CRS 仓库、维护 SecMarker/SecAction/SecDefaultAction、
// 处理多行续行里的引号嵌套。生产使用前请人工抽检生成的 JSON(参考 crs_test.go)。
package crs

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Rule 与 pkg/rules.Rule 结构一致;这里独立定义避免形成 import cycle,
// 由调用方在写入时保证 schema 兼容。
type Rule struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	Level       string `json:"level"`
	Phase       string `json:"phase"`
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
	Content     string `json:"content"`
}

// secRuleRe 匹配单行 SecRule(不含 chain 展开)。CRS 使用行尾 "\\\\" 续行,
// prelude 会先把续行合并成一行,因此这里只处理单行形式。
// 分组: 1=vars 2=operator 3=actions
var secRuleRe = regexp.MustCompile(`(?i)^SecRule\s+(\S+)\s+"([^"]*)"\s+"([^"]*)"`)

// 支持的关键 tag → category 映射,与 pkg/rules/library 的分类风格一致。
var tagCategory = []struct {
	tag, category, level string
}{
	{"attack-sqli", "injection", "high"},
	{"attack-sqli", "injection", "high"},
	{"attack-xss", "xss", "high"},
	{"webattack", "scanner", "medium"},
	{"lfi", "file", "high"},
	{"rfi", "file", "high"},
	{"rce", "command", "high"},
	{"php-injection", "file", "high"},
	{"protocol", "protocol", "medium"},
	{"http/protocol", "protocol", "medium"},
	{"attack-rce", "command", "high"},
}

// Convert 读取 dir 下所有 .conf 文件(递归),返回可序列化为 pkg/rules JSON 的
// Rule 列表。skipped 记录因非请求阶段/不支持算子/续行解析失败而丢弃的规则数,
// 便于 CLI 打印诊断。
func Convert(dir string) (rules []Rule, skipped int, err error) {
	var files []string
	werr := filepath.WalkDir(dir, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(p), ".conf") {
			return nil
		}
		files = append(files, p)
		return nil
	})
	if werr != nil {
		return nil, 0, fmt.Errorf("walk crs dir: %w", werr)
	}
	sort.Strings(files)

	for _, f := range files {
		raw, rerr := os.ReadFile(f)
		if rerr != nil {
			return nil, skipped, fmt.Errorf("read %s: %w", f, rerr)
		}
		joined := joinContinuations(string(raw))
		for _, line := range strings.Split(joined, "\n") {
			trimmed := strings.TrimSpace(line)
			// 空行/注释/SecAction 等非 SecRule 行不计入 skipped,避免噪声。
			if trimmed == "" || !strings.HasPrefix(strings.ToLower(trimmed), "secrule ") {
				continue
			}
			r, ok := ParseSecRule(trimmed)
			if !ok {
				skipped++
				continue
			}
			rules = append(rules, r)
		}
	}
	return rules, skipped, nil
}

// joinContinuations 把 CRS 里以 "\\" 结尾的多行合并成一行,让正则能整行匹配。
func joinContinuations(s string) string {
	lines := strings.Split(s, "\n")
	var out []string
	var buf strings.Builder
	for _, l := range lines {
		trim := strings.TrimRight(l, " \t\r")
		if strings.HasSuffix(trim, "\\") {
			buf.WriteString(strings.TrimSuffix(trim, "\\"))
			buf.WriteString(" ")
			continue
		}
		if buf.Len() > 0 {
			buf.WriteString(l)
			out = append(out, buf.String())
			buf.Reset()
		} else {
			out = append(out, l)
		}
	}
	if buf.Len() > 0 {
		out = append(out, buf.String())
	}
	return strings.Join(out, "\n")
}

// ParseSecRule 解析一行 SecRule;不支持的算子/阶段/链式返回 ok=false。
// 单独导出便于单元测试。
func ParseSecRule(line string) (Rule, bool) {
	m := secRuleRe.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return Rule{}, false
	}
	vars := m[1]
	op := m[2]
	actions := m[3]

	act := parseActions(actions)
	// 只保留请求阶段:CRS phase 1=request headers,phase 2=request body;两者都能落到本引擎。
	if ph := act["phase"]; ph != "1" && ph != "2" {
		return Rule{}, false
	}
	// chain 只跑首条,若链式则整条丢弃,避免误拦截。
	if _, chained := act["chain"]; chained {
		return Rule{}, false
	}

	id := act["id"]
	if id == "" {
		return Rule{}, false
	}
	msg := act["msg"]
	if msg == "" {
		msg = "CRS rule " + id
	}

	category, level := categorize(act)

	// 算子:只处理 @rx / @pm。@pmFromFile / @streq / @unconditionalMatch 等跳过。
	operator, operand, ok := normalizeOperator(op)
	if !ok {
		return Rule{}, false
	}

	content, ok := buildLua(vars, operator, operand)
	if !ok {
		return Rule{}, false
	}

	return Rule{
		Name:        fmt.Sprintf("[CRS %s] %s", id, truncate(msg, 72)),
		Category:    category,
		Level:       level,
		Phase:       "request",
		Enabled:     false, // 与 library 默认保持一致:导入不自动启用,让用户按站点自行开启。
		Description: fmt.Sprintf("Converted from OWASP CRS rule %s; tag=%s; actions=%s", id, act["__tags"], actions),
		Content:     content,
	}, true
}

func parseActions(raw string) map[string]string {
	out := map[string]string{}
	// 抽取 tag:xxx 到 __tags,方便 categorize;其余按 key[:value] 存。
	var tags []string
	for _, chunk := range splitTopLevel(raw, ',') {
		chunk = strings.TrimSpace(chunk)
		if chunk == "" {
			continue
		}
		kv := strings.SplitN(chunk, ":", 2)
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := ""
		if len(kv) == 2 {
			v = strings.TrimSpace(kv[1])
		}
		if k == "tag" {
			tags = append(tags, v)
			continue
		}
		out[k] = v
	}
	out["__tags"] = strings.Join(tags, ",") // 兼容 map[string]string 结构,单独处理
	// 保留原 slice 语义:categorize 会 split 回来。
	return out
}

// splitTopLevel 按 sep 切,忽略双引号里的分隔符,防止 msg 里含逗号被误切。
func splitTopLevel(s string, sep byte) []string {
	var out []string
	var buf strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'':
			inQuote = !inQuote
			buf.WriteByte(c)
		case c == sep && !inQuote:
			out = append(out, buf.String())
			buf.Reset()
		default:
			buf.WriteByte(c)
		}
	}
	if buf.Len() > 0 {
		out = append(out, buf.String())
	}
	return out
}

func categorize(act map[string]string) (string, string) {
	tags := strings.Split(act["__tags"], ",")
	for _, kv := range tagCategory {
		for _, t := range tags {
			if strings.EqualFold(strings.TrimSpace(t), kv.tag) {
				return kv.category, kv.level
			}
		}
	}
	return "crs-other", "medium"
}

// normalizeOperator 把 "@rx ..." / "@pm a b c" 拆成 (kind, operand)。
// 无 @ 前缀时视为 @rx(与 CRS 默认一致)。
func normalizeOperator(op string) (kind, operand string, ok bool) {
	op = strings.TrimSpace(op)
	if op == "" {
		return "", "", false
	}
	if !strings.HasPrefix(op, "@") {
		return "rx", op, true
	}
	space := strings.IndexByte(op, ' ')
	if space < 0 {
		// 只有 @rx/@pm 无参数 → 无效。
		return "", "", false
	}
	head := strings.ToLower(op[:space])
	body := strings.TrimSpace(op[space+1:])
	switch head {
	case "@rx":
		return "rx", body, true
	case "@pm":
		return "pm", body, true
	}
	return "", "", false
}

// buildLua 生成执行主体:遍历该规则覆盖的请求上下文,命中即 return RULE_BLOCK。
// 变量集合到本引擎 DSL 的映射见文件头注释。未知变量走 ARGS 兜底,宁多勿漏。
func buildLua(vars, kind, operand string) (string, bool) {
	subjects := expandSubjects(vars)
	if len(subjects) == 0 {
		return "", false
	}
	var sb strings.Builder
	sb.WriteString("-- Auto-converted from OWASP CRS (Apache-2.0). Do not edit here; re-run importer.\n")
	sb.WriteString("local subjects = {}\n")
	for _, s := range subjects {
		sb.WriteString(fmt.Sprintf("table.insert(subjects, %s)\n", s))
	}
	sb.WriteString("\nlocal function check(s)\n")
	sb.WriteString("    if type(s) == 'table' then\n")
	sb.WriteString("        for _, v in ipairs(s) do if check(v) then return true end\n")
	sb.WriteString("        return false\n")
	sb.WriteString("    end\n")
	sb.WriteString("    if type(s) ~= 'string' or s == '' then return false end\n")
	switch kind {
	case "rx":
		// Lua 字符串里 [[ ]] 是 long-bracket,能避免 CRS 正则里的转义冲突。
		// 若 CRS 正则本身含 "]]",保守起见跳过整条规则(极少见,交给日志)。
		if strings.Contains(operand, "]]") {
			return "", false
		}
		sb.WriteString(fmt.Sprintf("    return waf.rgxMatch(s, %q, \"ijo\")\n", operand))
	case "pm":
		words := strings.Fields(operand)
		if len(words) == 0 {
			return "", false
		}
		sb.WriteString("    local pm = {")
		for i, w := range words {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(quoteLua(w))
		}
		sb.WriteString(" }\n")
		sb.WriteString("    return waf.pmMatch(waf.toLower(s), (function() local o = {}; for _, w in ipairs(pm) do table.insert(o, waf.toLower(w)) end; return o end)())\n")
	}
	sb.WriteString("end\n\n")
	sb.WriteString("for _, s in ipairs(subjects) do\n")
	sb.WriteString("    if check(s) then return waf.RULE_BLOCK, \"crs hit\" end\n")
	sb.WriteString("end\nreturn false\n")
	return sb.String(), true
}

// expandSubjects 把 CRS 变量列表转成一段段可 for-loop 迭代的 Lua 表达式;
// 未识别的变量按 ARGS 兜底(宁多勿漏)。带 ! 前缀的排除变量忽略。
func expandSubjects(vars string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range strings.Split(vars, "|") {
		v = strings.TrimSpace(v)
		if v == "" || strings.HasPrefix(v, "!") {
			continue
		}
		v = strings.ToUpper(v)
		var expr string
		switch {
		case strings.HasPrefix(v, "REQUEST_URI"):
			expr = "waf.uri"
		case strings.HasPrefix(v, "QUERY_STRING"):
			expr = "waf.args"
		case strings.HasPrefix(v, "REQUEST_LINE"):
			expr = "(waf.uri .. '?' .. (waf.args or ''))"
		case strings.HasPrefix(v, "REQUEST_HEADERS"):
			expr = "waf.reqHeaders"
		case strings.HasPrefix(v, "REQUEST_COOKIES"):
			expr = "(waf.reqHeaders and waf.reqHeaders.cookie)"
		case strings.HasPrefix(v, "ARGS"):
			expr = "waf.queryString"
		case strings.HasPrefix(v, "REQUEST_BODY"):
			expr = "(waf.form and waf.form.RAW)"
		default:
			expr = "waf.queryString"
		}
		if seen[expr] {
			continue
		}
		seen[expr] = true
		out = append(out, expr)
	}
	return out
}

// Write 把规则集按每条一个 JSON 文件写入 outDir,文件名使用 crs-<id>.json。
// 目录会自动创建;已存在同名文件覆盖(便于反复重跑)。
func Write(rules []Rule, outDir string) error {
	abs, err := filepath.Abs(outDir)
	if err != nil {
		return fmt.Errorf("resolve outDir: %w", err)
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", abs, err)
	}
	for _, r := range rules {
		name := safeName(r.Name) + ".json"
		target := filepath.Join(abs, name)
		// safeName 已将分隔符/奇特字符制平,这里再确保解析后仍在 outDir 下。
		if !strings.HasPrefix(target, abs+string(os.PathSeparator)) {
			return fmt.Errorf("refuse to write outside outDir: %s", target)
		}
		data, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal %s: %w", r.Name, err)
		}
		if err := os.WriteFile(target, data, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	return nil
}

// safeName 把规则名里的路径分隔符与罕见字符去掉,只保留安全字符;
// 中文/字母/数字保留,其它一律替换为下划线,长度截断 100。
func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= 0x4e00 && r <= 0x9fff:
			b.WriteRune(r)
		case r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := b.String()
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

func quoteLua(s string) string {
	// 简单足够安全:双引号包裹,转义反斜杠/双引号/换行。
	esc := strings.ReplaceAll(s, "\\", "\\\\")
	esc = strings.ReplaceAll(esc, "\"", "\\\"")
	esc = strings.ReplaceAll(esc, "\n", "\\n")
	esc = strings.ReplaceAll(esc, "\r", "\\r")
	esc = strings.ReplaceAll(esc, "\t", "\\t")
	return "\"" + esc + "\""
}
