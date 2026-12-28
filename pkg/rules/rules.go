// Package rules 提供「外置化」的防护规则库能力。
//
// 设计目标(见计划阶段 1):规则不再硬编码在 Go 源码里,而是以「一条规则一个 JSON
// 文件」的形式存放在 library/ 目录下,并通过 go:embed 内嵌进二进制,保证裸二进制即可
// 拿到默认库;同时支持从外部目录(如 compose 挂载卷)加载同名规则进行覆盖/新增,做到
// 「丢一个文件即加一条规则」,无需改代码重新编译。
package rules

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed all:library
var embedded embed.FS

// Rule 是一条外置规则的完整定义,JSON 存储。
// Kind 区分 "lua"(默认)与 "dsl"(声明式 matcher/action JSON):
//   - lua:Content 为一段 Lua chunk,同旧行为;
//   - dsl:Content 为 DSL JSON 文本,同步器会将其包成
//     `return waf.dsl_exec(<json>)` 的薄壳 chunk。
type Rule struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"` // lua(默认) / dsl
	Category    string `json:"category"`
	Level       string `json:"level"` // low / medium / high
	Phase       string `json:"phase"` // request(当前引擎仅支持请求阶段)
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
	Content     string `json:"content"` // Lua 脚本或 DSL JSON 文本
}

// ValidKind 归一化规则类型。空串或未知值都回到 "lua",保证旧库无 kind
// 字段时行为不变。返回一个回退后的规范名。
func ValidKind(k string) string {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "dsl":
		return "dsl"
	default:
		return "lua"
	}
}

// validLevel 归一化威胁等级,未知值统一降为 medium。
func validLevel(l string) string {
	switch strings.ToLower(strings.TrimSpace(l)) {
	case "low":
		return "low"
	case "high":
		return "high"
	default:
		return "medium"
	}
}

// parseFile 解析并校验单个 JSON 文件内容,返回可安全使用的 Rule。
// content 字段支持两种写法(取决于 kind):
//   - 字符串:传统形式,Lua 脚本或转义后的 DSL JSON 文本。
//   - 对象:仅限 kind=dsl。直接写 DSL 结构体,避免双重 JSON 转义,
//     与开发体验友好的库文件。解析后重新 marshal 为紧凑字符串存储。
func parseFile(raw []byte) (*Rule, error) {
	var probe struct {
		Name        string          `json:"name"`
		Kind        string          `json:"kind"`
		Category    string          `json:"category"`
		Level       string          `json:"level"`
		Phase       string          `json:"phase"`
		Enabled     bool            `json:"enabled"`
		Description string          `json:"description"`
		Content     json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("json: %w", err)
	}
	kind := ValidKind(probe.Kind)
	content, cerr := normalizeContent(kind, probe.Content)
	if cerr != nil {
		return nil, cerr
	}
	r := &Rule{
		Name:        strings.TrimSpace(probe.Name),
		Kind:        kind,
		Category:    probe.Category,
		Level:       probe.Level,
		Phase:       probe.Phase,
		Enabled:     probe.Enabled,
		Description: probe.Description,
		Content:     content,
	}
	if r.Name == "" {
		return nil, fmt.Errorf("missing name")
	}
	if strings.TrimSpace(r.Content) == "" {
		return nil, fmt.Errorf("rule %q: empty content", r.Name)
	}
	if r.Kind == "dsl" {
		// 内嵌库里的 DSL 规则也必须能过 schema,避免用户拿到一个
		// 运行时就失败的壳。校验失败当作整体解析失败处理。
		if err := ValidateDSL([]byte(r.Content)); err != nil {
			return nil, fmt.Errorf("rule %q: dsl invalid: %w", r.Name, err)
		}
	}
	if r.Category == "" {
		r.Category = "general"
	}
	if r.Phase == "" {
		r.Phase = "request"
	}
	r.Level = validLevel(r.Level)
	return r, nil
}

// normalizeContent 把 content 字段归一为字符串。对象形式只允许 DSL。
func normalizeContent(kind string, raw json.RawMessage) (string, error) {
	trimmed := []byte(strings.TrimSpace(string(raw)))
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return "", fmt.Errorf("missing content")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", fmt.Errorf("content string: %w", err)
		}
		return s, nil
	}
	// 非字符串 → 仅 DSL 支持对象形式。
	if kind != "dsl" {
		return "", fmt.Errorf("lua rule content must be a string, got JSON value")
	}
	// 紧凑一行的 JSON,避免缩进进入 DB。
	var buf strings.Builder
	if err := compactJSON(trimmed, &buf); err != nil {
		return "", fmt.Errorf("content dsl object: %w", err)
	}
	return buf.String(), nil
}

func compactJSON(raw []byte, out *strings.Builder) error {
	var v interface{}
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// Load 读取默认内嵌库,并在 externalDir 非空时叠加外部规则。
// 外部同名规则按 Name 覆盖内嵌,新增规则追加。返回结果按 Name 稳定排序。
// externalDir 不存在不会视为错误(仅用内嵌库);但目录内单个文件解析失败会累积到
// 返回的 error 中(slice 仍包含所有成功解析的规则),便于播种侧记录并跳过坏文件。
func Load(externalDir string) ([]Rule, error) {
	byName := map[string]Rule{}
	var problems []string

	err := fs.WalkDir(embedded, "library", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".json") {
			return nil
		}
		raw, rerr := embedded.ReadFile(p)
		if rerr != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", p, rerr))
			return nil
		}
		r, perr := parseFile(raw)
		if perr != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", p, perr))
			return nil
		}
		byName[r.Name] = *r
		return nil
	})
	if err != nil {
		problems = append(problems, fmt.Sprintf("embed walk: %v", err))
	}

	if externalDir != "" {
		if st, serr := os.Stat(externalDir); serr == nil && st.IsDir() {
			werr := filepath.WalkDir(externalDir, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					problems = append(problems, fmt.Sprintf("%s: %v", p, err))
					return nil
				}
				if d.IsDir() || !strings.HasSuffix(p, ".json") {
					return nil
				}
				raw, rerr := os.ReadFile(p)
				if rerr != nil {
					problems = append(problems, fmt.Sprintf("%s: %v", p, rerr))
					return nil
				}
				r, perr := parseFile(raw)
				if perr != nil {
					problems = append(problems, fmt.Sprintf("%s: %v", p, perr))
					return nil
				}
				byName[r.Name] = *r
				return nil
			})
			if werr != nil {
				problems = append(problems, fmt.Sprintf("external walk: %v", werr))
			}
		}
	}

	out := make([]Rule, 0, len(byName))
	for _, r := range byName {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })

	if len(problems) > 0 {
		return out, fmt.Errorf("rule library loaded with %d issue(s): %s", len(problems), strings.Join(problems, "; "))
	}
	return out, nil
}
