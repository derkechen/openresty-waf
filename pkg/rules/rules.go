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
type Rule struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	Level       string `json:"level"` // low / medium / high
	Phase       string `json:"phase"` // request(当前引擎仅支持请求阶段)
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
	Content     string `json:"content"` // Lua 规则脚本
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
func parseFile(raw []byte) (*Rule, error) {
	var r Rule
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("json: %w", err)
	}
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		return nil, fmt.Errorf("missing name")
	}
	if strings.TrimSpace(r.Content) == "" {
		return nil, fmt.Errorf("rule %q: empty content", r.Name)
	}
	if r.Category == "" {
		r.Category = "general"
	}
	if r.Phase == "" {
		r.Phase = "request"
	}
	r.Level = validLevel(r.Level)
	return &r, nil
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
