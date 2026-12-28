package rules

import (
	"encoding/json"
	"fmt"
	"strings"
)

// DSL 声明式规则契约。与 nginx/lua/waf.lua 里的 _M.dsl_exec 保持一致,
// 修改字段/枚举时两侧同步。这里只做 Go 侧的入库前静态校验,运行时匹配
// 完全交给 Lua 引擎。
//
// Schema:
//
//	{
//	  "version": 1,
//	  "action": "block",                 // block | allow | log
//	  "logic": "all",                    // all(AND) | any(OR)
//	  "conditions": [
//	    {
//	      "field": "uri",                // 见 dslFields
//	      "op": "rgx",                   // 见 dslOps
//	      "value": "union\\s+select",    // 值;pm/in 时是数组
//	      "ci": true,                    // 忽略大小写(contains/equals 生效)
//	      "not": false,                  // 结果取反
//	      "transform": ["urlDecode","lower"] // 输入预处理管道
//	    }
//	  ]
//	}

// dslFields 是白名单。点号(如 "reqHeaders.cookie")允许,前缀必须在表内。
var dslFields = map[string]bool{
	"uri": true, "method": true, "scheme": true, "host": true, "args": true,
	"queryString": true, "uriArgs": true,
	"userAgent": true, "referer": true, "cookie": true,
	"contentType": true, "contentLength": true,
	"bodyRaw": true, "formArgs": true, "bodyJson": true,
	"reqHeaders": true,
	"ip":         true, "country": true, "iso": true,
	"xff": true,
}

// dslOps 是白名单。
var dslOps = map[string]bool{
	"equals": true, "notEquals": true,
	"contains": true, "notContains": true,
	"startsWith": true, "endsWith": true,
	"rgx": true, "notRgx": true,
	"pm": true,
	"in": true,
	"gt": true, "gte": true, "lt": true, "lte": true,
	"exists": true, "notExists": true,
}

// dslTransforms 允许的输入预处理函数名。
var dslTransforms = map[string]bool{
	"lower": true, "upper": true, "trim": true,
	"urlDecode": true, "doubleUrlDecode": true,
	"htmlEntityDecode": true, "base64Decode": true,
	"removeWhitespace": true, "removeNull": true,
}

// dslActions / dslLogics 枚举。
var (
	dslActions = map[string]bool{"block": true, "allow": true, "log": true}
	dslLogics  = map[string]bool{"all": true, "any": true}
)

// dslCondition 是单条条件结构体。
type dslCondition struct {
	Field     string          `json:"field"`
	Op        string          `json:"op"`
	Value     json.RawMessage `json:"value"`
	CI        bool            `json:"ci"`
	Not       bool            `json:"not"`
	Transform []string        `json:"transform"`
}

// dslDoc 是整个 DSL 文档结构。
type dslDoc struct {
	Version    int            `json:"version"`
	Action     string         `json:"action"`
	Logic      string         `json:"logic"`
	Conditions []dslCondition `json:"conditions"`
}

// ValidateDSL 校验一段 DSL JSON 是否可用。任何非零 error 都意味着规则不
// 应入库/下发。给 pkg/web 与 pkg/rules 共用,保证行为一致。
func ValidateDSL(raw []byte) error {
	raw = []byte(strings.TrimSpace(string(raw)))
	if len(raw) == 0 {
		return fmt.Errorf("empty dsl content")
	}
	var d dslDoc
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&d); err != nil {
		return fmt.Errorf("json: %w", err)
	}
	if d.Version != 1 {
		return fmt.Errorf("unsupported version %d (want 1)", d.Version)
	}
	if d.Action == "" {
		d.Action = "block"
	}
	if !dslActions[d.Action] {
		return fmt.Errorf("action %q not in {block,allow,log}", d.Action)
	}
	if d.Logic == "" {
		d.Logic = "all"
	}
	if !dslLogics[d.Logic] {
		return fmt.Errorf("logic %q not in {all,any}", d.Logic)
	}
	if len(d.Conditions) == 0 {
		return fmt.Errorf("conditions must not be empty")
	}
	if len(d.Conditions) > 20 {
		return fmt.Errorf("too many conditions (%d; max 20)", len(d.Conditions))
	}
	for i, c := range d.Conditions {
		if err := validateCondition(c); err != nil {
			return fmt.Errorf("conditions[%d]: %w", i, err)
		}
	}
	return nil
}

func validateCondition(c dslCondition) error {
	if c.Field == "" {
		return fmt.Errorf("field required")
	}
	// 允许 reqHeaders.<name> 形式的字段。
	base := c.Field
	if idx := strings.IndexByte(base, '.'); idx > 0 {
		base = base[:idx]
		if base == "reqHeaders" && len(c.Field) == idx+1 {
			return fmt.Errorf("field %q must name a header after the dot", c.Field)
		}
	}
	if !dslFields[base] {
		return fmt.Errorf("field %q not supported", c.Field)
	}
	if !dslOps[c.Op] {
		return fmt.Errorf("op %q not supported", c.Op)
	}
	// exists/notExists 不需要 value;其他 op 需要。
	if c.Op != "exists" && c.Op != "notExists" && len(c.Value) == 0 {
		return fmt.Errorf("op %q requires value", c.Op)
	}
	// pm/in 要求 value 是非空数组。
	if c.Op == "pm" || c.Op == "in" {
		var arr []json.RawMessage
		if err := json.Unmarshal(c.Value, &arr); err != nil {
			return fmt.Errorf("op %q requires value to be an array", c.Op)
		}
		if len(arr) == 0 {
			return fmt.Errorf("op %q requires non-empty array", c.Op)
		}
	}
	// gt/gte/lt/lte 要求 value 是数字或数字字符串。
	if c.Op == "gt" || c.Op == "gte" || c.Op == "lt" || c.Op == "lte" {
		if !isNumericJSON(c.Value) {
			return fmt.Errorf("op %q requires numeric value", c.Op)
		}
	}
	for _, t := range c.Transform {
		if !dslTransforms[t] {
			return fmt.Errorf("transform %q not supported", t)
		}
	}
	return nil
}

// isNumericJSON 判断 JSON 值是否为 number 或"纯数字字符串",用于 gt/lt 类
// 数值比较。Lua 侧会做相同的宽容解析,以便 contentLength 这种字符串字段
// 直接参与阈值比较。
func isNumericJSON(raw json.RawMessage) bool {
	raw = []byte(strings.TrimSpace(string(raw)))
	if len(raw) == 0 {
		return false
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		return true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		var probe json.Number
		return json.Unmarshal([]byte(s), &probe) == nil
	}
	return false
}
