package web

import (
	"fmt"
	"net/http"
	"strings"

	"om/pkg/db"
	"om/pkg/rules"
	"om/pkg/waf"

	"github.com/labstack/echo/v4"
	log "github.com/sirupsen/logrus"
)

type option struct {
	Label string `json:"label"`
	Value uint   `json:"value"`
}

func optionsFromSites(sites []db.Site) []option {
	out := []option{}
	for _, s := range sites {
		out = append(out, option{Label: s.Name, Value: s.ID})
	}
	return out
}

func optionsFromPolicies(list []db.WafPolicy) []option {
	out := []option{}
	for _, p := range list {
		out = append(out, option{Label: p.Name, Value: p.ID})
	}
	return out
}

func optionsFromNodes(list []db.WafNode) []option {
	out := []option{}
	for _, n := range list {
		out = append(out, option{Label: n.Name, Value: n.ID})
	}
	return out
}

func wafErr(c echo.Context, err error) error {
	return c.JSON(http.StatusOK, echo.Map{"error": err.Error()})
}

// triggerWafSync 在站点/证书等真实来源变更后,异步把派生态下发到启用的 uuWAF 节点。
// 幂等:Sync 内部按指纹跳过无变化的节点,因此频繁触发也安全,且不阻塞用户请求。
func triggerWafSync() {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Errorf("waf async sync panic: %v", r)
			}
		}()
		if _, err := waf.SyncAll(); err != nil {
			log.Warnf("waf async sync: %v", err)
		}
	}()
}

// validateWafRule 对新增/更新自定义规则做必填与基本合法性检查:
//   - policy_id 必须存在且策略启用;
//   - name 不能为空且长度合理(UI 列表需要辨认);
//   - content 不能为空,否则渲染出的 lua 文件永远只会执行站点限定 guard,
//     用户会误以为“规则已生效”。
//
// 返回非空字符串视为错误信息,调用方将其作为 JSON error 直接回给前端。
func validateWafRule(r *db.WafRule) string {
	if r.PolicyId == 0 {
		return "必须选择所属策略(先在「防护策略」创建并保存)"
	}
	var pol db.WafPolicy
	if err := pol.Get(r.PolicyId); err != nil {
		return fmt.Sprintf("策略 #%d 不存在,请重新选择", r.PolicyId)
	}
	name := strings.TrimSpace(r.Name)
	if name == "" {
		return "规则名称不能为空"
	}
	if len([]rune(name)) > 64 {
		return "规则名称最长 64 字符"
	}
	if strings.TrimSpace(r.Content) == "" {
		return "规则内容不能为空(Lua 至少写 `return false`,DSL 至少包含一个 condition)"
	}
	// Kind 归一化 + DSL 入库前强校验,避免下发后才在引擎里发现。
	r.Kind = rules.ValidKind(r.Kind)
	if r.Kind == "dsl" {
		if err := rules.ValidateDSL([]byte(r.Content)); err != nil {
			return "DSL 校验失败:" + err.Error()
		}
	}
	r.Name = name
	return ""
}

// ---------- nodes ----------

func getWafNodes(c echo.Context) error {
	nodes, err := (&db.WafNode{}).GetAll()
	if err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{"nodes": nodes})
}

func addWafNode(c echo.Context) error {
	var node db.WafNode
	if err := c.Bind(&node); err != nil {
		return wafErr(c, err)
	}
	node.ID = 0
	if err := node.Insert(); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

func setWafNode(c echo.Context) error {
	var node db.WafNode
	if err := c.Bind(&node); err != nil {
		return wafErr(c, err)
	}
	if err := node.Update(); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

func delWafNodes(c echo.Context) error {
	var req struct {
		Keys []uint `json:"keys"`
	}
	if err := c.Bind(&req); err != nil {
		return wafErr(c, err)
	}
	if err := (&db.WafNode{}).DeleteAll(req.Keys); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

// ---------- policies ----------

func getWafPolicies(c echo.Context) error {
	list, err := (&db.WafPolicy{}).GetAll()
	if err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{"policies": list})
}

func addWafPolicy(c echo.Context) error {
	var p db.WafPolicy
	if err := c.Bind(&p); err != nil {
		return wafErr(c, err)
	}
	p.ID = 0
	if err := p.Insert(); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

func setWafPolicy(c echo.Context) error {
	var p db.WafPolicy
	if err := c.Bind(&p); err != nil {
		return wafErr(c, err)
	}
	if err := p.Update(); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

func delWafPolicies(c echo.Context) error {
	var req struct {
		Keys []uint `json:"keys"`
	}
	if err := c.Bind(&req); err != nil {
		return wafErr(c, err)
	}
	if err := (&db.WafPolicy{}).DeleteAll(req.Keys); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

// ---------- rules ----------

func getWafRules(c echo.Context) error {
	list, err := (&db.WafRule{}).GetAll()
	if err != nil {
		return wafErr(c, err)
	}
	policies, err := (&db.WafPolicy{}).GetAll()
	if err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{
		"rules":          list,
		"policy_options": optionsFromPolicies(policies),
	})
}

func addWafRule(c echo.Context) error {
	var r db.WafRule
	if err := c.Bind(&r); err != nil {
		return wafErr(c, err)
	}
	if msg := validateWafRule(&r); msg != "" {
		return wafErr(c, fmt.Errorf("%s", msg))
	}
	if r.Stage == "" {
		r.Stage = "request"
	}
	if r.ThreatLevel == "" {
		r.ThreatLevel = "medium"
	}
	r.ID = 0
	if err := r.Insert(); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, echo.Map{"ok": true, "id": r.ID})
}

func setWafRule(c echo.Context) error {
	var r db.WafRule
	if err := c.Bind(&r); err != nil {
		return wafErr(c, err)
	}
	if r.ID == 0 {
		return wafErr(c, fmt.Errorf("缺少规则 id"))
	}
	if msg := validateWafRule(&r); msg != "" {
		return wafErr(c, fmt.Errorf("%s", msg))
	}
	if err := r.Update(); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

func delWafRules(c echo.Context) error {
	var req struct {
		Keys []uint `json:"keys"`
	}
	if err := c.Bind(&req); err != nil {
		return wafErr(c, err)
	}
	if err := (&db.WafRule{}).DeleteAll(req.Keys); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

// ---------- bindings (域名对象只来自 OM 站点) ----------

func getWafBindings(c echo.Context) error {
	list, err := (&db.WafSiteBinding{}).GetAll()
	if err != nil {
		return wafErr(c, err)
	}
	sites, err := (&db.Site{}).GetAll()
	if err != nil {
		return wafErr(c, err)
	}
	policies, err := (&db.WafPolicy{}).GetAll()
	if err != nil {
		return wafErr(c, err)
	}
	nodes, err := (&db.WafNode{}).GetAll()
	if err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{
		"bindings":       list,
		"site_options":   optionsFromSites(sites),
		"policy_options": optionsFromPolicies(policies),
		"node_options":   optionsFromNodes(nodes),
	})
}

func addWafBinding(c echo.Context) error {
	var b db.WafSiteBinding
	if err := c.Bind(&b); err != nil {
		return wafErr(c, err)
	}
	b.ID = 0
	if err := b.Insert(); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

func setWafBinding(c echo.Context) error {
	var b db.WafSiteBinding
	if err := c.Bind(&b); err != nil {
		return wafErr(c, err)
	}
	if err := b.Update(); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

func delWafBindings(c echo.Context) error {
	var req struct {
		Keys []uint `json:"keys"`
	}
	if err := c.Bind(&req); err != nil {
		return wafErr(c, err)
	}
	if err := (&db.WafSiteBinding{}).DeleteAll(req.Keys); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

// ---------- sync / status ----------

func syncWaf(c echo.Context) error {
	var req struct {
		NodeId uint `json:"node_id"`
	}
	_ = c.Bind(&req)

	if req.NodeId > 0 {
		var node db.WafNode
		if err := node.Get(req.NodeId); err != nil {
			return wafErr(c, err)
		}
		state, err := waf.Sync(node)
		if err != nil {
			return c.JSON(http.StatusOK, echo.Map{"error": err.Error(), "state": state})
		}
		return c.JSON(http.StatusOK, echo.Map{"state": state})
	}

	results, err := waf.SyncAll()
	if err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{"states": results})
}

func getWafStatus(c echo.Context) error {
	list, err := (&db.WafSyncState{}).GetAll()
	if err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{"states": list})
}
