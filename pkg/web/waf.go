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

// validateWafRule 对新增/更新全局规则做必填与基本合法性检查:
//   - name 不能为空且长度合理(UI 列表需要辨认);
//   - content 不能为空,否则渲染出的 lua 文件永远只会执行站点限定 guard,
//     用户会误以为“规则已生效”。
//
// 规则是全局库资产,不再绑定策略;策略通过「策略引用规则」关联使用它。
// 返回非空字符串视为错误信息,调用方将其作为 JSON error 直接回给前端。
func validateWafRule(r *db.WafRule) string {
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
	if msg := validateChallengePolicyFields(&p); msg != "" {
		return c.JSON(http.StatusOK, echo.Map{"error": msg})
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
	if msg := validateChallengePolicyFields(&p); msg != "" {
		return c.JSON(http.StatusOK, echo.Map{"error": msg})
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
	// 清理这些策略对全局规则的引用,避免孤儿关联。
	if err := (&db.WafPolicyRule{}).DeleteByPolicy(req.Keys); err != nil {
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
	return c.JSON(http.StatusOK, echo.Map{"rules": list})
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
	// 级联清理这些规则在所有策略上的引用,避免孤儿关联。
	if err := (&db.WafPolicyRule{}).DeleteByRuleIds(req.Keys); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

// ---------- policy-rules (策略引用全局规则库) ----------

// policyRuleView 是「某策略对某条全局规则的引用视图」:规则元数据 + 两级启停。
type policyRuleView struct {
	Id          uint   `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Stage       string `json:"stage"`
	ThreatLevel string `json:"threat_level"`
	Category    string `json:"category"`
	Description string `json:"description"`
	RuleEnabled bool   `json:"rule_enabled"` // 库级启用(规则自身)
	Enabled     bool   `json:"enabled"`      // 策略关联级启用
	Linked      bool   `json:"linked"`       // 该策略是否已引用
}

// getPolicyRules 返回指定策略「已引用的规则」与「库中尚未引用的可选规则」。
func getPolicyRules(c echo.Context) error {
	var q struct {
		PolicyId uint `query:"policy_id"`
	}
	_ = c.Bind(&q)
	if q.PolicyId == 0 {
		return wafErr(c, fmt.Errorf("缺少 policy_id"))
	}
	var pol db.WafPolicy
	if err := pol.Get(q.PolicyId); err != nil {
		return wafErr(c, fmt.Errorf("策略 #%d 不存在", q.PolicyId))
	}
	all, err := (&db.WafRule{}).GetAll()
	if err != nil {
		return wafErr(c, err)
	}
	links, err := (&db.WafPolicyRule{}).GetByPolicy(q.PolicyId)
	if err != nil {
		return wafErr(c, err)
	}
	linkByRule := make(map[uint]db.WafPolicyRule, len(links))
	for _, l := range links {
		linkByRule[l.RuleId] = l
	}

	linked := make([]policyRuleView, 0)
	available := make([]policyRuleView, 0)
	for _, r := range all {
		v := policyRuleView{
			Id: r.ID, Name: r.Name, Kind: r.Kind, Stage: r.Stage,
			ThreatLevel: r.ThreatLevel, Category: r.Category,
			Description: r.Description, RuleEnabled: r.Enabled,
		}
		if l, ok := linkByRule[r.ID]; ok {
			v.Enabled = l.Enabled
			v.Linked = true
			linked = append(linked, v)
		} else {
			available = append(available, v)
		}
	}
	return c.JSON(http.StatusOK, echo.Map{
		"policy":    pol,
		"rules":     linked,
		"available": available,
	})
}

// addPolicyRules 为策略批量建立对全局规则的引用(幂等),新引用默认关闭不误伤。
func addPolicyRules(c echo.Context) error {
	var req struct {
		PolicyId uint   `json:"policy_id"`
		RuleIds  []uint `json:"rule_ids"`
		Enabled  *bool  `json:"enabled"`
	}
	if err := c.Bind(&req); err != nil {
		return wafErr(c, err)
	}
	if req.PolicyId == 0 || len(req.RuleIds) == 0 {
		return wafErr(c, fmt.Errorf("缺少 policy_id 或 rule_ids"))
	}
	var pol db.WafPolicy
	if err := pol.Get(req.PolicyId); err != nil {
		return wafErr(c, fmt.Errorf("策略 #%d 不存在", req.PolicyId))
	}
	enabled := false
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	link := db.WafPolicyRule{}
	for _, rid := range req.RuleIds {
		if err := link.UpsertLink(req.PolicyId, rid, enabled); err != nil {
			return wafErr(c, err)
		}
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

// setPolicyRule 切换某策略对某条已引用规则的启停。
func setPolicyRule(c echo.Context) error {
	var req struct {
		PolicyId uint `json:"policy_id"`
		RuleId   uint `json:"rule_id"`
		Enabled  bool `json:"enabled"`
	}
	if err := c.Bind(&req); err != nil {
		return wafErr(c, err)
	}
	if req.PolicyId == 0 || req.RuleId == 0 {
		return wafErr(c, fmt.Errorf("缺少 policy_id 或 rule_id"))
	}
	if err := (&db.WafPolicyRule{}).SetLinkEnabled(req.PolicyId, req.RuleId, req.Enabled); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

// delPolicyRule 移除某策略对某条规则的引用(不删除全局规则本身)。
func delPolicyRule(c echo.Context) error {
	var req struct {
		PolicyId uint `json:"policy_id"`
		RuleId   uint `json:"rule_id"`
	}
	if err := c.Bind(&req); err != nil {
		return wafErr(c, err)
	}
	if req.PolicyId == 0 || req.RuleId == 0 {
		return wafErr(c, fmt.Errorf("缺少 policy_id 或 rule_id"))
	}
	if err := (&db.WafPolicyRule{}).DeleteLink(req.PolicyId, req.RuleId); err != nil {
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
