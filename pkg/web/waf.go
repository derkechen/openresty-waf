package web

import (
	"net/http"
	"om/pkg/db"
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
	r.ID = 0
	if err := r.Insert(); err != nil {
		return wafErr(c, err)
	}
	triggerWafSync()
	return c.JSON(http.StatusOK, "OK")
}

func setWafRule(c echo.Context) error {
	var r db.WafRule
	if err := c.Bind(&r); err != nil {
		return wafErr(c, err)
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
