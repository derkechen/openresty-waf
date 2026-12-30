package web

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"om/pkg/db"
	"om/pkg/util"
	"om/pkg/waf"

	"github.com/labstack/echo/v4"
	log "github.com/sirupsen/logrus"
	"github.com/tidwall/gjson"
)

// IP 黑白名单控制面(需求 4)。
//   - 组:GET/POST/PUT/DELETE /api/v1/admin/waf/ip-groups
//   - 条目:GET/POST/PUT/DELETE /api/v1/admin/waf/ip-items(POST 支持 values 批量)
//   - 系统封禁:GET /api/v1/admin/waf/ip-bans、POST /api/v1/admin/waf/ip-bans/unban
//
// 写操作刻意**不调用 triggerWafSync**(避免 reload nginx):改为异步 waf.SyncIpList()
// 落 ip_list.json,数据面 Lua 每 3 秒热加载 —— 这就是「免 reload 实时生效」的实现路径。

// omIpctlURL 是引擎内部解封入口(仅 127.0.0.1 可达)。抽成变量便于单测指向假端口。
var omIpctlURL = "http://127.0.0.1/om_ipctl"

// triggerIpListSync 异步把有效名单渲染到磁盘。幂等 SyncIpList 内部无变化零 IO,
// 因此任意频次调用都安全,且不阻塞用户请求。
func triggerIpListSync() {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Errorf("ip list async sync panic: %v", r)
			}
		}()
		if err := waf.SyncIpList(); err != nil {
			log.Warnf("ip list async sync: %v", err)
		}
	}()
}

// validIpValue 校验单条 IP / CIDR(v4/v6)。
func validIpValue(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if strings.Contains(s, "/") {
		_, err := netip.ParsePrefix(s)
		return err == nil
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

// ---------- 组 ----------

func getIpGroups(c echo.Context) error {
	groups, err := (&db.IpListGroup{}).GetAll(c.QueryParam("type"))
	if err != nil {
		return wafErr(c, err)
	}
	// 附带每组条目数,前端列表用(轻量,组数量有限)。
	type groupView struct {
		db.IpListGroup
		ItemCount int64 `json:"item_count"`
	}
	out := make([]groupView, 0, len(groups))
	for _, g := range groups {
		var n int64
		_ = db.Db.Model(&db.IpListItem{}).Where("group_id = ?", g.ID).Count(&n).Error
		out = append(out, groupView{IpListGroup: g, ItemCount: n})
	}
	return c.JSON(http.StatusOK, echo.Map{"groups": out})
}

func addIpGroup(c echo.Context) error {
	var g db.IpListGroup
	if err := c.Bind(&g); err != nil {
		return wafErr(c, err)
	}
	g.ID = 0
	if msg := validateIpGroup(&g); msg != "" {
		return wafErr(c, errStr(msg))
	}
	if err := g.Insert(); err != nil {
		return wafErr(c, err)
	}
	triggerIpListSync()
	return c.JSON(http.StatusOK, g)
}

func setIpGroup(c echo.Context) error {
	var g db.IpListGroup
	if err := c.Bind(&g); err != nil {
		return wafErr(c, err)
	}
	if g.ID == 0 {
		return wafErr(c, errStr("缺少组 ID"))
	}
	if msg := validateIpGroup(&g); msg != "" {
		return wafErr(c, errStr(msg))
	}
	var old db.IpListGroup
	if err := old.Get(g.ID); err != nil {
		return wafErr(c, err)
	}
	// 类型创建后不可变:否则会把已有条目错误地划入另一类名单。
	if old.Type != g.Type {
		return wafErr(c, errStr("名单类型不可修改,请删除后重建"))
	}
	if err := g.Update(); err != nil {
		return wafErr(c, err)
	}
	triggerIpListSync()
	return c.JSON(http.StatusOK, "OK")
}

func delIpGroups(c echo.Context) error {
	var req struct {
		Keys []uint `json:"keys"`
	}
	if err := c.Bind(&req); err != nil {
		return wafErr(c, err)
	}
	if err := (&db.IpListGroup{}).DeleteAll(req.Keys); err != nil {
		return wafErr(c, err)
	}
	triggerIpListSync()
	return c.JSON(http.StatusOK, "OK")
}

func validateIpGroup(g *db.IpListGroup) string {
	if g.Type != "black" && g.Type != "white" {
		return "类型只能是 black 或 white"
	}
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" {
		return "组名称不能为空"
	}
	if len([]rune(g.Name)) > 64 {
		return "组名称最长 64 字符"
	}
	return ""
}

// ---------- 条目 ----------

func getIpItems(c echo.Context) error {
	gid := uint(atoiOr(c.QueryParam("group_id"), 0))
	items, err := (&db.IpListItem{}).ListByGroup(gid)
	if err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{"items": items})
}

// ipItemCreate 支持单条与批量:优先取 values 数组,兼容只传 value 的单条形式。
func addIpItem(c echo.Context) error {
	var req struct {
		GroupId   uint       `json:"group_id"`
		Value     string     `json:"value"`
		Values    []string   `json:"values"`
		Enabled   *bool      `json:"enabled"`
		ExpiresAt *time.Time `json:"expires_at"`
		Remark    string     `json:"remark"`
	}
	if err := c.Bind(&req); err != nil {
		return wafErr(c, err)
	}
	var g db.IpListGroup
	if err := g.Get(req.GroupId); err != nil {
		return wafErr(c, errStr("名单组不存在"))
	}

	// 归集本次要新增的值列表(values 优先,否则退化到单条 value)。
	list := req.Values
	if len(list) == 0 && strings.TrimSpace(req.Value) != "" {
		list = []string{req.Value}
	}
	if len(list) == 0 {
		return wafErr(c, errStr("至少需要一个 IP / CIDR"))
	}

	// 已存在的值集合,批量导入时跳过重复(幂等,避免粘贴多次报错)。
	existing := map[string]bool{}
	if cur, err := (&db.IpListItem{}).ListByGroup(g.ID); err == nil {
		for _, it := range cur {
			existing[it.Value] = true
		}
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	var toAdd []db.IpListItem
	seen := map[string]bool{}
	for _, raw := range list {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		if !validIpValue(v) {
			return wafErr(c, errStr("非法 IP / CIDR:"+v))
		}
		if existing[v] {
			continue
		}
		seen[v] = true
		toAdd = append(toAdd, db.IpListItem{
			GroupId:   g.ID,
			Value:     v,
			Enabled:   enabled,
			ExpiresAt: req.ExpiresAt,
			Remark:    strings.TrimSpace(req.Remark),
		})
	}
	if len(toAdd) > 0 {
		if err := (&db.IpListItem{}).BulkCreate(toAdd); err != nil {
			return wafErr(c, err)
		}
	}
	triggerIpListSync()
	return c.JSON(http.StatusOK, echo.Map{"added": len(toAdd)})
}

func setIpItem(c echo.Context) error {
	var it db.IpListItem
	if err := c.Bind(&it); err != nil {
		return wafErr(c, err)
	}
	if it.ID == 0 {
		return wafErr(c, errStr("缺少条目 ID"))
	}
	it.Value = strings.TrimSpace(it.Value)
	if !validIpValue(it.Value) {
		return wafErr(c, errStr("非法 IP / CIDR"))
	}
	var old db.IpListItem
	if err := old.Get(it.ID); err != nil {
		return wafErr(c, err)
	}
	it.GroupId = old.GroupId // 不允许跨组迁移。
	if err := it.Update(); err != nil {
		return wafErr(c, err)
	}
	triggerIpListSync()
	return c.JSON(http.StatusOK, "OK")
}

func delIpItems(c echo.Context) error {
	var req struct {
		Keys []uint `json:"keys"`
	}
	if err := c.Bind(&req); err != nil {
		return wafErr(c, err)
	}
	if err := (&db.IpListItem{}).DeleteAll(req.Keys); err != nil {
		return wafErr(c, err)
	}
	triggerIpListSync()
	return c.JSON(http.StatusOK, "OK")
}

// ---------- 系统封禁(只读快照 + 解封) ----------

// ipBanView 是一条系统封禁/风险 IP。source: cc=确定封禁(带 TTL),freq=高频风险(未达硬封禁)。
type ipBanView struct {
	Ip          string `json:"ip"`
	Source      string `json:"source"`
	Region      string `json:"region"`
	Count       int64  `json:"count"`
	Expire      int64  `json:"expire"` // 绝对到期 unix 秒(0=未知)
	IsPermanent bool   `json:"is_permanent"`
}

func getIpBans(c echo.Context) error {
	stats := fetchOmStatsRaw()
	if !stats.Exists() {
		return c.JSON(http.StatusOK, echo.Map{"bans": []ipBanView{}})
	}
	// 永久黑名单现值集,用于标注某 IP 是否已转永久。
	permanent := map[string]bool{}
	if eff, err := (&db.IpListItem{}).ListEnabledEffective(time.Now().UTC()); err == nil {
		for _, e := range eff {
			if e.Type == "black" {
				permanent[e.Value] = true
			}
		}
	}

	out := []ipBanView{}
	appendBan := func(node gjson.Result, source string) {
		ip := node.Get("ip").String()
		if ip == "" {
			return
		}
		out = append(out, ipBanView{
			Ip:          ip,
			Source:      source,
			Region:      latestIpRegion(ip),
			Count:       node.Get("count").Int(),
			Expire:      node.Get("expire").Int(),
			IsPermanent: permanent[ip],
		})
	}
	for _, n := range stats.Get("banned").Array() {
		appendBan(n, "cc")
	}
	for _, n := range stats.Get("risk").Array() {
		appendBan(n, "freq")
	}
	return c.JSON(http.StatusOK, echo.Map{"bans": out})
}

func unbanIp(c echo.Context) error {
	var req struct {
		Ip string `json:"ip"`
	}
	if err := c.Bind(&req); err != nil {
		return wafErr(c, err)
	}
	req.Ip = strings.TrimSpace(req.Ip)
	if req.Ip == "" {
		return wafErr(c, errStr("缺少 IP"))
	}
	body, _ := json.Marshal(map[string]string{"action": "unban", "ip": req.Ip})
	resp, err := util.HttpPost(omIpctlURL, body)
	if err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{"ok": true, "engine": string(resp)})
}

// latestIpRegion 用该 IP 在 WafEvent 里最近一条的 iso/country/province/city 计算归属地,
// 避免 Go 侧另建 GeoIP 库。查不到返回"未知"。
func latestIpRegion(ip string) string {
	var ev db.WafEvent
	if err := db.Db.Where("ip = ?", ip).Order("ts desc").First(&ev).Error; err != nil {
		return "未知"
	}
	return ipRegion(ev.Iso, ev.Country, ev.Province, ev.City)
}

// errStr 把纯文本错误消息转为 error,统一走 wafErr 回给前端。
type strErr string

func (e strErr) Error() string { return string(e) }

func errStr(s string) error { return strErr(s) }
