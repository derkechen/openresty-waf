package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"om/pkg/db"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// 需求 2:拦截事件独立页的后端只读接口。
//   - GET /api/v1/admin/waf/events         分页 + 多维过滤(类型/地域/时间/IP/站点/动作/关键字)
//   - GET /api/v1/admin/waf/events/filters 返回 distinct category / country 供前端下拉
//
// 数据源为 WafEvent(引擎写事件经 cron tail 入库),每行后端算好 region 文案(需求 1)。

// wafEventView 是事件页一行:DB 字段 + 计算好的 region。
type wafEventView struct {
	Id        uint      `json:"id"`
	Ts        time.Time `json:"ts"`
	Ip        string    `json:"ip"`
	Region    string    `json:"region"`
	Iso       string    `json:"iso"`
	Country   string    `json:"country"`
	Province  string    `json:"province"`
	City      string    `json:"city"`
	Host      string    `json:"host"`
	Uri       string    `json:"uri"`
	Method    string    `json:"method"`
	Rule      string    `json:"rule"`
	Category  string    `json:"category"`
	Level     string    `json:"level"`
	Action    string    `json:"action"`
	Detail    string    `json:"detail"`
	SourceKey string    `json:"source_key"`
}

// eventQuery 从 query 构造带过滤条件的基础查询。抽成闭包让 Count 与 Find 复用同一套
// 条件而互不干扰(GORM 执行链会消费 statement,不能同一 builder 跑两次)。
func eventQuery(c echo.Context) *gorm.DB {
	q := c.QueryParams()
	d := db.Db.Model(&db.WafEvent{})

	// 时间:range(1h/24h/7d/30d)或精确 start/end(RFC3339);两者都给了取交集。
	if rng := q.Get("range"); rng != "" {
		if w, _ := rangeToWindow(rng); w > 0 {
			d = d.Where("ts >= ?", time.Now().UTC().Add(-w))
		}
	}
	if s := q.Get("start"); s != "" {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			d = d.Where("ts >= ?", t.UTC())
		}
	}
	if e := q.Get("end"); e != "" {
		if t, err := time.Parse(time.RFC3339, e); err == nil {
			d = d.Where("ts <= ?", t.UTC())
		}
	}

	// 等值过滤(列名固定,值走占位符)。
	type eqf struct{ col, key string }
	for _, f := range []eqf{
		{"category", "category"}, {"country", "country"}, {"iso", "iso"},
		{"ip", "ip"}, {"host", "host"}, {"action", "action"}, {"level", "level"},
	} {
		if v := q.Get(f.key); v != "" {
			d = d.Where(f.col+" = ?", v)
		}
	}
	// 关键字:uri / rule 模糊(需求要求可按攻击类型/地域/时间查,keyword 为补充)。
	if kw := strings.TrimSpace(q.Get("keyword")); kw != "" {
		like := "%" + kw + "%"
		d = d.Where("uri LIKE ? OR rule LIKE ?", like, like)
	}
	return d
}

func listWafEvents(c echo.Context) error {
	q := c.QueryParams()
	page := atoiOr(q.Get("page"), 1)
	size := atoiOr(q.Get("size"), 20)
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	if size > 200 {
		size = 200 // 上限,防拉爆前端渲染。
	}

	var total int64
	if err := eventQuery(c).Count(&total).Error; err != nil {
		return wafErr(c, err)
	}

	order := "ts desc"
	if q.Get("sort") == "ts asc" {
		order = "ts asc"
	}
	var rows []db.WafEvent
	if err := eventQuery(c).Order(order).Offset((page - 1) * size).Limit(size).Find(&rows).Error; err != nil {
		return wafErr(c, err)
	}

	out := make([]wafEventView, 0, len(rows))
	for _, r := range rows {
		out = append(out, wafEventView{
			Id: r.ID, Ts: r.Ts, Ip: r.Ip,
			Region: ipRegion(r.Iso, r.Country, r.Province, r.City),
			Iso:    r.Iso, Country: r.Country, Province: r.Province, City: r.City,
			Host: r.Host, Uri: r.Uri, Method: r.Method, Rule: r.Rule,
			Category: r.Category, Level: r.Level, Action: r.Action,
			Detail: r.Detail, SourceKey: r.SourceKey,
		})
	}

	pages := int(total) / size
	if int(total)%size > 0 {
		pages++
	}
	return c.JSON(http.StatusOK, echo.Map{
		"page":  page,
		"size":  size,
		"total": total,
		"pages": pages,
		"data":  out,
	})
}

// wafEventFilters 提供事件页筛选下拉的候选值。distinct 走索引/全表扫描均可接受(事件量受保留窗口约束)。
func wafEventFilters(c echo.Context) error {
	cats := []string{}
	if err := db.Db.Model(&db.WafEvent{}).Where("category <> ''").Distinct().Order("category asc").Pluck("category", &cats).Error; err != nil {
		return wafErr(c, err)
	}
	countries := []string{}
	if err := db.Db.Model(&db.WafEvent{}).Where("country <> ''").Distinct().Order("country asc").Pluck("country", &countries).Error; err != nil {
		return wafErr(c, err)
	}
	return c.JSON(http.StatusOK, echo.Map{
		"categories": cats,
		"countries":  countries,
	})
}

func atoiOr(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}
