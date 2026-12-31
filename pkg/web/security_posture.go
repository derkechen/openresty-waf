package web

import (
	"net/http"
	"om/pkg/db"
	"om/pkg/util"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/tidwall/gjson"
	"gorm.io/gorm"
)

// postureHostCond 依据 site_id 查询参数把"按站点查看"翻译成 WafEvent.host 上的过滤条件。
// 站点的 domains 是一段 JSON 数组;普通域名走等值匹配,*.example.com 通配符降级为
// host LIKE '%.example.com'。返回 active=false 表示未选站点(全局口径);站点不存在或
// 无有效域名时返回恒假条件 "1 = 0",让态势数据自然为空而不影响其它查询。
func postureHostCond(c echo.Context) (cond string, args []interface{}, active bool) {
	sid := c.QueryParam("site_id")
	if sid == "" || sid == "0" {
		return "", nil, false
	}
	id, err := strconv.Atoi(sid)
	if err != nil || id <= 0 {
		return "", nil, false
	}
	var s db.Site
	if gerr := s.Get(uint(id)); gerr != nil {
		return "1 = 0", nil, true
	}
	var parts []string
	var vals []interface{}
	gjson.Parse(s.Domains).ForEach(func(_, v gjson.Result) bool {
		d := strings.TrimSpace(v.String())
		if d == "" {
			return true
		}
		if strings.HasPrefix(d, "*.") {
			parts = append(parts, "host LIKE ?")
			vals = append(vals, "%"+strings.TrimPrefix(d, "*"))
			return true
		}
		parts = append(parts, "host = ?")
		vals = append(vals, d)
		return true
	})
	if len(parts) == 0 {
		return "1 = 0", nil, true
	}
	return "(" + strings.Join(parts, " OR ") + ")", vals, true
}

// 安全态势页对应的四个只读接口,数据源:
//   - WafEvent(SQLite):引擎侧的拦截事件,由 pkg/waf.IngestEvents 定时 tail 落库;
//   - om_stats(Lua kvdb):访问总数、QPS、独立访客、地域统计,复用现有 dashboard 通道。
//
// range 参数支持:1h / 24h / 7d / 30d,默认 24h。timeseries 在 <=24h 按分钟聚合,
// 更长按小时。所有查询均无写副作用,任何 DB 错误都走 500 通道。

// rangeToWindow 把 range 字符串映射到 (window, bucketUnit)。bucketUnit 为 "minute"
// 或 "hour"。非法 range 回退到 24h/minute,和前端下拉默认保持一致。
func rangeToWindow(r string) (time.Duration, string) {
	switch r {
	case "1h":
		return time.Hour, "minute"
	case "7d":
		return 7 * 24 * time.Hour, "hour"
	case "30d":
		return 30 * 24 * time.Hour, "hour"
	case "24h", "":
		return 24 * time.Hour, "minute"
	}
	return 24 * time.Hour, "minute"
}

// omStatsURL 是 Lua 侧聚合统计的拉取地址。生产默认不变;抽成变量只为了单测能把它
// 指向一个不存在的端口 —— 否则单测会读到宿主机的真实流量统计(在靶机上实测过:
// 一台跑着现网服务的机器上,TestDashboardTimeseriesBucketing 因为多收 55 个真实分钟桶而挂)。
var omStatsURL = "http://127.0.0.1/om_stats"

// fetchOmStatsRaw 拉取 Lua 侧的聚合数据;失败时返回空 gjson.Result,调用方按 .Exists() 判断。
func fetchOmStatsRaw() gjson.Result {
	data, err := util.HttpGet(omStatsURL + "?t=s")
	if err != nil {
		return gjson.Result{}
	}
	return gjson.ParseBytes(data)
}

// dashboardSummary 返回区间内的访问/拦截/独立访客/攻击者 4 个总数。
// 访问总数、独立访客取自 Lua 侧 kvdb 累计;拦截总数、攻击者数取自 WafEvent。
func dashboardSummary(c echo.Context) error {
	rng := c.QueryParam("range")
	window, _ := rangeToWindow(rng)
	since := time.Now().UTC().Add(-window)
	hostCond, hostArgs, scoped := postureHostCond(c)

	// 关键约束 6:白名单 allow 事件仅用于审计,不得计入"拦截"口径。
	// 按站点查看时,拦截/攻击者口径叠加 host 过滤(access_total、独立访客仍为全局,
	// 因为 Lua kvdb 计数不按站点区分)。
	blockQ := func() *gorm.DB {
		d := db.Db.Model(&db.WafEvent{}).Where("ts >= ? AND action != ?", since, "allow")
		if scoped {
			d = d.Where(hostCond, hostArgs...)
		}
		return d
	}
	var blockTotal, attackerCount int64
	if err := blockQ().Select("COUNT(*)").Scan(&blockTotal).Error; err != nil {
		return c.JSON(http.StatusOK, echo.Map{"error": err.Error()})
	}
	if err := blockQ().Distinct("ip").Count(&attackerCount).Error; err != nil {
		return c.JSON(http.StatusOK, echo.Map{"error": err.Error()})
	}

	// accessTotal 用「自启动累计」近似,和现有 dashboard 保持一致语义;
	// uniqueVisitors 用今日 UTC 的 uq 键。取不到时统一给 0,前端按 '-' 显示。
	// 注意:累计总数取 req_total(Lua 侧纯 "req" 键),而 "req" 字段是小时粒度 map,
	// 早期误读 stats.Get("req").Int() 对对象取整恒为 0,导致访问总数一直显示 0。
	stats := fetchOmStatsRaw()
	accessTotal := stats.Get("req_total").Int()
	uniq := int64(0)
	// Lua 侧 stats 输出把 uniq 作为顶层字段返回。
	uniq = stats.Get("uniq").Int()

	return c.JSON(http.StatusOK, echo.Map{
		"range":            orDefault(rng, "24h"),
		"window_seconds":   int64(window.Seconds()),
		"access_total":     accessTotal,
		"block_total":      blockTotal,
		"unique_visitors":  uniq,
		"attacker_count":   attackerCount,
		"scoped_by_site":   scoped,
		"generated_at":     time.Now().UTC().Format(time.RFC3339),
		"_stats_available": stats.Exists(),
	})
}

// dashboardTimeseries 按分钟/小时返回区间内的拦截与请求趋势。
// 返回: buckets[ts], attacks[], requests[]; buckets 长度 <=240,防止前端渲染卡顿。
func dashboardTimeseries(c echo.Context) error {
	rng := c.QueryParam("range")
	window, unit := rangeToWindow(rng)
	since := time.Now().UTC().Add(-window)

	type row struct {
		Bucket string
		N      int64
	}
	var attackRows []row
	// SQLite 端按分钟/小时截断,统一以 UTC 输出以便和 requests 键对齐。
	format := "%Y-%m-%d %H:%M"
	if unit == "hour" {
		format = "%Y-%m-%d %H:00"
	}
	hostCond, hostArgs, scoped := postureHostCond(c)
	q := db.Db.Model(&db.WafEvent{}).
		Select("strftime('"+format+"', ts) as bucket, COUNT(*) as n").
		Where("ts >= ? AND action != ?", since, "allow").
		Group("bucket").
		Order("bucket asc")
	if scoped {
		q = q.Where(hostCond, hostArgs...)
	}
	if err := q.Scan(&attackRows).Error; err != nil {
		return c.JSON(http.StatusOK, echo.Map{"error": err.Error()})
	}

	attackMap := make(map[string]int64, len(attackRows))
	for _, r := range attackRows {
		attackMap[r.Bucket] = r.N
	}

	// 请求趋势来自 Lua kvdb:stats?t=s 返回 { req: {"HH":cnt}, reqm: {"YYYY-MM-DD HH:MM":cnt}, ... }。
	// 分钟粒度走 reqm,小时粒度走 req。取不到就返回空数组,前端画一条 0 线。
	stats := fetchOmStatsRaw()
	reqMap := map[string]int64{}
	if unit == "minute" {
		stats.Get("reqm").ForEach(func(k, v gjson.Result) bool {
			// Lua 侧写入用 utctime,格式 "YYYY-MM-DD HH:MM"(与 attackMap 对齐)。
			reqMap[k.String()] = v.Int()
			return true
		})
	} else {
		// 小时粒度:把 req:{HH} 展开成 "YYYY-MM-DD HH:00"(今日),仅覆盖 24h 桶;
		// 更长的 range 只展示有数据的部分,不补齐空桶。
		today := time.Now().UTC().Format("2006-01-02")
		stats.Get("req").ForEach(func(k, v gjson.Result) bool {
			key := k.String()
			if len(key) == 2 {
				reqMap[today+" "+key+":00"] = v.Int()
			}
			return true
		})
	}

	buckets := make([]string, 0, len(attackMap)+len(reqMap))
	seen := map[string]bool{}
	for b := range attackMap {
		if !seen[b] {
			seen[b] = true
			buckets = append(buckets, b)
		}
	}
	for b := range reqMap {
		if !seen[b] {
			seen[b] = true
			buckets = append(buckets, b)
		}
	}
	sort.Strings(buckets)
	// 前端渲染上限,超过则从右往左保留最新的 240 个桶。
	if len(buckets) > 240 {
		buckets = buckets[len(buckets)-240:]
	}
	attacks := make([]int64, len(buckets))
	requests := make([]int64, len(buckets))
	for i, b := range buckets {
		attacks[i] = attackMap[b]
		requests[i] = reqMap[b]
	}
	// 需求 3:对外统一输出 RFC3339 UTC(如 2026-01-01T09:00:00Z),前端按浏览器本地时区渲染。
	isoBuckets := make([]string, len(buckets))
	for i, b := range buckets {
		isoBuckets[i] = labelToISO(b)
	}
	return c.JSON(http.StatusOK, echo.Map{
		"range":    orDefault(rng, "24h"),
		"unit":     unit,
		"buckets":  isoBuckets,
		"attacks":  attacks,
		"requests": requests,
	})
}

// dashboardTop 返回 4 类排行:攻击者 IP / 站点 / 规则+类型 / 来源地域。
// 每项默认取前 10,可用 limit 参数微调(1..50)。
func dashboardTop(c echo.Context) error {
	rng := c.QueryParam("range")
	window, _ := rangeToWindow(rng)
	since := time.Now().UTC().Add(-window)
	limit := 10
	if v := c.QueryParam("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 50 {
			limit = n
		}
	}

	type kv struct {
		Key string `json:"key"`
		N   int64  `json:"count"`
	}
	// 必须初始化为空切片,否则 GORM 无命中时 out == nil,JSON 序列化为 null,
	// 前端 echarts 会抛 "Cannot read properties of undefined (reading 'type')"。
	hostCond, hostArgs, scoped := postureHostCond(c)
	top := func(field string) ([]kv, error) {
		out := []kv{}
		d := db.Db.Model(&db.WafEvent{}).
			Select(field+" as key, COUNT(*) as n").
			Where("ts >= ? AND action != ? AND "+field+" != ''", since, "allow")
		if scoped {
			d = d.Where(hostCond, hostArgs...)
		}
		err := d.Group("key").Order("n desc").Limit(limit).
			Scan(&out).Error
		if err != nil {
			return nil, err
		}
		if out == nil {
			out = []kv{}
		}
		return out, nil
	}

	ips, err := top("ip")
	if err != nil {
		return c.JSON(http.StatusOK, echo.Map{"error": err.Error()})
	}
	hosts, err := top("host")
	if err != nil {
		return c.JSON(http.StatusOK, echo.Map{"error": err.Error()})
	}
	cats, err := top("category")
	if err != nil {
		return c.JSON(http.StatusOK, echo.Map{"error": err.Error()})
	}
	rules, err := top("rule")
	if err != nil {
		return c.JSON(http.StatusOK, echo.Map{"error": err.Error()})
	}
	// 需求 1:地域排行改用中文国家名(country 存的是 zh-CN 名,直接可读)。
	regions, err := top("country")
	if err != nil {
		return c.JSON(http.StatusOK, echo.Map{"error": err.Error()})
	}

	return c.JSON(http.StatusOK, echo.Map{
		"range":       orDefault(rng, "24h"),
		"top_ips":     ips,
		"top_hosts":   hosts,
		"top_cats":    cats,
		"top_rules":   rules,
		"top_regions": regions,
	})
}

// dashboardLive 返回系统资源 + 实时 QPS + 最近 20 条拦截事件,前端 5 秒轮询即可。
// 与 getRts 保持字段兼容(CPU/Mem/Disk),额外补上 reqs/last 事件。
func dashboardLive(c echo.Context) error {
	type liveEvent struct {
		Ts       time.Time `json:"ts"`
		Ip       string    `json:"ip"`
		Iso      string    `json:"iso"`
		Country  string    `json:"country"`
		Province string    `json:"province"`
		City     string    `json:"city"`
		Region   string    `json:"region"`
		Host     string    `json:"host"`
		Uri      string    `json:"uri"`
		Rule     string    `json:"rule"`
		Category string    `json:"category"`
		Level    string    `json:"level"`
		Detail   string    `json:"detail"`
	}
	recent := []liveEvent{}
	err := db.Db.Model(&db.WafEvent{}).
		Select("ts, ip, iso, country, province, city, host, uri, rule, category, level, detail").
		Order("ts desc").Limit(20).Scan(&recent).Error
	if err != nil {
		return c.JSON(http.StatusOK, echo.Map{"error": err.Error()})
	}
	if recent == nil {
		recent = []liveEvent{}
	}
	for i := range recent {
		recent[i].Region = ipRegion(recent[i].Iso, recent[i].Country, recent[i].Province, recent[i].City)
	}

	stats := fetchOmStatsRaw()
	totalReqs := stats.Get("req_total").Int()
	// 从 reqm 里取最近一分钟作为 QPS 基础,若无则回退到 req:HH / 60。
	var qps int64
	var latestMinute, latestVal int64
	stats.Get("reqm").ForEach(func(k, v gjson.Result) bool {
		// key 形如 "YYYY-MM-DD HH:MM",字典序即时间序。
		if ts := parseMinuteKey(k.String()); ts > latestMinute {
			latestMinute = ts
			latestVal = v.Int()
		}
		return true
	})
	if latestMinute > 0 {
		qps = latestVal / 60
	}

	cpuPercent, _ := cpu.Percent(500*time.Millisecond, false)
	var cpuV float64
	if len(cpuPercent) > 0 {
		cpuV = cpuPercent[0]
	}
	memInfo, _ := mem.VirtualMemory()
	diskUsage, _ := disk.Usage("/")

	return c.JSON(http.StatusOK, echo.Map{
		"cpu":            cpuV,
		"mem":            safePct(memInfo),
		"disk":           safePctDisk(diskUsage),
		"access_total":   totalReqs,
		"qps":            qps,
		"recent_blocked": recent,
		"generated_at":   time.Now().UTC().Format(time.RFC3339),
	})
}

// labelToISO 把内部对齐用的桶标签("YYYY-MM-DD HH:MM",小时粒度为 ":00")
// 转为 RFC3339 UTC。解析失败(理论上不会)原样返回,不阻断趋势输出。
func labelToISO(label string) string {
	t, err := time.Parse("2006-01-02 15:04", label)
	if err != nil {
		return label
	}
	return t.UTC().Format(time.RFC3339)
}

func parseMinuteKey(s string) int64 {
	t, err := time.Parse("2006-01-02 15:04", s)
	if err != nil {
		return 0
	}
	return t.Unix()
}

func safePct(m *mem.VirtualMemoryStat) float64 {
	if m == nil {
		return 0
	}
	return m.UsedPercent
}

func safePctDisk(d *disk.UsageStat) float64 {
	if d == nil {
		return 0
	}
	return d.UsedPercent
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
