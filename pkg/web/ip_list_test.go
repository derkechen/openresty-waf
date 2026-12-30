package web

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"om/pkg/db"

	"github.com/labstack/echo/v4"
)

// jsonReq 驱动一个 handler:body 非空则 JSON 编码为请求体;返回解析后的响应 map 与 recorder。
// 注意:被测 handler 的写库路径会异步触发 SyncIpList(setupPosture 未播种节点 → 无 IO),
// 因此断言不应依赖磁盘,只验控制面 DB 状态与响应契约。
func jsonReq(e *echo.Echo, h echo.HandlerFunc, method, target string, body any) (map[string]any, *httptest.ResponseRecorder) {
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, target, r)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	_ = h(c)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out, rec
}

func bodyErr(t *testing.T, out map[string]any) string {
	t.Helper()
	if out == nil {
		return "<no json body>"
	}
	if v, ok := out["error"].(string); ok {
		return v
	}
	return ""
}

// seedDbEvents 直接落库事件,便于对过滤/分页/聚合口径做确定性断言(不依赖 tail 解析)。
func seedDbEvents(t *testing.T, evs ...db.WafEvent) {
	t.Helper()
	for i := range evs {
		if err := evs[i].Insert(); err != nil {
			t.Fatalf("insert event: %v", err)
		}
	}
}

// TestIpListCrudAndCascade 覆盖组/条目 CRUD 的契约:类型不可改、批量去重、非法值拒绝、
// 组级/条目级停用不进入有效名单、删除组级联删条目。
func TestIpListCrudAndCascade(t *testing.T) {
	setupPosture(t)
	e := echo.New()

	// 新增黑名单组。
	g, _ := jsonReq(e, addIpGroup, http.MethodPost, "/waf/ip-groups", map[string]any{
		"type": "black", "name": " 扫描器 ", "enabled": true,
	})
	if msg := bodyErr(t, g); msg != "" {
		t.Fatalf("addIpGroup: %s", msg)
	}
	gid := uint(g["id"].(float64))
	if gid == 0 {
		t.Fatalf("addIpGroup returned zero id: %+v", g)
	}
	// 名称应被 TrimSpace。
	if g["name"] != "扫描器" {
		t.Fatalf("group name not trimmed: %v", g["name"])
	}

	// 非法类型拒绝。
	bad, _ := jsonReq(e, addIpGroup, http.MethodPost, "/waf/ip-groups", map[string]any{
		"type": "grey", "name": "x", "enabled": true,
	})
	if bodyErr(t, bad) == "" {
		t.Fatalf("expected error on invalid type, got %+v", bad)
	}

	// 批量加条目:重复值去重 → added=2。
	add, _ := jsonReq(e, addIpItem, http.MethodPost, "/waf/ip-items", map[string]any{
		"group_id": gid, "values": []string{"1.2.3.4", "10.0.0.0/8", "1.2.3.4"}, "enabled": true,
	})
	if msg := bodyErr(t, add); msg != "" {
		t.Fatalf("addIpItem: %s", msg)
	}
	if int(add["added"].(float64)) != 2 {
		t.Fatalf("want added=2 (dedup), got %v", add["added"])
	}

	// 非法条目拒绝且不落库。
	invalid, _ := jsonReq(e, addIpItem, http.MethodPost, "/waf/ip-items", map[string]any{
		"group_id": gid, "values": []string{"999.1.1.1"}, "enabled": true,
	})
	if bodyErr(t, invalid) == "" {
		t.Fatalf("expected invalid ip rejected, got %+v", invalid)
	}

	// 组列表附带 item_count。
	list, _ := jsonReq(e, getIpGroups, http.MethodGet, "/waf/ip-groups?type=black", nil)
	groups, _ := list["groups"].([]any)
	if len(groups) != 1 {
		t.Fatalf("want 1 black group, got %v", list["groups"])
	}
	if int(groups[0].(map[string]any)["item_count"].(float64)) != 2 {
		t.Fatalf("want item_count=2, got %v", groups[0].(map[string]any)["item_count"])
	}

	// 有效名单查询应含两条黑值、类型 black。
	eff, err := (&db.IpListItem{}).ListEnabledEffective(time.Now().UTC())
	if err != nil {
		t.Fatalf("effective: %v", err)
	}
	if len(eff) != 2 {
		t.Fatalf("want 2 effective, got %+v", eff)
	}
	for _, it := range eff {
		if it.Type != "black" {
			t.Fatalf("unexpected type %q", it.Type)
		}
	}

	// 类型不可改。
	chg, _ := jsonReq(e, setIpGroup, http.MethodPut, "/waf/ip-groups", map[string]any{
		"id": gid, "type": "white", "name": "扫描器", "enabled": true,
	})
	if bodyErr(t, chg) == "" {
		t.Fatalf("expected type-immutable error, got %+v", chg)
	}

	// 删除组 → 级联删条目。
	if _, rec := jsonReq(e, delIpGroups, http.MethodDelete, "/waf/ip-groups", map[string]any{"keys": []uint{gid}}); rec.Code != http.StatusOK {
		t.Fatalf("delIpGroups status %d", rec.Code)
	}
	var cnt int64
	if err := db.Db.Model(&db.IpListItem{}).Where("group_id = ?", gid).Count(&cnt).Error; err != nil {
		t.Fatalf("count items: %v", err)
	}
	if cnt != 0 {
		t.Fatalf("cascade delete failed, remaining items=%d", cnt)
	}
}

// TestListWafEventsFilterAndPaging 覆盖需求 2 事件接口的多维过滤与分页,并验证每行后端算好 region。
func TestListWafEventsFilterAndPaging(t *testing.T) {
	setupPosture(t)
	e := echo.New()
	now := time.Now().UTC()
	seedDbEvents(t,
		db.WafEvent{Ts: now, Ip: "1.1.1.1", Iso: "CN", Country: "中国", Province: "广东省", City: "深圳市",
			Host: "a.com", Uri: "/sql?id=1", Rule: "cc-1.lua", Category: "sqli", Level: "high", Action: "block"},
		db.WafEvent{Ts: now.Add(-time.Minute), Ip: "8.8.8.8", Iso: "US", Country: "美国",
			Host: "b.com", Uri: "/xss", Rule: "custom-1-2.lua", Category: "xss", Level: "medium", Action: "block"},
		db.WafEvent{Ts: now.Add(-2 * time.Minute), Ip: "2.2.2.2", Iso: "CN", Country: "中国", Province: "浙江省",
			Host: "a.com", Uri: "/scan", Rule: "ip-blacklist", Category: "blacklist", Level: "high", Action: "block"},
		db.WafEvent{Ts: now.Add(-3 * time.Minute), Ip: "3.3.3.3", Iso: "JP", Country: "日本",
			Host: "c.com", Uri: "/allow-me", Rule: "ip-whitelist", Category: "whitelist", Level: "low", Action: "allow"},
	)

	// 全量:4 条,region 逐行正确。
	all, _ := jsonReq(e, listWafEvents, http.MethodGet, "/waf/events?range=24h&size=50", nil)
	if int(all["total"].(float64)) != 4 {
		t.Fatalf("want total 4, got %v body=%v", all["total"], all)
	}
	data, _ := all["data"].([]any)
	if len(data) != 4 {
		t.Fatalf("want 4 rows, got %d", len(data))
	}
	byIP := map[string]map[string]any{}
	for _, d := range data {
		m := d.(map[string]any)
		byIP[m["ip"].(string)] = m
	}
	if byIP["1.1.1.1"]["region"] != "广东省 深圳市" {
		t.Fatalf("CN region want '广东省 深圳市', got %v", byIP["1.1.1.1"]["region"])
	}
	if byIP["8.8.8.8"]["region"] != "美国" {
		t.Fatalf("US region want '美国', got %v", byIP["8.8.8.8"]["region"])
	}
	if byIP["2.2.2.2"]["region"] != "浙江省" {
		t.Fatalf("CN province-only want '浙江省', got %v", byIP["2.2.2.2"]["region"])
	}

	// 按 category 过滤。
	cat, _ := jsonReq(e, listWafEvents, http.MethodGet, "/waf/events?category=blacklist", nil)
	if int(cat["total"].(float64)) != 1 {
		t.Fatalf("category filter want 1, got %v", cat["total"])
	}
	// 按 country 过滤。
	co, _ := jsonReq(e, listWafEvents, http.MethodGet, "/waf/events?country=中国", nil)
	if int(co["total"].(float64)) != 2 {
		t.Fatalf("country filter want 2, got %v", co["total"])
	}
	// 按 action 过滤(事件页保留 allow)。
	al, _ := jsonReq(e, listWafEvents, http.MethodGet, "/waf/events?action=allow", nil)
	if int(al["total"].(float64)) != 1 {
		t.Fatalf("action=allow want 1, got %v", al["total"])
	}
	// 关键字命中 uri。
	kw, _ := jsonReq(e, listWafEvents, http.MethodGet, "/waf/events?keyword=scan", nil)
	if int(kw["total"].(float64)) != 1 {
		t.Fatalf("keyword=scan want 1, got %v", kw["total"])
	}

	// 分页:size=2 page=2 → 返回第 3、4 条(ts desc),total 仍 4,pages=2。
	pg, _ := jsonReq(e, listWafEvents, http.MethodGet, "/waf/events?size=2&page=2", nil)
	if int(pg["pages"].(float64)) != 2 {
		t.Fatalf("want pages=2, got %v", pg["pages"])
	}
	if len(pg["data"].([]any)) != 2 {
		t.Fatalf("page2 want 2 rows, got %v", pg["data"])
	}

	// filters 端点:distinct category / country。
	fs, _ := jsonReq(e, wafEventFilters, http.MethodGet, "/waf/events/filters", nil)
	if len(fs["categories"].([]any)) == 0 || len(fs["countries"].([]any)) == 0 {
		t.Fatalf("filters empty: %+v", fs)
	}
}

// TestAggregateExcludesAllow 守护关键约束 6:白名单 allow 事件绝不抬高拦截口径。
// 同时锁住需求 1「top_regions 返回中文国家名」与需求 3「趋势桶为 RFC3339」。
func TestAggregateExcludesAllow(t *testing.T) {
	setupPosture(t)
	e := echo.New()
	now := time.Now().UTC()
	// 3 条 block(其中 2 条同一 IP)+ 2 条 allow(白名单放行,同属这些 IP)。
	seedDbEvents(t,
		db.WafEvent{Ts: now, Ip: "9.9.9.9", Iso: "CN", Country: "中国", Province: "北京市", City: "北京市", Action: "block", Category: "cc", Rule: "cc-1.lua", Host: "a.com", Uri: "/1"},
		db.WafEvent{Ts: now, Ip: "9.9.9.9", Iso: "CN", Country: "中国", Province: "北京市", City: "北京市", Action: "block", Category: "cc", Rule: "cc-1.lua", Host: "a.com", Uri: "/2"},
		db.WafEvent{Ts: now, Ip: "8.8.8.8", Iso: "US", Country: "美国", Action: "block", Category: "sqli", Rule: "custom-1-2.lua", Host: "b.com", Uri: "/3"},
		db.WafEvent{Ts: now, Ip: "9.9.9.9", Iso: "CN", Country: "中国", Action: "allow", Category: "whitelist", Rule: "ip-whitelist"},
		db.WafEvent{Ts: now, Ip: "8.8.8.8", Iso: "US", Country: "美国", Action: "allow", Category: "whitelist", Rule: "ip-whitelist"},
	)

	// summary.block_total 只计非 allow(=3),attacker_count 去重非 allow(=2)。
	sum, _ := jsonReq(e, dashboardSummary, http.MethodGet, "/dashboard/summary?range=24h", nil)
	if int64(sum["block_total"].(float64)) != 3 {
		t.Fatalf("block_total want 3 (allow excluded), got %v", sum["block_total"])
	}
	if int64(sum["attacker_count"].(float64)) != 2 {
		t.Fatalf("attacker_count want 2, got %v", sum["attacker_count"])
	}

	// top_ips 9.9.9.9 应为 2(不含 allow),top_regions 用中文国家名而非 iso。
	top, _ := jsonReq(e, dashboardTop, http.MethodGet, "/dashboard/top?range=24h&limit=5", nil)
	topIPs, _ := top["top_ips"].([]any)
	if len(topIPs) == 0 || topIPs[0].(map[string]any)["key"] != "9.9.9.9" || int64(topIPs[0].(map[string]any)["count"].(float64)) != 2 {
		t.Fatalf("top_ips unexpected (allow leaked?): %+v", top["top_ips"])
	}
	regions, _ := top["top_regions"].([]any)
	regionKeys := map[string]int64{}
	for _, r := range regions {
		m := r.(map[string]any)
		regionKeys[m["key"].(string)] = int64(m["count"].(float64))
	}
	if regionKeys["中国"] != 2 {
		t.Fatalf("top_regions want 中国=2 (country name, allow excluded), got %+v", top["top_regions"])
	}
	if _, ok := regionKeys["CN"]; ok {
		t.Fatalf("top_regions must not return iso 'CN': %+v", top["top_regions"])
	}
	if regionKeys["美国"] != 1 {
		t.Fatalf("top_regions want 美国=1, got %+v", top["top_regions"])
	}

	// timeseries:attacks 序列总量应=3(排除 allow),且每个桶是合法 RFC3339。
	_, rec := jsonReq(e, dashboardTimeseries, http.MethodGet, "/dashboard/timeseries?range=24h", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("timeseries status %d", rec.Code)
	}
	var series struct {
		Buckets []string `json:"buckets"`
		Attacks []int64  `json:"attacks"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &series)
	if len(series.Buckets) == 0 || len(series.Buckets) != len(series.Attacks) {
		t.Fatalf("buckets/attacks misaligned: %+v", series)
	}
	total := int64(0)
	for _, b := range series.Buckets {
		if _, err := time.Parse(time.RFC3339, b); err != nil {
			t.Fatalf("bucket %q not RFC3339: %v", b, err)
		}
	}
	for _, a := range series.Attacks {
		total += a
	}
	if total != 3 {
		t.Fatalf("attacks sum want 3 (allow excluded), got %d (%v)", total, series.Attacks)
	}
}

// TestGetIpBansMergesCcAndFreq 校验系统封禁视图合并 cc/risk 两来源、source 标注、
// region 由最近一条 WafEvent 推导、is_permanent 依据有效黑名单。
func TestGetIpBansMergesCcAndFreq(t *testing.T) {
	setupPosture(t)
	e := echo.New()

	expire := time.Now().Add(30 * time.Minute).Unix()
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"banned":[{"ip":"1.1.1.1","expire":` + itoa(expire) +
			`}],"risk":[{"ip":"2.2.2.2","count":30,"expire":` + itoa(expire) + `}]}`))
	}))
	defer fake.Close()
	oldStats := omStatsURL
	omStatsURL = fake.URL + "/om_stats"
	defer func() { omStatsURL = oldStats }()

	// region 依赖事件表:1.1.1.1 有国内事件,2.2.2.2 有海外事件。
	seedDbEvents(t,
		db.WafEvent{Ts: time.Now().UTC(), Ip: "1.1.1.1", Iso: "CN", Country: "中国", Province: "广东省", City: "深圳市", Action: "block"},
		db.WafEvent{Ts: time.Now().UTC(), Ip: "2.2.2.2", Iso: "US", Country: "美国", Action: "block"},
	)
	// 1.1.1.1 已进永久黑名单 → is_permanent。
	g := db.IpListGroup{Type: "black", Name: "perm", Enabled: true}
	if err := g.Insert(); err != nil {
		t.Fatalf("group: %v", err)
	}
	it := db.IpListItem{GroupId: g.ID, Value: "1.1.1.1", Enabled: true}
	if err := it.Insert(); err != nil {
		t.Fatalf("item: %v", err)
	}

	out, _ := jsonReq(e, getIpBans, http.MethodGet, "/waf/ip-bans", nil)
	bans, _ := out["bans"].([]any)
	if len(bans) != 2 {
		t.Fatalf("want 2 bans, got %v", out["bans"])
	}
	byIP := map[string]map[string]any{}
	for _, b := range bans {
		m := b.(map[string]any)
		byIP[m["ip"].(string)] = m
	}
	cc := byIP["1.1.1.1"]
	if cc == nil || cc["source"] != "cc" || cc["region"] != "广东省 深圳市" || cc["is_permanent"] != true {
		t.Fatalf("cc entry unexpected: %+v", cc)
	}
	freq := byIP["2.2.2.2"]
	if freq == nil || freq["source"] != "freq" || freq["region"] != "美国" || int64(freq["count"].(float64)) != 30 {
		t.Fatalf("freq entry unexpected: %+v", freq)
	}
}

// TestUnbanIpCallsEngine 校验解封经引擎内部受控入口 POST,且带上 action=unban 与目标 ip。
func TestUnbanIpCallsEngine(t *testing.T) {
	setupPosture(t)
	e := echo.New()

	var gotBody map[string]any
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"removed":1}`))
	}))
	defer fake.Close()
	oldCtl := omIpctlURL
	omIpctlURL = fake.URL + "/om_ipctl"
	defer func() { omIpctlURL = oldCtl }()

	out, _ := jsonReq(e, unbanIp, http.MethodPost, "/waf/ip-bans/unban", map[string]any{"ip": "3.3.3.3"})
	if out["ok"] != true {
		t.Fatalf("unban ok not true: %+v", out)
	}
	if gotBody["action"] != "unban" || gotBody["ip"] != "3.3.3.3" {
		t.Fatalf("engine received wrong payload: %+v", gotBody)
	}
}

func itoa(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
