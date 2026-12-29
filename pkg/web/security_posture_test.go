package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"om/pkg/db"
	"om/pkg/waf"

	"github.com/labstack/echo/v4"
)

// setupPosture 建 SQLite + 临时事件日志,方便 IngestEvents 与 handler 共用同一份数据。
// 返回的 dir 是 t.TempDir,自动清理。
func setupPosture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	t.Setenv("OM_WAF_EVENT_LOG", filepath.Join(dir, "waf_events.log"))
	// 隔离现网:把 stats 拉取指向一个不存在的端口。不这么做的话，单测在“跑着服务的
	// 机器”上会读到真实流量并多出几十个分钟桶 —— 本轮在靶机上实测到这个假失败，
	// 而在开发机上因为 80 端口没人监听而恰好通过。“只在开发机绿”不是绿。
	old := omStatsURL
	omStatsURL = "http://127.0.0.1:1/om_stats"
	t.Cleanup(func() { omStatsURL = old })
	return dir
}

// seedEvents 通过 Lua 相同格式的日志行喂给 IngestEvents,以覆盖 ingest 与聚合的联动。
// 事件时间戳由 past offset 控制,方便测试时间窗口。
func seedEvents(t *testing.T, dir string, events []map[string]interface{}) {
	t.Helper()
	path := filepath.Join(dir, "waf_events.log")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open log: %v", err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			t.Fatalf("encode: %v", err)
		}
	}
	if _, err := waf.IngestEvents(); err != nil {
		t.Fatalf("ingest: %v", err)
	}
}

func TestDashboardSummary(t *testing.T) {
	dir := setupPosture(t)
	now := time.Now().Unix()
	seedEvents(t, dir, []map[string]interface{}{
		{"ts": now, "ip": "1.1.1.1", "host": "a", "uri": "/x", "action": "block", "rule": "cc-1.lua"},
		{"ts": now - 30, "ip": "1.1.1.1", "host": "a", "uri": "/y", "action": "block", "rule": "cc-1.lua"},
		{"ts": now - 60, "ip": "2.2.2.2", "host": "b", "uri": "/z", "action": "block", "rule": "cc-2.lua"},
		// 超出 24h 窗口的旧事件不应被计入。
		{"ts": now - 86400*3, "ip": "3.3.3.3", "host": "c", "uri": "/old", "action": "block", "rule": "cc-3.lua"},
	})

	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/dashboard/summary?range=24h", nil)
	rec := httptest.NewRecorder()
	ctx := e.NewContext(req, rec)
	if err := dashboardSummary(ctx); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status: %d", rec.Code)
	}
	var out map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, rec.Body.String())
	}
	if got := int64(out["block_total"].(float64)); got != 3 {
		t.Fatalf("block_total want 3, got %v", out["block_total"])
	}
	if got := int64(out["attacker_count"].(float64)); got != 2 {
		t.Fatalf("attacker_count want 2, got %v", out["attacker_count"])
	}
}

func TestDashboardTimeseriesBucketing(t *testing.T) {
	setupPosture(t)
	dir := filepath.Dir(EventLogPathForTest(t))
	now := time.Now().UTC()
	// 三个不同分钟 + 一个小时前;测试分钟粒度能落到 4 个桶。
	seedEvents(t, dir, []map[string]interface{}{
		{"ts": now.Add(-1 * time.Minute).Unix(), "ip": "1.1.1.1", "host": "a", "uri": "/1", "action": "block", "rule": "cc-1.lua"},
		{"ts": now.Add(-2 * time.Minute).Unix(), "ip": "2.2.2.2", "host": "a", "uri": "/2", "action": "block", "rule": "cc-1.lua"},
		{"ts": now.Add(-3 * time.Minute).Unix(), "ip": "2.2.2.2", "host": "a", "uri": "/3", "action": "block", "rule": "cc-1.lua"},
		{"ts": now.Add(-61 * time.Minute).Unix(), "ip": "3.3.3.3", "host": "a", "uri": "/4", "action": "block", "rule": "cc-1.lua"},
	})

	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/dashboard/timeseries?range=24h", nil)
	rec := httptest.NewRecorder()
	ctx := e.NewContext(req, rec)
	if err := dashboardTimeseries(ctx); err != nil {
		t.Fatalf("handler: %v", err)
	}
	var out struct {
		Unit     string   `json:"unit"`
		Buckets  []string `json:"buckets"`
		Attacks  []int64  `json:"attacks"`
		Requests []int64  `json:"requests"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, rec.Body.String())
	}
	if out.Unit != "minute" {
		t.Fatalf("want minute unit, got %q", out.Unit)
	}
	if len(out.Buckets) != 4 {
		t.Fatalf("want 4 buckets, got %d (%v)", len(out.Buckets), out.Buckets)
	}
	// 倒数第 2 分钟桶应有 2 次(2.2.2.2 的两个事件)。
	sum := int64(0)
	for _, v := range out.Attacks {
		sum += v
	}
	if sum != 4 {
		t.Fatalf("want attack sum 4, got %d (%v)", sum, out.Attacks)
	}
}

func TestDashboardTopAndLive(t *testing.T) {
	dir := setupPosture(t)
	now := time.Now().Unix()
	seedEvents(t, dir, []map[string]interface{}{
		{"ts": now, "ip": "9.9.9.9", "host": "hot.example", "uri": "/a", "action": "block", "rule": "cc-1.lua", "iso": "CN"},
		{"ts": now, "ip": "9.9.9.9", "host": "hot.example", "uri": "/b", "action": "block", "rule": "cc-1.lua", "iso": "CN"},
		{"ts": now, "ip": "8.8.8.8", "host": "warm.example", "uri": "/c", "action": "block", "rule": "cc-2.lua", "iso": "US"},
	})

	e := echo.New()

	// Top
	req := httptest.NewRequest(http.MethodGet, "/dashboard/top?range=24h&limit=5", nil)
	rec := httptest.NewRecorder()
	ctx := e.NewContext(req, rec)
	if err := dashboardTop(ctx); err != nil {
		t.Fatalf("top: %v", err)
	}
	var top struct {
		TopIPs []struct {
			Key   string `json:"key"`
			Count int64  `json:"count"`
		} `json:"top_ips"`
		TopHosts []struct {
			Key   string `json:"key"`
			Count int64  `json:"count"`
		} `json:"top_hosts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &top); err != nil {
		t.Fatalf("top unmarshal: %v body=%s", err, rec.Body.String())
	}
	if len(top.TopIPs) == 0 || top.TopIPs[0].Key != "9.9.9.9" || top.TopIPs[0].Count != 2 {
		t.Fatalf("top ips unexpected: %+v", top.TopIPs)
	}
	if len(top.TopHosts) == 0 || top.TopHosts[0].Key != "hot.example" {
		t.Fatalf("top hosts unexpected: %+v", top.TopHosts)
	}

	// Live
	req = httptest.NewRequest(http.MethodGet, "/dashboard/live", nil)
	rec = httptest.NewRecorder()
	ctx = e.NewContext(req, rec)
	if err := dashboardLive(ctx); err != nil {
		t.Fatalf("live: %v", err)
	}
	var live struct {
		Recent []map[string]interface{} `json:"recent_blocked"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &live); err != nil {
		t.Fatalf("live unmarshal: %v body=%s", err, rec.Body.String())
	}
	if len(live.Recent) != 3 {
		t.Fatalf("want 3 recent events, got %d", len(live.Recent))
	}
}

// EventLogPathForTest 让测试能读到当前 env 指向的路径,避免依赖实现细节。
func EventLogPathForTest(t *testing.T) string {
	t.Helper()
	v := os.Getenv("OM_WAF_EVENT_LOG")
	if v == "" {
		t.Fatalf("OM_WAF_EVENT_LOG not set by test setup")
	}
	return v
}

// TestDashboardTopEmptyIsArray 锁住空态契约:无事件时 top_ips/top_hosts/top_cats/
// top_rules/top_regions 必须序列化为 [],而不是 null — 旧版 GORM Scan 到 nil 切片
// 会写 null,前端 echarts 报 "Cannot read properties of undefined (reading 'type')"。
func TestDashboardTopEmptyIsArray(t *testing.T) {
	setupPosture(t)
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/dashboard/top?range=24h", nil)
	rec := httptest.NewRecorder()
	ctx := e.NewContext(req, rec)
	if err := dashboardTop(ctx); err != nil {
		t.Fatalf("top: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, rec.Body.String())
	}
	for _, k := range []string{"top_ips", "top_hosts", "top_cats", "top_rules", "top_regions"} {
		v, ok := raw[k]
		if !ok {
			t.Fatalf("missing key %q in body: %s", k, rec.Body.String())
		}
		if string(v) != "[]" {
			t.Fatalf("%s want [], got %s", k, string(v))
		}
	}
}

// TestDashboardLiveEmptyRecentIsArray 同理锁住 live.recent_blocked 的空态。
func TestDashboardLiveEmptyRecentIsArray(t *testing.T) {
	setupPosture(t)
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/dashboard/live", nil)
	rec := httptest.NewRecorder()
	ctx := e.NewContext(req, rec)
	if err := dashboardLive(ctx); err != nil {
		t.Fatalf("live: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, rec.Body.String())
	}
	if string(raw["recent_blocked"]) != "[]" {
		t.Fatalf("recent_blocked want [], got %s", string(raw["recent_blocked"]))
	}
}
