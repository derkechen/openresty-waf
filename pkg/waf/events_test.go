package waf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"om/pkg/db"
)

// setupEventLog 建一个内存 SQLite,并把事件日志路径与游标都指向 t.TempDir()。
// 通过环境变量覆盖,避免依赖真实 /opt/om 目录。
func setupEventLog(t *testing.T) (logPath, cursor string) {
	t.Helper()
	dir := t.TempDir()
	dsn := filepath.Join(dir, "data.db")
	if err := db.InitDB("sqlite", dsn); err != nil {
		t.Fatalf("init db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	logPath = filepath.Join(dir, "waf_events.log")
	cursor = logPath + ".cursor"
	t.Setenv("OM_WAF_EVENT_LOG", logPath)
	return logPath, cursor
}

// writeLines 按行追写并保证结尾带换行,模拟 Lua 的 io.open("a") 语义。
func writeLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open event log: %v", err)
	}
	defer f.Close()
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			t.Fatalf("write line: %v", err)
		}
	}
}

// TestIngestEventsBasic 覆盖最常见的成功路径:三行 JSON 事件写入后,
// IngestEvents 应把三行都入库;第二次调用应无新增(offset 已推进)。
// 并检查 rule 元数据反查:custom-*.lua → DB 里的 name/category/level。
func TestIngestEventsBasic(t *testing.T) {
	logPath, _ := setupEventLog(t)

	rule := db.WafRule{
		PolicyId: 1, Name: "[注入] SQL 注入特征", Stage: "request",
		ThreatLevel: "high", Category: "injection", Enabled: true,
	}
	if err := rule.Insert(); err != nil {
		t.Fatalf("seed rule: %v", err)
	}

	// 一行合法、一行坏 JSON、一行 cc-*。
	l1, _ := json.Marshal(map[string]interface{}{
		"ts": float64(time.Now().Unix()), "ip": "1.2.3.4", "iso": "US", "country": "United States",
		"host": "a.example.com", "uri": "/admin?id=1 union select", "method": "GET",
		"action": "block", "rule": "om_waf/rules/custom-1-1.lua", "detail": "SQLi 特征命中",
	})
	l2, _ := json.Marshal(map[string]interface{}{
		"ts": float64(time.Now().Unix()), "ip": "5.6.7.8", "host": "b.example.com",
		"uri": "/x", "method": "GET", "action": "block", "rule": "om_waf/rules/cc-9.lua",
	})
	writeLines(t, logPath, string(l1), "{not-a-json", string(l2))

	n, err := IngestEvents()
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if n != 2 {
		t.Fatalf("want 2 events, got %d", n)
	}

	var events []db.WafEvent
	if err := db.Db.Order("id asc").Find(&events).Error; err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("want 2 db rows, got %d", len(events))
	}
	// 第一条:custom-* 反查命中。
	if events[0].Rule != "[注入] SQL 注入特征" || events[0].Category != "injection" || events[0].Level != "high" {
		t.Fatalf("rule lookup mismatch: %+v", events[0])
	}
	// 第二条:cc-* 走内置映射。
	if events[1].Rule != "CC 频率限制" || events[1].Category != "cc" || events[1].Level != "high" {
		t.Fatalf("cc lookup mismatch: %+v", events[1])
	}

	// 幂等:第二次调用不应新增任何事件。
	n2, err := IngestEvents()
	if err != nil {
		t.Fatalf("second ingest: %v", err)
	}
	if n2 != 0 {
		t.Fatalf("want 0 new events on re-ingest, got %d", n2)
	}
}

// TestIngestEventsRotationTolerance 校验文件轮转(同路径被截断/重写)时游标能自适应。
func TestIngestEventsRotationTolerance(t *testing.T) {
	logPath, _ := setupEventLog(t)

	first, _ := json.Marshal(map[string]interface{}{
		"ts": time.Now().Unix(), "ip": "1.1.1.1", "host": "a", "uri": "/one",
		"action": "block", "rule": "unknown.lua",
	})
	writeLines(t, logPath, string(first))
	if _, err := IngestEvents(); err != nil {
		t.Fatalf("ingest first: %v", err)
	}

	// 模拟 logrotate: truncate + rewrite 更短内容。
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	second, _ := json.Marshal(map[string]interface{}{
		"ts": time.Now().Unix(), "ip": "2.2.2.2", "host": "b", "uri": "/two",
		"action": "block", "rule": "unknown2.lua",
	})
	writeLines(t, logPath, string(second))
	n, err := IngestEvents()
	if err != nil {
		t.Fatalf("ingest after rotate: %v", err)
	}
	if n != 1 {
		t.Fatalf("want 1 event after rotation, got %d", n)
	}
	var events []db.WafEvent
	if err := db.Db.Order("id desc").Limit(1).Find(&events).Error; err != nil {
		t.Fatalf("query last: %v", err)
	}
	if len(events) == 0 || events[0].Ip != "2.2.2.2" {
		t.Fatalf("expected rotated event persisted, got %+v", events)
	}
}

// TestIngestEventsNoFile 校验日志文件尚未产生时的行为:返回 0 而非错误。
func TestIngestEventsNoFile(t *testing.T) {
	setupEventLog(t)
	n, err := IngestEvents()
	if err != nil {
		t.Fatalf("ingest with missing file should not err: %v", err)
	}
	if n != 0 {
		t.Fatalf("want 0 events, got %d", n)
	}
}

// TestLookupRuleMetaFallback 校验未知/缺失规则的反查回退不阻塞主流程。
func TestLookupRuleMetaFallback(t *testing.T) {
	setupEventLog(t)
	// 不存在的 rule id → 反查失败,应保留原始 rule/source_key/category=unknown。
	line, _ := json.Marshal(map[string]interface{}{
		"ts": time.Now().Unix(), "ip": "9.9.9.9", "host": "z", "uri": "/miss",
		"action": "block", "rule": "om_waf/rules/custom-1-99999.lua",
	})
	logPath := EventLogPath()
	writeLines(t, logPath, string(line))
	if _, err := IngestEvents(); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	var events []db.WafEvent
	if err := db.Db.Find(&events).Error; err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("want 1 event, got %d", len(events))
	}
	if events[0].Category != "unknown" || events[0].Level != "medium" {
		t.Fatalf("expected fallback defaults, got %+v", events[0])
	}
	if events[0].SourceKey == "" {
		t.Fatalf("source_key must be preserved for debugging")
	}
}
