package waf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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
		Name: "[注入] SQL 注入特征", Stage: "request",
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

// TestIngestEventsHumanCategory 校验人机验证事件的归因(方案 §7.3 / §10.4)。
//
// 关键语义:归因看 rule 文件名前缀而不看状态码 —— 观察模式下发的是 challenge 但
// HTTP 层是 200,DENY 下发的是 block。action 必须原样入库,态势页靠它区分
// 「下发挑战」与「直接拒绝」。
func TestIngestEventsHumanCategory(t *testing.T) {
	setupEventLog(t)
	line, _ := json.Marshal(map[string]interface{}{
		"ts": float64(time.Now().Unix()), "ip": "3.3.3.3", "iso": "CN", "country": "China",
		"host": "www.example.com", "uri": "/download", "method": "GET",
		"action": "challenge", "rule": "om_waf/rules/human-3.lua",
		"detail": "challenge:om-challenge-site-3/CHALLENGE",
	})
	deny, _ := json.Marshal(map[string]interface{}{
		"ts": float64(time.Now().Unix()), "ip": "4.4.4.4", "host": "www.example.com",
		"uri": "/admin", "method": "POST", "action": "block",
		"rule": "om_waf/rules/human-3.lua", "detail": "deny:known-bot/DENY",
	})
	writeLines(t, EventLogPath(), string(line), string(deny))
	if n, err := IngestEvents(); err != nil || n != 2 {
		t.Fatalf("ingest: n=%d err=%v", n, err)
	}

	var events []db.WafEvent
	if err := db.Db.Order("id asc").Find(&events).Error; err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("want 2 rows, got %d", len(events))
	}
	for _, ev := range events {
		if ev.Rule != "人机验证" || ev.Category != "human" || ev.Level != "medium" {
			t.Fatalf("human-* mapping mismatch: %+v", ev)
		}
		if ev.SourceKey != "om_waf/rules/human-3.lua" {
			t.Fatalf("source_key must keep the rendered rule path: %+v", ev)
		}
	}
	// action 原样入库,不被 events.go 改写。
	if events[0].Action != "challenge" || events[1].Action != "block" {
		t.Fatalf("action must be stored verbatim: %q / %q", events[0].Action, events[1].Action)
	}
	// detail 携带 Anubis 回传的 X-Anubis-Rule / X-Anubis-Action,排障时能定位到具体规则。
	if !strings.Contains(events[0].Detail, "om-challenge-site-3") {
		t.Fatalf("detail lost anubis rule enrichment: %q", events[0].Detail)
	}
}

// TestLookupRuleMetaHuman 直接打 human-* 分支,不依赖 DB 里存在对应规则。
func TestLookupRuleMetaHuman(t *testing.T) {
	setupEventLog(t)
	for _, src := range []string{"om_waf/rules/human-1.lua", "human-42.lua"} {
		name, cat, lvl, ok := lookupRuleMeta(src)
		if !ok || name != "人机验证" || cat != "human" || lvl != "medium" {
			t.Fatalf("lookupRuleMeta(%q) = %q/%q/%q/%v", src, name, cat, lvl, ok)
		}
	}
}

// TestAnubisModelsCompile 哨兵:确保新增的人机验证模型字段不破坏结构编译。
func TestAnubisModelsCompile(t *testing.T) {
	_ = db.WafPolicy{ChallengeMode: "enforce", ChallengeDifficulty: 4,
		ChallengeAlgorithm: "fast", ChallengeExemptPaths: "/x",
		ChallengeExemptUA: "bot", ChallengeExemptIP: "10.0.0.0/8"}
	_ = db.WafChallengePage{SiteId: 0, Mode: "native", Title: "t", Template: "{{ANUBIS_HEAD}}"}
	_ = db.AnubisConfig{Enabled: true, PageRewrite: "native", PageSync: "db"}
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
