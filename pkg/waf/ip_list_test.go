package waf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"om/pkg/db"
)

// setupIpList 建临时 SQLite + 一个启用节点(ConfigDir 指向 t.TempDir()),
// 返回该节点的落盘目录,供 SyncIpList 断言 ip_list.json。
func setupIpList(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := db.InitDB("sqlite", filepath.Join(dir, "data.db")); err != nil {
		t.Fatalf("init db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	configDir := filepath.Join(dir, "nginx", "lua")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	node := db.WafNode{Name: "local", Enabled: true, ConfigDir: configDir}
	if err := node.Insert(); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	return configDir
}

func mustGroup(t *testing.T, typ string, enabled bool) db.IpListGroup {
	t.Helper()
	g := db.IpListGroup{Type: typ, Name: typ + "-grp", Enabled: enabled}
	if err := g.Insert(); err != nil {
		t.Fatalf("insert group: %v", err)
	}
	return g
}

func mustItem(t *testing.T, gid uint, value string, enabled bool, expires *time.Time) {
	t.Helper()
	it := db.IpListItem{GroupId: gid, Value: value, Enabled: enabled, ExpiresAt: expires}
	if err := it.Insert(); err != nil {
		t.Fatalf("insert item: %v", err)
	}
}

func readIpListFile(t *testing.T, configDir string) ipListFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(configDir, ipListFileName))
	if err != nil {
		t.Fatalf("read ip_list.json: %v", err)
	}
	var f ipListFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("unmarshal ip_list.json: %v body=%s", err, string(b))
	}
	return f
}

// TestSyncIpListIdempotent 守护「内容不变绝不写盘」:第二次 SyncIpList 后
// ip_list.json 的 mtime 与字节必须一字不变(version 只取决于名单,不含时钟),
// 这样 cron 每分钟兜底与保存 API 任意频次调用都是零 IO,也不会误触发 Lua 重解析。
func TestSyncIpListIdempotent(t *testing.T) {
	configDir := setupIpList(t)
	g := mustGroup(t, "black", true)
	mustItem(t, g.ID, "1.2.3.4", true, nil)
	mustItem(t, g.ID, "2001:db8::1", true, nil)

	if err := SyncIpList(); err != nil {
		t.Fatalf("first sync: %v", err)
	}
	path := filepath.Join(configDir, ipListFileName)
	st1, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat after first sync: %v", err)
	}
	b1, _ := os.ReadFile(path)

	// mtime 在部分文件系统为秒级,等 >1s 再跑才能证明"没写"而非"写太快看不出来"。
	time.Sleep(1100 * time.Millisecond)
	if err := SyncIpList(); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	st2, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat after second sync: %v", err)
	}
	b2, _ := os.ReadFile(path)

	if !st1.ModTime().Equal(st2.ModTime()) {
		t.Fatalf("mtime changed on no-op sync: %v -> %v", st1.ModTime(), st2.ModTime())
	}
	if string(b1) != string(b2) {
		t.Fatalf("content changed on no-op sync:\n%s\n---\n%s", b1, b2)
	}
}

// TestSyncIpListMergesAndFilters 校验渲染合并语义:
//   - 精确/CIDR 归一化(10.0.0.5/24 → 10.0.0.0/24)并去重;
//   - 非法值跳过;
//   - 已过期条目过滤,未过期与永久保留;
//   - 组停用 / 条目停用不进入名单。
func TestSyncIpListMergesAndFilters(t *testing.T) {
	configDir := setupIpList(t)
	now := time.Now().UTC()
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)

	black := mustGroup(t, "black", true)
	// 归一化 + 去重:这两条都应是 10.0.0.0/24。
	mustItem(t, black.ID, "10.0.0.5/24", true, nil)
	mustItem(t, black.ID, "10.0.0.0/24", true, nil)
	mustItem(t, black.ID, "9.9.9.9", true, nil)
	// 过期 → 过滤;未过期 → 保留;永久 → 保留。
	mustItem(t, black.ID, "8.8.8.8", true, &past)
	mustItem(t, black.ID, "7.7.7.7", true, &future)
	mustItem(t, black.ID, "6.6.6.6", true, nil)
	// 停用条目 → 过滤。
	mustItem(t, black.ID, "5.5.5.5", false, nil)
	// 非法值 → 跳过(直接写库绕过 API 校验,验证渲染期兜底)。
	mustItem(t, black.ID, "not-an-ip", true, nil)

	white := mustGroup(t, "white", true)
	mustItem(t, white.ID, "127.0.0.1", true, nil)

	// 整组停用 → 其条目全部不生效。
	disabled := mustGroup(t, "black", false)
	mustItem(t, disabled.ID, "4.4.4.4", true, nil)

	if err := SyncIpList(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	f := readIpListFile(t, configDir)

	if contains(f.Black, "10.0.0.0/24") == false {
		t.Fatalf("expected normalized CIDR 10.0.0.0/24 in black, got %v", f.Black)
	}
	if countOf(f.Black, "10.0.0.0/24") != 1 {
		t.Fatalf("expected 10.0.0.0/24 deduped to one, got %v", f.Black)
	}
	wantIn := []string{"9.9.9.9", "7.7.7.7", "6.6.6.6"}
	for _, w := range wantIn {
		if !contains(f.Black, w) {
			t.Fatalf("expected %q in black, got %v", w, f.Black)
		}
	}
	wantOut := []string{"8.8.8.8", "5.5.5.5", "not-an-ip", "4.4.4.4"}
	for _, o := range wantOut {
		if contains(f.Black, o) {
			t.Fatalf("did NOT expect %q in black, got %v", o, f.Black)
		}
	}
	if !contains(f.White, "127.0.0.1") {
		t.Fatalf("expected 127.0.0.1 in white, got %v", f.White)
	}
}

// TestSyncIpListContentChangeRewrites 名单变化后必须重写(version 变),
// 与幂等用例互补,防止"永远跳过写盘"的错误实现蒙混过关。
func TestSyncIpListContentChangeRewrites(t *testing.T) {
	configDir := setupIpList(t)
	g := mustGroup(t, "black", true)
	mustItem(t, g.ID, "1.1.1.1", true, nil)
	if err := SyncIpList(); err != nil {
		t.Fatalf("first sync: %v", err)
	}
	f1 := readIpListFile(t, configDir)
	if !contains(f1.Black, "1.1.1.1") || contains(f1.Black, "2.2.2.2") {
		t.Fatalf("unexpected first snapshot: %+v", f1.Black)
	}

	mustItem(t, g.ID, "2.2.2.2", true, nil)
	if err := SyncIpList(); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	f2 := readIpListFile(t, configDir)
	if f1.Version == f2.Version {
		t.Fatalf("version should change after adding item: %q", f2.Version)
	}
	if !contains(f2.Black, "1.1.1.1") || !contains(f2.Black, "2.2.2.2") {
		t.Fatalf("unexpected second snapshot: %+v", f2.Black)
	}
}

func contains(list []string, s string) bool { return countOf(list, s) > 0 }

func countOf(list []string, s string) int {
	n := 0
	for _, v := range list {
		if v == s {
			n++
		}
	}
	return n
}

// TestNormalizeIpValue 校验渲染层对 IP/CIDR 的规范化:IPv4/IPv6/CIDR 掩码归一,非法拒绝。
func TestNormalizeIpValue(t *testing.T) {
	ok := map[string]string{
		"1.2.3.4":       "1.2.3.4",
		" 1.2.3.4 ":     "1.2.3.4",
		"10.0.0.5/24":   "10.0.0.0/24",
		"2001:db8::1":   "2001:db8::1",
		"2001:db8::/32": "2001:db8::/32",
	}
	for in, want := range ok {
		got, valid := normalizeIpValue(in)
		if !valid || got != want {
			t.Fatalf("normalizeIpValue(%q)=%q,%v want %q,true", in, got, valid, want)
		}
	}
	for _, bad := range []string{"", "  ", "abc", "1.2.3.256", "10.0.0.0/40", "::x"} {
		if _, valid := normalizeIpValue(bad); valid {
			t.Fatalf("normalizeIpValue(%q) should be invalid", bad)
		}
	}
}

// TestLookupRuleMetaIpList 需求 4:黑/白名单事件在 lookupRuleMeta 正确归类,
// 使事件页把白名单放行显示为低风险审计、黑名单显示为高危拦截。
func TestLookupRuleMetaIpList(t *testing.T) {
	name, cat, lvl, ok := lookupRuleMeta("ip-blacklist")
	if !ok || name != "IP 黑名单" || cat != "blacklist" || lvl != "high" {
		t.Fatalf("ip-blacklist meta = %q/%q/%q/%v", name, cat, lvl, ok)
	}
	name, cat, lvl, ok = lookupRuleMeta("ip-whitelist")
	if !ok || name != "IP 白名单(放行)" || cat != "whitelist" || lvl != "low" {
		t.Fatalf("ip-whitelist meta = %q/%q/%q/%v", name, cat, lvl, ok)
	}
}
