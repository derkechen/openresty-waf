package waf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"om/pkg/db"
	"om/pkg/util"
)

// 挑战页落盘单测(方案 §12.2 L0)。
//
// 这里守护的是「实时生效 + 零 reload」这条需求的实现前提:
//   - 幂等(内容不变绝不写盘)→ cron 每分钟兜底不会造成持续 IO,也不会刷新 mtime;
//   - page_sync=disk 的「只播种不覆盖」→ 挂卷直改 HTML 的用法必须真的成立;
//   - prune 差集 → 删掉站点定制页后磁盘不能留下幽灵文件。

// setupPages 建内存/临时 SQLite,并把 util.HumanPageDir 指到 t.TempDir()。
// 返回页面目录,供断言直接 stat。
func setupPages(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := db.InitDB("sqlite", filepath.Join(dir, "data.db")); err != nil {
		t.Fatalf("init db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	pages := filepath.Join(dir, "human", "pages")
	if err := os.MkdirAll(pages, 0o755); err != nil {
		t.Fatalf("mkdir pages: %v", err)
	}
	old := util.HumanPageDir
	util.HumanPageDir = pages + string(os.PathSeparator)
	t.Cleanup(func() { util.HumanPageDir = old })
	return pages
}

// saveAnubisCfg 落全局配置(单行 ID=1),供各用例构造 page_rewrite/page_sync 场景。
func saveAnubisCfg(t *testing.T, a db.AnubisConfig) {
	t.Helper()
	if err := a.Save(); err != nil {
		t.Fatalf("save anubis config: %v", err)
	}
}

func nativePage(siteId uint, title, css string) db.WafChallengePage {
	return db.WafChallengePage{
		SiteId: siteId, Enabled: true, Mode: "native",
		Title: title, HeadHtml: `<link rel="icon" href="/i.png">`,
		BodyTop: `<div class="brand">ACME</div>`, BodyFoot: `<footer>(c) 2026</footer>`,
		Css: css,
	}
}

// TestSyncPagesIdempotent 校验「内容不变则完全不写盘」:第二次调用后 mtime 必须
// 一字不变。cron 每分钟都会兜底调一次,若刷新 mtime,page_sync=disk 的用户改动
// 判定与排障都会被污染。
func TestSyncPagesIdempotent(t *testing.T) {
	pages := setupPages(t)
	saveAnubisCfg(t, db.AnubisConfig{PageRewrite: "native", PageSync: "db", PageCacheTtl: 1})

	p := nativePage(0, "稍等", "#status{color:red}")
	if err := p.Save(); err != nil {
		t.Fatalf("save page: %v", err)
	}
	if err := SyncPages(); err != nil {
		t.Fatalf("first sync: %v", err)
	}
	file := filepath.Join(pages, "global.html")
	st1, err := os.Stat(file)
	if err != nil {
		t.Fatalf("global.html not written: %v", err)
	}
	idx1, err := os.Stat(filepath.Join(pages, pagesIndexFile))
	if err != nil {
		t.Fatalf("index.lua not written: %v", err)
	}
	// mtime 分辨率在部分文件系统上是秒级,等一会再比才能证明"没写"而不是"写得太快看不出来"。
	time.Sleep(1100 * time.Millisecond)

	if err := SyncPages(); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	st2, err := os.Stat(file)
	if err != nil {
		t.Fatalf("re-stat: %v", err)
	}
	idx2, err := os.Stat(filepath.Join(pages, pagesIndexFile))
	if err != nil {
		t.Fatalf("re-stat index: %v", err)
	}
	if !st1.ModTime().Equal(st2.ModTime()) {
		t.Fatalf("unchanged page must not be rewritten: %v vs %v", st1.ModTime(), st2.ModTime())
	}
	if !idx1.ModTime().Equal(idx2.ModTime()) {
		t.Fatalf("unchanged index.lua must not be rewritten: %v vs %v", idx1.ModTime(), idx2.ModTime())
	}
	// 临时文件绝不能残留:Lua 随时可能读到半截内容。
	if _, err := os.Stat(file + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("tmp file left behind: %v", err)
	}
}

// TestSyncPagesModeMatrix 覆盖 page_rewrite 与 page_sync 的组合语义。
// 这两项一旦与 UI 描述不符,就会出现"保存了却没变"的历史缺陷。
func TestSyncPagesModeMatrix(t *testing.T) {
	// off:一个字节都不产出。human-*.lua 的 challenge_uri 同时回落到 /.within.website/,
	// 因此 pages/ 里的任何残留都只会是垃圾。
	pages := setupPages(t)
	saveAnubisCfg(t, db.AnubisConfig{PageRewrite: "off", PageSync: "db"})
	p := nativePage(0, "t", "c")
	if err := p.Save(); err != nil {
		t.Fatalf("save page: %v", err)
	}
	if err := SyncPages(); err != nil {
		t.Fatalf("sync off: %v", err)
	}
	ents, err := os.ReadDir(pages)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(ents) != 0 {
		t.Fatalf("page_rewrite=off must produce no files, got %d", len(ents))
	}

	// db:总是以库内容覆盖磁盘(含用户手改)。
	saveAnubisCfg(t, db.AnubisConfig{PageRewrite: "native", PageSync: "db", PageCacheTtl: 2})
	if err := SyncPages(); err != nil {
		t.Fatalf("sync db: %v", err)
	}
	file := filepath.Join(pages, "global.html")
	if err := os.WriteFile(file, []byte("hand edited"), 0o644); err != nil {
		t.Fatalf("hand edit: %v", err)
	}
	if err := SyncPages(); err != nil {
		t.Fatalf("sync db again: %v", err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read after db sync: %v", err)
	}
	if string(data) == "hand edited" || !strings.Contains(string(data), secCSS) {
		t.Fatalf("page_sync=db must overwrite disk with DB content:\n%s", data)
	}
	idx, err := os.ReadFile(filepath.Join(pages, pagesIndexFile))
	if err != nil {
		t.Fatalf("read index: %v", err)
	}
	// index.lua 必须带上 Lua 侧一次 read 就能拿到全部决策信息:ttl / rewrite / 每页 file+mode+title。
	for _, want := range []string{"ttl = 2", `rewrite = "native"`, `["global"] = {`, `file = "global.html"`, `mode = "native"`, `title = "t"`} {
		if !strings.Contains(string(idx), want) {
			t.Fatalf("index.lua missing %q:\n%s", want, idx)
		}
	}
	// index.lua 必须是可执行的 Lua(return 一张表),否则 worker 侧 load 静默失败。
	src := strings.TrimSpace(string(idx))
	if !strings.HasPrefix(src, "--") || !strings.HasSuffix(src, "}") {
		t.Fatalf("index.lua must be a Lua chunk returning a table:\n%s", idx)
	}
}

// TestSyncPagesDiskMode 单独一个用例:page_sync=disk 时磁盘就是用户的直接编辑面,
// 后台保存必须「只播种不覆盖」,也不能 prune —— 否则这个字段本身就成了
// 「存了不生效」的历史缺陷。
func TestSyncPagesDiskMode(t *testing.T) {
	pages := setupPages(t)
	saveAnubisCfg(t, db.AnubisConfig{PageRewrite: "native", PageSync: "disk", PageCacheTtl: 1})
	seedPage := nativePage(0, "seed", "body{}")
	if err := seedPage.Save(); err != nil {
		t.Fatalf("save page: %v", err)
	}
	if err := SyncPages(); err != nil {
		t.Fatalf("disk sync seed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pages, "global.html")); err != nil {
		t.Fatalf("disk mode must seed a missing page: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pages, "global.html"), []byte("mine"), 0o644); err != nil {
		t.Fatalf("write user content: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pages, pagesIndexFile), []byte("keep-me"), 0o644); err != nil {
		t.Fatalf("write user index: %v", err)
	}
	if err := SyncPages(); err != nil {
		t.Fatalf("disk sync again: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(pages, "global.html"))
	if err != nil {
		t.Fatalf("read disk-mode page: %v", err)
	}
	if string(got) != "mine" {
		t.Fatalf("page_sync=disk must not overwrite existing file, got %q", got)
	}
	if gotIdx, _ := os.ReadFile(filepath.Join(pages, pagesIndexFile)); string(gotIdx) != "keep-me" {
		t.Fatal("page_sync=disk must not overwrite existing index.lua")
	}
	// disk 模式下也不 prune:目录里放着的可能是用户自己的片段。
	if err := os.WriteFile(filepath.Join(pages, "site-99.html"), []byte("fragment"), 0o644); err != nil {
		t.Fatalf("plant fragment: %v", err)
	}
	if err := SyncPages(); err != nil {
		t.Fatalf("disk sync third: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pages, "site-99.html")); err != nil {
		t.Fatalf("page_sync=disk must not prune unknown files: %v", err)
	}

	// 切回 db:立即重盖磁盘 —— 这是「误切成 disk 后保存无效」的一键恢复路径。
	saveAnubisCfg(t, db.AnubisConfig{PageRewrite: "native", PageSync: "db", PageCacheTtl: 1})
	if err := SyncPages(); err != nil {
		t.Fatalf("back to db: %v", err)
	}
	if again, _ := os.ReadFile(filepath.Join(pages, "global.html")); string(again) == "mine" {
		t.Fatal("switching back to db must re-override the disk immediately")
	}
	if _, err := os.Stat(filepath.Join(pages, "site-99.html")); !os.IsNotExist(err) {
		t.Fatalf("db mode must prune the orphan fragment, err=%v", err)
	}
}

// TestSyncPagesPrune 校验删页后磁盘同步清理,以及 index.lua 只登记 DB 里存在的页。
// 反过来也必须成立:停用的页(enabled=false)要从 index.lua 消失,让 Lua 回落全局页。
func TestSyncPagesPrune(t *testing.T) {
	pages := setupPages(t)
	saveAnubisCfg(t, db.AnubisConfig{PageRewrite: "native", PageSync: "db", PageCacheTtl: 1})

	g := nativePage(0, "global", "body{}")
	s := nativePage(7, "site7", "#status{}")
	s2 := nativePage(8, "site8", "#progress{}")
	for _, p := range []db.WafChallengePage{g, s, s2} {
		if err := p.Save(); err != nil {
			t.Fatalf("save page %d: %v", p.SiteId, err)
		}
	}
	if err := SyncPages(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	for _, name := range []string{"global.html", "site-7.html", "site-8.html"} {
		if _, err := os.Stat(filepath.Join(pages, name)); err != nil {
			t.Fatalf("expected %s written: %v", name, err)
		}
	}

	// 停用站点 8 的定制 → index.lua 不再登记,磁盘文件被 prune。
	s2.Enabled = false
	if err := s2.Save(); err != nil {
		t.Fatalf("disable site8: %v", err)
	}
	if err := SyncPages(); err != nil {
		t.Fatalf("sync after disable: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pages, "site-8.html")); !os.IsNotExist(err) {
		t.Fatalf("disabled page must be pruned, stat err=%v", err)
	}
	idx, _ := os.ReadFile(filepath.Join(pages, pagesIndexFile))
	if strings.Contains(string(idx), "site-8") {
		t.Fatalf("index.lua still lists pruned page:\n%s", idx)
	}
	if !strings.Contains(string(idx), "site-7") || !strings.Contains(string(idx), "global") {
		t.Fatalf("index.lua lost surviving pages:\n%s", idx)
	}

	// 删除站点 7 的定制页 → 文件消失,但全局页必须留下。
	wp := db.WafChallengePage{}
	if err := wp.DeleteBySite(7); err != nil {
		t.Fatalf("delete site7 page: %v", err)
	}
	if err := SyncPages(); err != nil {
		t.Fatalf("sync after delete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pages, "site-7.html")); !os.IsNotExist(err) {
		t.Fatalf("deleted page must be pruned, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(pages, "global.html")); err != nil {
		t.Fatalf("global page must survive site prune: %v", err)
	}
	// index.lua 本身永远存在(它是 Lua 的入口,不在 prune 范围内)。
	if _, err := os.Stat(filepath.Join(pages, pagesIndexFile)); err != nil {
		t.Fatalf("index.lua must always exist: %v", err)
	}
}

// TestSyncPagesCustomTemplateRejected 校验非法页不阻断其它页:custom 缺占位符 =
// 存了不生效,SyncPages 必须跳过它(控制面也会拒,但磁盘还原路径不能因此整层消失)。
func TestSyncPagesCustomTemplateRejected(t *testing.T) {
	pages := setupPages(t)
	saveAnubisCfg(t, db.AnubisConfig{PageRewrite: "custom", PageSync: "db", PageCacheTtl: 1})

	bad := db.WafChallengePage{SiteId: 1, Enabled: true, Mode: "custom", Template: "<html><body>no placeholders</body></html>"}
	good := db.WafChallengePage{SiteId: 0, Enabled: true, Mode: "custom",
		Template: "<head>{{ANUBIS_HEAD}}</head><body>{{ANUBIS_BODY}}</body>"}
	if err := bad.Save(); err != nil {
		t.Fatalf("save bad: %v", err)
	}
	if err := good.Save(); err != nil {
		t.Fatalf("save good: %v", err)
	}
	if err := SyncPages(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pages, "global.html")); err != nil {
		t.Fatalf("valid custom page must be written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pages, "site-1.html")); !os.IsNotExist(err) {
		t.Fatalf("invalid custom template must be skipped, err=%v", err)
	}
	// custom 模式的磁盘文件就是整页模板本身,不带 native 的分节标记。
	data, _ := os.ReadFile(filepath.Join(pages, "global.html"))
	if strings.Contains(string(data), secHead) {
		t.Fatalf("custom page must be stored verbatim:\n%s", data)
	}
	if err := ValidateChallengePage(&bad); err == nil {
		t.Fatal("ValidateChallengePage must reject template without placeholders")
	}
	if err := ValidateChallengePage(&good); err != nil {
		t.Fatalf("ValidateChallengePage rejected a valid template: %v", err)
	}
	// 体量上限也必须与渲染侧同源,否则"保存成功但被截断"会变成工单。
	huge := nativePage(0, "t", strings.Repeat("a", MaxPageTotalBytes+1))
	if err := ValidateChallengePage(&huge); err == nil {
		t.Fatal("oversize page must be rejected")
	}
}

// TestChallengePagePathAndKey 校验磁盘落点推导:API 的回执与 page_sync=disk 的
// 手工编辑指引都依赖它,推导错了就等于告诉用户一个不存在的路径。
func TestChallengePagePathAndKey(t *testing.T) {
	if got := pageKey(0); got != "global" {
		t.Fatalf("global key want %q, got %q", "global", got)
	}
	if got := pageKey(42); got != "site-42" {
		t.Fatalf("site key want %q, got %q", "site-42", got)
	}
	dir := filepath.Clean(util.HumanPageDir)
	if got := ChallengePagePath(0); got != filepath.Join(dir, "global.html") {
		t.Fatalf("ChallengePagePath(0)=%s want %s", got, filepath.Join(dir, "global.html"))
	}
	if got := ChallengePagePath(9); !strings.HasSuffix(got, "site-9.html") {
		t.Fatalf("ChallengePagePath(9)=%s must end with site-9.html", got)
	}
	if got := normalizePageMode(""); got != "native" {
		t.Fatalf("empty mode must normalize to native, got %q", got)
	}
	if got := NormalizePageMode(" CUSTOM "); got != "custom" {
		t.Fatalf("NormalizePageMode got %q", got)
	}
}

// TestLuaQuoteSafety 校验 index.lua 的字符串转义:页面标题来自用户输入,
// 一个引号就能让 index.lua 语法错误 → 整层定制静默回退为官方页。
func TestLuaQuoteSafety(t *testing.T) {
	cases := map[string]string{
		`plain`:         `"plain"`,
		`say "hi"`:      `"say \"hi\""`,
		"tab\there":     `"tab\there"`,
		"line1\nline2":  `"line1\nline2"`,
		`back\slash`:    `"back\\slash"`,
	}
	for in, want := range cases {
		if got := luaQuote(in); got != want {
			t.Fatalf("luaQuote(%q)=%s want %s", in, got, want)
		}
	}
}
