package waf

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"om/pkg/db"
	"om/pkg/util"

	log "github.com/sirupsen/logrus"
)

// 挑战页落盘(pkg/waf/pages.go)。
//
// 与规则同步(render.go / sync.go)刻意解耦:不算指纹、不 reload nginx、不重启 Anubis。
// 这正是「改完 ≤1 秒生效」的架构前提 —— 一旦把页面 HTML 纳进 Render 的产物集合,
// 改一句文案就会触发全量 nginx reload,直接违背实时生效的要求。
//
// 三层数据关系(SQLite 是唯一真相源,磁盘全是派生态):
//
//	SQLite WafChallengePage --SyncPages--> <data>/human/pages/*.html --1s TTL--> Lua 改写层
//
// 因此误删文件、容器重建、甚至换机器都能由本文件还原;而 page_sync=disk 时反过来,
// 磁盘文件是用户的直接编辑面,同步器只在缺失时播种、绝不覆盖。

const (
	pagesIndexFile = "index.lua"
	// 单页体量上限:挑战页是给人看的,不是网盘。上限既防误操作,也防把 worker 缓存撑爆。
	maxPageTemplateBytes = 256 * 1024
	maxPageTotalBytes    = 512 * 1024
)

// 把上限暴露给控制面,保证 API 拒收阈值与渲染落盘阈值是同一个数字。
const (
	MaxPageTemplateBytes = maxPageTemplateBytes
	MaxPageTotalBytes    = maxPageTotalBytes
)

// nativeSection 是 native 模式磁盘文件的分节标记。
//
// 为什么磁盘放「分节片段」而不是整页 HTML:native 模式的语义是只在官方页上叠加、
// 绝不删除 Anubis 的任何节点(挑战数据 templ.JSONScript 一旦丢失 PoW 就永远解不完)。
// 用带标记的单文件既能被 Lua 一次读入解析回 4 个字段,又允许用户在 page_sync=disk
// 下直接用编辑器改这份可读的 HTML。
const (
	secHead     = "<!--OM:HEAD-->"
	secBodyTop  = "<!--OM:BODY-TOP-->"
	secBodyFoot = "<!--OM:BODY-FOOT-->"
	secCSS      = "<!--OM:CSS-->"
)

// pagesMu 串行化 SyncPages。调用点有三处并发来源(保存 API、RebuildAll、cron 兜底),
// 而 writeIfChanged 的临时文件名是固定的 path+".tmp" —— 两个 goroutine 同时写同一页
// 会互相截断 tmp 再 rename,产出半截 HTML。整轮同步互斥的代价可忽略(几 KB IO)。
var pagesMu sync.Mutex

// SyncPages 把 SQLite 里的挑战页渲染到磁盘。幂等:内容未变则完全不写盘(mtime 不动),
// 因此保存 API、RebuildAll、cron 兜底可以任意频次调用而无 IO 代价。
//
// 调用点:保存/删除页面的 API(同步调用以给出确定回执)、启动 RebuildAll、cron 每分钟还原。
func SyncPages() error {
	pagesMu.Lock()
	defer pagesMu.Unlock()

	acfg := db.AnubisConfig{}
	if err := acfg.Get(); err != nil {
		return fmt.Errorf("anubis config get: %w", err)
	}
	rewrite := strings.ToLower(strings.TrimSpace(acfg.PageRewrite))
	if rewrite == "off" {
		// 不接管挑战页:human-*.lua 里的 challenge_uri 已回落到 /.within.website/,
		// 没有任何入口指向 pages/,产出文件无人引用,因此一个字节都不写。
		return nil
	}

	pages, err := (&db.WafChallengePage{}).List()
	if err != nil {
		return fmt.Errorf("challenge page list: %w", err)
	}

	dir := filepath.Clean(util.HumanPageDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}

	// 收集启用的页,按 key 升序输出,保证 index.lua 字节稳定(幂等)。
	byKey := make(map[string]db.WafChallengePage, len(pages))
	keys := make([]string, 0, len(pages))
	for _, p := range pages {
		if !p.Enabled {
			// 站点显式关闭定制 → 不产出文件,Lua 侧因此自动回落到全局页。
			continue
		}
		key := pageKey(p.SiteId)
		if err := validatePage(&p); err != nil {
			// 单页非法不阻断其它页:宁可这一页退回官方样式,也不要整个定制层消失。
			log.Warnf("challenge page %s invalid: %v", key, err)
			continue
		}
		if _, dup := byKey[key]; dup {
			continue
		}
		byKey[key] = p
		keys = append(keys, key)
	}
	sort.Strings(keys)

	keep := make(map[string]bool, len(keys)+1)
	entries := make([]string, 0, len(keys))
	for _, key := range keys {
		p := byKey[key]
		name := key + ".html"
		keep[name] = true
		// key 只可能由无符号站点 ID 拼出(global / site-<n>),不含用户可控字符串,
		// 因此这里不存在路径穿越面;仍统一走 filepath.Join 收敛。
		if err := writeIfChanged(filepath.Join(dir, name), renderPageFile(&p), acfg.PageSync); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
		entries = append(entries, fmt.Sprintf("        [%s] = { file = %s, mode = %s, title = %s }",
			luaQuote(key), luaQuote(name), luaQuote(normalizePageMode(p.Mode)),
			luaQuote(strings.TrimSpace(p.Title))))
	}

	index := fmt.Sprintf(`-- [openresty-manager] 人机验证挑战页索引,请勿手工编辑;修改在后台「挑战页」页。
-- pages 是存在位表:Lua 一次 read 即可完成 site-<id> 回落 global 的判定,
-- 避免每请求多次 stat。ttl 为 worker 本地缓存秒数(0 = 每请求读盘,仅供排障)。
-- 改页面最多 ttl 秒全面生效:零 reload、零重启、零等待 Anubis。
return {
    ttl = %d,
    rewrite = %s,
    pages = {
%s
    },
}
`, acfg.PageCacheTtl, luaQuote(rewrite), strings.Join(entries, ",\n"))

	if err := writeIfChanged(filepath.Join(dir, pagesIndexFile), []byte(index), acfg.PageSync); err != nil {
		return fmt.Errorf("write index: %w", err)
	}

	// 差集 prune:删除 DB 里已不存在的页文件,避免磁盘上积累无主文件。
	// page_sync=disk 时刻意不 prune:磁盘就是用户的编辑面,可能放着尚未入库的片段。
	// 无论是否 prune 都不会产生「幽灵页面」—— 选页以 index.lua 的 pages 表为唯一依据,
	// 不在表里的文件 Lua 根本不会去 read。
	if !strings.EqualFold(strings.TrimSpace(acfg.PageSync), "disk") {
		if err := prunePageFiles(dir, keep); err != nil {
			log.Warnf("challenge page prune: %v", err)
		}
	}
	return nil
}

// pageKey 是站点 ID 到磁盘页标识的映射;0 为全局默认页。
func pageKey(siteId uint) string {
	if siteId == 0 {
		return "global"
	}
	return "site-" + itoa(siteId)
}

// ChallengePagePath 返回某站点挑战页的磁盘落点。API 把它随保存结果返回,让用户
// 知道 page_sync=disk 时该去改哪个文件 —— 否则「保存了但找不到文件」会变成工单。
func ChallengePagePath(siteId uint) string {
	return filepath.Join(filepath.Clean(util.HumanPageDir), pageKey(siteId)+".html")
}

func normalizePageMode(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), "custom") {
		return "custom"
	}
	return "native"
}

// NormalizePageMode 暴露给控制面与预览器,保证“哪些字段参与渲染”只有一处定义。
func NormalizePageMode(mode string) string { return normalizePageMode(mode) }

// validatePage 是后端二次防线(前端已按模式隐藏不参与渲染的字段)。
// 尤其重要的一条:custom 模板缺占位符 = 存了不生效,必须在控制面就拒掉。
func validatePage(p *db.WafChallengePage) error {
	total := len(p.Title) + len(p.HeadHtml) + len(p.BodyTop) + len(p.BodyFoot) + len(p.Css) + len(p.Template)
	if total > maxPageTotalBytes {
		return fmt.Errorf("total size %d exceeds %d bytes", total, maxPageTotalBytes)
	}
	if normalizePageMode(p.Mode) != "custom" {
		return nil
	}
	if len(p.Template) > maxPageTemplateBytes {
		return fmt.Errorf("template size %d exceeds %d bytes", len(p.Template), maxPageTemplateBytes)
	}
	if !strings.Contains(p.Template, "{{ANUBIS_HEAD}}") || !strings.Contains(p.Template, "{{ANUBIS_BODY}}") {
		return fmt.Errorf("custom template must contain both {{ANUBIS_HEAD}} and {{ANUBIS_BODY}}")
	}
	return nil
}

// ValidateChallengePage 把上面的校验暴露给控制面:页面必须在入库前就拒掉非法值,
// 否则会出现「保存成功但 SyncPages 跳过 → 磁盘还是旧页」的静默失效。
func ValidateChallengePage(p *db.WafChallengePage) error { return validatePage(p) }

// renderPageFile 生成磁盘上的页文件。native 走分节标记,custom 直接就是整页模板。
func renderPageFile(p *db.WafChallengePage) []byte {
	if normalizePageMode(p.Mode) == "custom" {
		return []byte(p.Template)
	}
	var sb strings.Builder
	sb.WriteString("<!-- [openresty-manager] 人机验证挑战页定制(native 模式),由后台「挑战页」页生成。\n")
	sb.WriteString("     下列四节的内容会被原样插入 Anubis 官方页的对应位置,不会删除任何原有节点。\n")
	sb.WriteString("     <title> 的替换值不在本文件里,它来自后台表单的 title 字段(见同目录 index.lua)。 -->\n")
	writeSection(&sb, secHead, p.HeadHtml)
	writeSection(&sb, secBodyTop, p.BodyTop)
	writeSection(&sb, secBodyFoot, p.BodyFoot)
	writeSection(&sb, secCSS, p.Css)
	return []byte(sb.String())
}

func writeSection(sb *strings.Builder, marker, body string) {
	sb.WriteString(marker)
	sb.WriteByte('\n')
	if body != "" {
		sb.WriteString(strings.TrimRight(body, "\r\n"))
		sb.WriteByte('\n')
	}
}

// luaQuote 生成 Lua 双引号字符串。页面标题等来自用户输入,必须转义,否则一个引号
// 就能让 index.lua 语法错误 —— 那会让整层定制静默失效(回退为官方页)。
func luaQuote(s string) string {
	var sb strings.Builder
	sb.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			sb.WriteByte('\\')
			sb.WriteRune(r)
		case '\n':
			sb.WriteString("\\n")
		case '\r':
			sb.WriteString("\\r")
		case '\t':
			sb.WriteString("\\t")
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

// writeIfChanged 内容一致则完全跳过(不刷新 mtime),否则临时文件 + rename 原子替换。
// 原子性是必须的:Lua 侧随时可能读这个文件,读到半截 HTML 就会渲染出坏页面。
//
// mode=disk 时只在目标不存在时播种 —— 用户把 om_data 卷挂出来直接编辑 HTML 的用法
// 必须成立,不能被每次同步覆盖(那会让 page_sync 这个字段变成"存了不生效"的历史缺陷)。
func writeIfChanged(path string, data []byte, mode string) error {
	old, err := os.ReadFile(path)
	if err == nil {
		if strings.EqualFold(strings.TrimSpace(mode), "disk") {
			return nil // 磁盘为准:已存在就不动,连 mtime 都不刷。
		}
		if string(old) == string(data) {
			return nil // 内容未变:零 IO。
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	tmp := path + ".tmp"
	if werr := os.WriteFile(tmp, data, 0o644); werr != nil {
		return werr
	}
	return os.Rename(tmp, path)
}

// prunePageFiles 只清理 pages/ 下的 *.html;index.lua 总是全量重写,不在 prune 范围内。
// 非 .html 后缀一律保留,避免误删用户自行放进目录的 include 片段。
func prunePageFiles(dir string, keep map[string]bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".html") || keep[name] {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
