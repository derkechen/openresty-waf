package waf

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"om/pkg/db"

	log "github.com/sirupsen/logrus"
)

// ip_list.json 渲染(需求 4)。
//
// 与挑战页(pages.go)同源的设计:SQLite 是唯一真相源,这里把「启用的黑/白名单」
// 合并去重后原子写进引擎 ConfigDir 根目录的 ip_list.json,数据面 Lua 每 3 秒按
// mtime/size 判断变化再热加载 —— 全程不算指纹、不 reload nginx。
//
// 关键:必须落在 ConfigDir 根目录而**不是 om_waf/ 下** —— sync.cleanup 的 pruneDir
// 会递归删掉 om_waf/ 中不在期望集内的文件,放里面会被每次规则下发误删。
//
// 幂等:用 version(名单内容的 sha256)比对,内容未变则完全不写盘、不刷新 mtime,
// 因此保存 API、RebuildAll、cron 每分钟兜底可任意频次调用而零 IO。

const ipListFileName = "ip_list.json"

// ipListMu 串行化 SyncIpList:保存 API、RebuildAll、cron 三处并发来源共用固定 tmp 名,
// 互斥避免互相截断。整轮只是几百 KB 的 IO,代价可忽略。
var ipListMu sync.Mutex

// ipListFile 是落盘 JSON 的结构。Lua 侧按 white/black 数组建精确集 + CIDR 集。
type ipListFile struct {
	Version string   `json:"version"`
	Updated string   `json:"updated"`
	White   []string `json:"white"`
	Black   []string `json:"black"`
}

// SyncIpList 把当前有效名单渲染到所有启用节点的 ConfigDir/ip_list.json。
func SyncIpList() error {
	ipListMu.Lock()
	defer ipListMu.Unlock()

	items, err := (&db.IpListItem{}).ListEnabledEffective(time.Now().UTC())
	if err != nil {
		return fmt.Errorf("list effective ip items: %w", err)
	}
	white, black := splitNormalize(items)

	// version 只取决于名单内容,不含时钟 —— 这是零 IO 幂等的关键。
	newVersion := ipListVersion(white, black)
	payload := buildIpListJSON(newVersion, white, black)

	nodes, err := (&db.WafNode{}).GetAll()
	if err != nil {
		return fmt.Errorf("list waf nodes: %w", err)
	}
	for _, n := range nodes {
		if !n.Enabled || strings.TrimSpace(n.ConfigDir) == "" {
			continue
		}
		if err := writeIpList(n.ConfigDir, newVersion, payload); err != nil {
			// 单节点写失败不阻断其它节点;cron 下一分钟会重试。
			log.Warnf("sync ip_list to node %d: %v", n.ID, err)
		}
	}
	return nil
}

// splitNormalize 把有效条目按类型分流,归一化(去空白 / netip 规范化)并去重排序,
// 保证相同名单产出稳定字节。非法值跳过并记日志(渲染期兜底,API 已强校验)。
func splitNormalize(items []db.EffectiveIpItem) (white, black []string) {
	wset := map[string]bool{}
	bset := map[string]bool{}
	for _, it := range items {
		norm, ok := normalizeIpValue(it.Value)
		if !ok {
			log.Warnf("ip_list: skip invalid value %q", it.Value)
			continue
		}
		switch it.Type {
		case "white":
			wset[norm] = true
		case "black":
			bset[norm] = true
		}
	}
	return sortedKeys(wset), sortedKeys(bset)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// normalizeIpValue 校验并规范化单个 IP / CIDR(v4/v6)。
// 返回 netip 的规范字符串:单地址用 Addr.String(),前缀用 Masked().String()。
func normalizeIpValue(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", false
		}
		return p.Masked().String(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	return a.String(), true
}

func ipListVersion(white, black []string) string {
	h := sha256.New()
	h.Write([]byte("v1\n"))
	for _, s := range white {
		h.Write([]byte("W:"))
		h.Write([]byte(s))
		h.Write([]byte("\n"))
	}
	for _, s := range black {
		h.Write([]byte("B:"))
		h.Write([]byte(s))
		h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func buildIpListJSON(version string, white, black []string) []byte {
	if white == nil {
		white = []string{}
	}
	if black == nil {
		black = []string{}
	}
	f := ipListFile{
		Version: version,
		Updated: time.Now().UTC().Format(time.RFC3339),
		White:   white,
		Black:   black,
	}
	// 缩进输出便于运维 cat 查看;内容稳定(键序固定,切片已排序)。
	b, err := json.MarshalIndent(&f, "", "  ")
	if err != nil {
		// 理论上不会发生(全是字符串切片);退化为最小空名单,绝不 panic。
		return []byte(`{"version":"","updated":"","white":[],"black":[]}`)
	}
	return b
}

// writeIpList 原子写 ConfigDir/ip_list.json:version 未变则跳过(不动 mtime),
// 否则 tmp + rename 原子替换。落在 ConfigDir 根,不触碰 om_waf/ 子树。
func writeIpList(configDir, version string, payload []byte) error {
	dir := filepath.Clean(configDir)
	path := filepath.Join(dir, ipListFileName)
	if old, err := os.ReadFile(path); err == nil {
		if ipFileVersionOf(old) == version {
			return nil // 名单未变:零 IO,mtime 不动,Lua 侧也不会重解析。
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ipFileVersionOf 从已落盘文件里取出 version,用于跳过判定。解析失败视为需要重写。
func ipFileVersionOf(data []byte) string {
	var f ipListFile
	if err := json.Unmarshal(data, &f); err != nil {
		return ""
	}
	return f.Version
}
