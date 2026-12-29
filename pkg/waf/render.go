package waf

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"om/pkg/db"

	"github.com/tidwall/gjson"
)

// manifest 是下发给某台防护引擎的保护域清单(由 OM 这一唯一数据源派生)。
// 说明:产出确定、可读、幂等的中间表示;FileTarget 落文件,未来 DBTarget 可据此写库。
type manifest struct {
	Generated string          `json:"generated"`
	Source    string          `json:"source"`
	Sites     []manifestEntry `json:"sites"`
}

type manifestEntry struct {
	SiteId   uint     `json:"site_id"`
	Name     string   `json:"name"`
	Domains  []string `json:"domains"`
	PolicyId uint     `json:"policy_id"`
	Policy   string   `json:"policy"`
	CC       ccSpec   `json:"cc"`
}

type ccSpec struct {
	Window    int `json:"window"`
	Threshold int `json:"threshold"`
	BlockTime int `json:"block_time"`
}

// renderedFile 表示一个待下发的文件(rel 相对各自 target 根目录)。
type renderedFile struct {
	Rel  string
	Data []byte
	// Cert 标记该文件写入 AcmeDir(证书目录)而非 ConfigDir。
	Cert bool
}

// Render 依据节点及其绑定,从 OM 数据源渲染出全部派生文件。
func Render(node db.WafNode, bindings []db.WafSiteBinding, sites map[db.Site]struct{},
	siteList []db.Site, certs map[uint]db.Cert, policies map[uint]db.WafPolicy,
	rulesByPolicy map[uint][]db.WafRule) []renderedFile {

	var files []renderedFile
	var entries []manifestEntry

	// 稳定顺序,保证幂等指纹。
	sort.Slice(bindings, func(i, j int) bool { return bindings[i].ID < bindings[j].ID })

	siteByID := make(map[uint]db.Site)
	for _, s := range siteList {
		siteByID[s.ID] = s
	}

	// 预统计:每个策略在本节点被哪些站点(域名)启用。用于把自定义 Lua 规则限域到
	// 其所属策略绑定的站点,避免"同引擎上 A 站点的规则被 B 站点流量误触发"。
	policyDomains := make(map[uint]map[string]bool)
	for _, b := range bindings {
		if !b.Enabled || b.NodeId != node.ID {
			continue
		}
		s, ok := siteByID[b.SiteId]
		if !ok {
			continue
		}
		if p, ok := policies[b.PolicyId]; !ok || !p.Enabled {
			continue
		}
		if policyDomains[b.PolicyId] == nil {
			policyDomains[b.PolicyId] = map[string]bool{}
		}
		for _, d := range parseDomains(s.Domains) {
			policyDomains[b.PolicyId][d] = true
		}
	}

	for _, b := range bindings {
		if !b.Enabled || b.NodeId != node.ID {
			continue
		}
		site, ok := siteByID[b.SiteId]
		if !ok {
			continue
		}
		pol, ok := policies[b.PolicyId]
		if !ok || !pol.Enabled {
			continue
		}
		domains := parseDomains(site.Domains)
		if len(domains) == 0 {
			continue
		}

		entries = append(entries, manifestEntry{
			SiteId:   site.ID,
			Name:     site.Name,
			Domains:  domains,
			PolicyId: pol.ID,
			Policy:   pol.Name,
			CC:       ccSpec{Window: pol.CCWindow, Threshold: pol.CCThreshold, BlockTime: pol.CCBlockTime},
		})

		// 该站点的抗 CC 规则(基于已核实的 uuWAF Lua DSL 生成)。
		ccLua := renderCCRule(site.ID, domains, pol)
		files = append(files, renderedFile{Rel: "om_waf/rules/cc-" + itoa(site.ID) + ".lua", Data: []byte(ccLua)})

		// 该策略引用的自定义规则(有效性已在 sync 侧按关联+库级 enabled 过滤)。
		// Kind=lua 直接包行,Kind=dsl 先渲染为 Lua 壳。
		for _, r := range rulesByPolicy[pol.ID] {
			name := "om_waf/rules/custom-" + itoa(pol.ID) + "-" + itoa(r.ID) + ".lua"
			body := ruleBody(r)
			files = append(files, renderedFile{Rel: name, Data: []byte(wrapCustomRule(body, sortedDomains(policyDomains[pol.ID])))})
		}

		// 站点绑定证书 → 仅当节点配置了独立 AcmeDir 时下发(本地引擎由 OM 直接落盘,跳过)。
		if site.CertId > 0 {
			if cert, ok := certs[site.CertId]; ok && cert.Crt != "" {
				base := "certs/" + itoa(cert.ID)
				files = append(files, renderedFile{Rel: base + ".crt", Data: []byte(cert.Crt), Cert: true})
				if cert.Key != "" {
					files = append(files, renderedFile{Rel: base + ".key", Data: []byte(cert.Key), Cert: true})
				}
			}
		}
	}

	// 去重:同一策略被多个站点绑定时,custom-<policy>-<rule>.lua 会被多次产出;
	// 不去重会导致 index.txt 出现重复行,使 waf.lua 把同一规则加载/执行多次。
	files = dedupFiles(files)

	m := manifest{
		Source: "openresty-manager",
		Sites:  entries,
	}
	mj, _ := json.MarshalIndent(m, "", "  ")
	files = append(files, renderedFile{Rel: "om_waf/manifest.json", Data: mj})

	// 生成规则索引,供 nginx/lua/waf.lua 在 init_worker 时按行 loadfile 加载。
	// 每行为相对 lua 根目录(ConfigDir)的规则文件路径。
	var rels []string
	for _, f := range files {
		if !f.Cert && strings.HasPrefix(f.Rel, "om_waf/rules/") && strings.HasSuffix(f.Rel, ".lua") {
			rels = append(rels, f.Rel)
		}
	}
	sort.Strings(rels)
	var idx strings.Builder
	for _, r := range rels {
		idx.WriteString(r + "\n")
	}
	files = append(files, renderedFile{Rel: "om_waf/index.txt", Data: []byte(idx.String())})

	_ = sites // 预留:sites 集合用于漂移清理等扩展。
	return files
}

// Fingerprint 对文件集合计算稳定指纹(排序后 sha256),用于幂等与漂移检测。
func Fingerprint(files []renderedFile) string {
	lines := make([]string, 0, len(files))
	for _, f := range files {
		key := f.Rel
		if f.Cert {
			key = "acme:" + key
		}
		sum := sha256.Sum256(f.Data)
		lines = append(lines, key+"|"+hex.EncodeToString(sum[:]))
	}
	sort.Strings(lines)
	joined := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(joined[:])
}

// dedupFiles 按 Rel 去重(内容相同的重复产出只保留一份),保持原有顺序。
func dedupFiles(in []renderedFile) []renderedFile {
	seen := make(map[string]bool, len(in))
	out := make([]renderedFile, 0, len(in))
	for _, f := range in {
		key := f.Rel
		if f.Cert {
			key = "acme:" + key
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

func parseDomains(input string) []string {
	arr := gjson.Parse(input).Array()
	out := make([]string, 0, len(arr))
	for _, d := range arr {
		if s := d.String(); s != "" {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// renderCCRule 基于 uuWAF 已核实的 Lua DSL(waf.uri/waf.ip/waf.ipCache/sh:get/set/incr/
// waf.block/waf.RULE_BLOCK)为指定站点生成一条抗 CC 规则。
func renderCCRule(siteId uint, domains []string, pol db.WafPolicy) string {
	window := pol.CCWindow
	threshold := pol.CCThreshold
	blockTime := pol.CCBlockTime
	if window <= 0 {
		window = 60
	}
	if threshold <= 0 {
		threshold = 360
	}
	if blockTime <= 0 {
		blockTime = 300
	}

	return fmt.Sprintf(`--[[
Rule name: OM-managed anti-CC (site %d)
Managed-by: openresty-manager syncer (do not edit here; edit policy in OM console)
Filtering stage: Request phase
--]]

local domains = {%s}
local host = waf.host or (waf.getVar and waf.getVar("host")) or ""
host = waf.toLower(host or "")

local protected = false
for _, d in ipairs(domains) do
    if host == d or (host and #host >= #d and string.sub(host, -#d - 1) == "." .. d) then
        protected = true
        break
    end
end
if not protected then
    return false
end

local sh = waf.ipCache
local ccIp = 'om-cc-%d-' .. waf.ip
local c, f = sh:get(ccIp)
if not c then
    sh:set(ccIp, 1, %d, 1)
else
    if f == 2 then
        return waf.block(true)
    end
    sh:incr(ccIp, 1)
    if c + 1 >= %d then
        sh:set(ccIp, c + 1, %d, 2)
        return waf.RULE_BLOCK, ccIp
    end
end

return false
`, siteId, luaStringList(domains), siteId, window, threshold, blockTime)
}

func luaStringList(items []string) string {
	out := ""
	for i, s := range items {
		if i > 0 {
			out += ", "
		}
		out += "\"" + escapeLua(s) + "\""
	}
	return out
}

func escapeLua(s string) string {
	out := strings.ReplaceAll(s, "\\", "\\\\")
	out = strings.ReplaceAll(out, "\"", "\\\"")
	return out
}

func itoa(v uint) string { return strconv.FormatUint(uint64(v), 10) }

// sortedDomains 将域名集合转为稳定有序切片(保证幂等指纹)。
func sortedDomains(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// wrapCustomRule 在用户自定义规则前注入一段"站点限域 guard":
// 仅当当前请求 Host 命中该策略绑定的域名时才执行用户逻辑,否则直接放行(return false)。
// 这样策略即使绑定多个站点也只在各自域名生效,不会污染同引擎上的其它站点。
// 域名集合为空(理论上不会发生,自定义规则只在有绑定时产出)时保持原样。
func wrapCustomRule(content string, domains []string) string {
	if len(domains) == 0 {
		return content
	}
	guard := fmt.Sprintf(`-- [openresty-manager] 自动限域:以下规则仅作用于绑定该策略的站点域名
local __om_host = waf.toLower(waf.host or "")
local __om_domains = {%s}
local __om_match = false
for _, __om_d in ipairs(__om_domains) do
    if __om_host == __om_d or (#__om_host >= #__om_d and string.sub(__om_host, -#__om_d - 1) == "." .. __om_d) then
        __om_match = true
        break
    end
end
if not __om_match then
    return false
end
`, luaStringList(domains))
	return guard + content
}

// ruleBody 将一条规则转为引擎可直接执行的 Lua 代码。
//   - Kind == "dsl" → 渲染为 `return waf.dsl_exec(<long-bracket json>)` 壳。
//   - Kind == "lua" 或其他 → 原样返回 Content(向后兼容,旧 DB 无 kind 列时行为不变)。
func ruleBody(r db.WafRule) string {
	if strings.EqualFold(strings.TrimSpace(r.Kind), "dsl") {
		return renderDslShell(r.Content)
	}
	return r.Content
}

// renderDslShell 把 DSL JSON 文本包装成一段极薄的 Lua chunk。
// 为避免 JSON 内容意外含 "==]" 导致长括号提前关闭,这里动态选择更长
// 的 "[=*[*" 分隔符。另外 Lua 5.1 不允许长括号开头紧邻换行，这里
// 确保 [==[ 与 JSON 首字符之间无多余换行。
func renderDslShell(jsonText string) string {
	trimmed := strings.TrimSpace(jsonText)
	// 递增 等于号个数直到不与 trimmed 内容冲突。
	for n := 1; n <= 8; n++ {
		open := "[" + strings.Repeat("=", n) + "["
		close := "]" + strings.Repeat("=", n) + "]"
		if !strings.Contains(trimmed, close) {
			return "-- [openresty-manager] DSL 声明式规则壳,请勿直接编辑;修改在后台规则页。\n" +
				"return waf.dsl_exec(" + open + trimmed + close + ")\n"
		}
	}
	// 8 个等于号仍冲突——几乎不可能,兼容回退到 JSON escape。
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `\n`, `\n`, `\r`, `\r`, `\t`, `\t`).Replace(trimmed)
	return "-- [openresty-manager] DSL fallback (escaped string)\n" +
		"return waf.dsl_exec(\"" + escaped + "\")\n"
}
