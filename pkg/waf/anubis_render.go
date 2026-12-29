package waf

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"om/pkg/db"

	log "github.com/sirupsen/logrus"
)

// 人机验证(Anubis)渲染层。
//
// 单一真源原则:Anubis 的策略文件(policy.yaml)、站点 Lua 规则(human-<site>.lua)、
// nginx upstream 片段(anubis.conf)全部从同一份 challengeSpec 派生,避免三处漂移。
//
// 与 Anubis 的已核实契约(见 docs/anubis-human-verification.md §一):
//   - status_codes.CHALLENGE/DENY 必填且非 0,否则配置校验失败;
//   - DENY 默认是 200,必须显式改成 403,否则 subrequest 模式会把拒绝当成"认证通过";
//   - bots 为空 → 进程 log.Fatalf 直接退出,因此永远保留一条兜底 ALLOW。

// challengeAlgorithmWhitelist 是 Anubis v1.29 支持的挑战算法枚举(lib/challenge/wasm)。
// wasm 类走内嵌 wazero,纯静态镜像可用;但 argon2id 在非 amd64/arm64 上校验很慢。
var challengeAlgorithmWhitelist = map[string]bool{
	"fast": true, "slow": true, "sha256": true, "hashx": true,
	"argon2id": true, "metarefresh": true, "preact": true,
}

// challengeSpec 是单个站点的人机验证期望态(已完成全局值回落与白名单校验)。
type challengeSpec struct {
	SiteId      uint
	Domains     []string // 归一化:通配域保留前导点(".example.com"),精确域原样
	Mode        string   // observe|enforce
	Difficulty  int      // 已回落并裁剪到 [1,12]
	Algorithm   string   // 已回落并通过白名单
	ExemptPaths []string
	ExemptUA    []string
	ExemptIP    []string
}

// normalizeChallengeMode 把任意输入收敛到 off|observe|enforce(非法值按 off 处理)。
func normalizeChallengeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "observe", "enforce":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return "off"
	}
}

// ValidChallengeMode 供控制面校验站点级模式。与 normalizeChallengeMode 不同,
// 这里对非法值返回 false 而不是静默当作 off —— 存进 DB 的必须是能生效的值。
func ValidChallengeMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "off", "observe", "enforce":
		return true
	default:
		return false
	}
}

// ValidChallengeAlgorithm 供控制面校验算法白名单。空串表示「沿用全局默认」,合法。
func ValidChallengeAlgorithm(name string) bool {
	c := strings.ToLower(strings.TrimSpace(name))
	if c == "" {
		return true
	}
	return challengeAlgorithmWhitelist[c]
}

// NormalizeChallengeAlgorithm 返回归一化后的算法名(空串原样返回空串)。
func NormalizeChallengeAlgorithm(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// ValidChallengeDifficulty 校验站点级难度:0 表示沿用全局默认,因此 [0,12] 合法。
func ValidChallengeDifficulty(v int) bool { return v >= 0 && v <= 12 }

// isLocalEngineNode 判定一台节点是否就是 OM 自身托管的 OpenResty。
// 沿用 pkg/waf/sync.go 既有语义:未配置自定义 reload 命令即走本地原生 reload,
// 视为本地引擎。人机验证只在本地引擎启用(Anubis 进程与 policy.yaml 都只在 OM 本机),
// 远端节点若也拿到 human-*.lua,只会因连不上 Anubis 而静默全量 fail-open。
func isLocalEngineNode(node db.WafNode) bool {
	return strings.TrimSpace(node.ReloadCmd) == ""
}

// challengeSpecs 从节点绑定关系推导全部启用人机验证的站点规格。
// 按 SiteId 升序输出,保证 policy.yaml 字节稳定(幂等指纹)。
func challengeSpecs(bindings []db.WafSiteBinding, siteList []db.Site,
	policies map[uint]db.WafPolicy, acfg db.AnubisConfig) []challengeSpec {

	siteByID := make(map[uint]db.Site, len(siteList))
	for _, s := range siteList {
		siteByID[s.ID] = s
	}

	// 同一站点可能被多条绑定引用;取站点 ID 集合去重,避免渲染出重复 CEL 规则。
	bySite := make(map[uint]db.WafPolicy)
	for _, b := range bindings {
		if !b.Enabled {
			continue
		}
		pol, ok := policies[b.PolicyId]
		if !ok || !pol.Enabled {
			continue
		}
		if normalizeChallengeMode(pol.ChallengeMode) == "off" {
			continue
		}
		if _, dup := bySite[b.SiteId]; dup {
			// 已登记过:保留先出现的策略(binding 已按 ID 升序排序),避免站点级参数抖动。
			continue
		}
		if _, ok := siteByID[b.SiteId]; !ok {
			continue
		}
		bySite[b.SiteId] = pol
	}

	ids := make([]uint, 0, len(bySite))
	for id := range bySite {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	specs := make([]challengeSpec, 0, len(ids))
	for _, id := range ids {
		pol := bySite[id]
		site := siteByID[id]
		domains := normalizeChallengeDomains(parseDomains(site.Domains))
		if len(domains) == 0 {
			continue
		}
		specs = append(specs, challengeSpec{
			SiteId:      id,
			Domains:     domains,
			Mode:        normalizeChallengeMode(pol.ChallengeMode),
			Difficulty:  resolveDifficulty(pol.ChallengeDifficulty, acfg.DefaultDifficulty),
			Algorithm:   resolveAlgorithm(pol.ChallengeAlgorithm, acfg.DefaultAlgorithm, id),
			ExemptPaths: splitList(pol.ChallengeExemptPaths, maxExemptEntries),
			ExemptUA:    splitList(pol.ChallengeExemptUA, maxExemptEntries),
			ExemptIP:    splitList(pol.ChallengeExemptIP, maxExemptEntries),
		})
	}
	return specs
}

// maxExemptEntries 限制单类豁免条数:豁免表会在每条 human-*.lua 里内联成 Lua 字面量,
// 无上限会让单个规则文件膨胀并拖慢每请求执行。上限同时由 API 层校验(第二道防线)。
const maxExemptEntries = 64

// MaxExemptEntries 把上面的渲染上限暴露给控制面,保证「渲染静默截断」与「API 拒收」
// 用的是同一个数字 —— 否则用户会看到保存成功但少了几条豁免(存了不生效)。
const MaxExemptEntries = maxExemptEntries

// MaxExemptEntryChars 是单条豁免的字符上限,与 splitList 的裁剪一致。
const MaxExemptEntryChars = 256

// normalizeChallengeDomains 把站点域名归一化:
//   - "*.example.com" → ".example.com"(前导点 = 通配,只命中子域)
//   - 其它保持小写原样;空值与重复项丢弃,结果排序保证指纹稳定。
func normalizeChallengeDomains(raw []string) []string {
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, d := range raw {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		if strings.HasPrefix(d, "*.") {
			d = "." + strings.TrimPrefix(d, "*.")
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// resolveDifficulty 回落顺序:站点值 → 全局默认 → 4;并裁剪到 [1,12]。
func resolveDifficulty(polVal, acfgVal int) int {
	v := polVal
	if v <= 0 {
		v = acfgVal
	}
	if v <= 0 {
		v = 4
	}
	if v > 12 {
		v = 12
	}
	if v < 1 {
		v = 1
	}
	return v
}

// resolveAlgorithm 回落顺序:站点值 → 全局默认 → fast;白名单外一律回落 fast 并告警。
// 前端 select 已限制取值,这里是后端第二道防线(policy.yaml 错误会让 Anubis 起不来)。
func resolveAlgorithm(polVal, acfgVal string, siteId uint) string {
	for _, cand := range []string{polVal, acfgVal, "fast"} {
		c := strings.ToLower(strings.TrimSpace(cand))
		if c == "" {
			continue
		}
		if challengeAlgorithmWhitelist[c] {
			return c
		}
		if cand == polVal && polVal != "" {
			log.Warnf("anubis: site %d 的挑战算法 %q 不受支持,回落 fast", siteId, polVal)
		}
	}
	return "fast"
}

// splitList 按行拆分多行文本,去空去重并截断到 limit 条(单条同样裁剪长度,
// 避免把超长文本内联进 Lua 造成每请求正则开销)。
func splitList(text string, limit int) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]string, 0, 8)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > 256 {
			line = line[:256]
		}
		if seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// jsonQuote 用 encoding/json 生成带转义的双引号字符串。站点域名与豁免串都来自
// 用户输入,YAML 里必须走严格转义,否则一个引号就能让策略文件解析失败。
func jsonQuote(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}

// renderAnubisPolicy 生成 Anubis 的 policy.yaml。
//
// 观察模式与强制模式在策略文件里产出完全相同的规则 —— 差异只体现在 Lua 是否下发
// 307;这样切模式不需要重启 Anubis(不会让已持有 pass 的客户端重新解挑战)。
func renderAnubisPolicy(specs []challengeSpec, acfg db.AnubisConfig) []byte {
	var sb strings.Builder
	sb.WriteString("# 由 openresty-manager 同步器生成,请勿手工编辑;修改在后台「防护策略」页。\n")
	sb.WriteString("# subrequest 模式下 CHALLENGE 必须是 401(触发 Lua 下发挑战),\n")
	sb.WriteString("# DENY 必须显式为 403 —— Anubis 默认 200 会被当成认证通过。\n")
	sb.WriteString("# 未命中任何规则的请求直接放行(Anubis 无顶层 default 字段),因此单实例可服务多站点。\n")
	sb.WriteString("status_codes:\n")
	sb.WriteString("  CHALLENGE: 401\n")
	sb.WriteString("  DENY: 403\n")
	sb.WriteString("bots:\n")

	if strings.EqualFold(strings.TrimSpace(acfg.PolicyPreset), "default") {
		// 官方默认策略含搜索引擎 ALLOW 与恶意 bot DENY,必须排在站点规则之前:
		// Anubis 取首条命中规则,后置的站点 CHALLENGE 永远抢不过它。
		sb.WriteString("  # 官方预置(搜索引擎放行 + 已知恶意 bot 拒绝);注意它不按 host 限定,\n")
		sb.WriteString("  # 只有启用人机验证的站点才会把请求送到这里,影响面可控。\n")
		sb.WriteString("  - import: (data)/meta/default-config.yaml\n")
	}

	for _, s := range specs {
		sb.WriteString(fmt.Sprintf("  - name: %s\n", jsonQuote(fmt.Sprintf("om-challenge-site-%d", s.SiteId))))
		sb.WriteString(fmt.Sprintf("    description: %s\n", jsonQuote(fmt.Sprintf("managed by openresty-manager (site %d)", s.SiteId))))
		sb.WriteString(fmt.Sprintf("    expression: %s\n", jsonQuote(hostExpression(s.Domains))))
		sb.WriteString("    action: CHALLENGE\n")
		sb.WriteString("    challenge:\n")
		sb.WriteString(fmt.Sprintf("      difficulty: %d\n", s.Difficulty))
		sb.WriteString(fmt.Sprintf("      algorithm: %s\n", jsonQuote(s.Algorithm)))
	}

	// 兜底:未命中任何站点规则的请求直接放行(Anubis 亦要求 bots 非空)。
	sb.WriteString("  - name: \"om-default-allow\"\n")
	sb.WriteString("    description: \"fallback; Anubis requires a non-empty bots list\"\n")
	sb.WriteString("    expression: \"true\"\n")
	sb.WriteString("    action: ALLOW\n")
	return []byte(sb.String())
}

// hostExpression 把归一化域名列表编成 CEL 布尔表达式。
// 通配项 ".d" → host.endsWith(".d");精确项 → host == "d"。
func hostExpression(domains []string) string {
	parts := make([]string, 0, len(domains))
	for _, d := range domains {
		if strings.HasPrefix(d, ".") {
			parts = append(parts, fmt.Sprintf("host.endsWith(%s)", jsonQuote(d)))
		} else {
			parts = append(parts, fmt.Sprintf("host == %s", jsonQuote(d)))
		}
	}
	if len(parts) == 0 {
		return "false"
	}
	return strings.Join(parts, " || ")
}

// renderHumanRule 生成站点级 Lua 规则(om_waf/rules/human-<site>.lua)。
//
// 文件名前缀 human- 是刻意选择的:index.txt 走 sort.Strings 字母序,
// "cc-" < "custom-" < "human-" 恰好实现了「CC → 自定义规则 → 人机验证」的执行次序。
// 改名会破坏该次序,务必连同本注释一起评估。
//
// 关于挑战页字段:这里刻意 *不* 内联 page_key/page_ttl。方案原稿把它们也当作渲染期
// 字面量,但挑战页由 SyncPages 落盘且刻意不触发 reload —— 一旦新增/删除站点定制页,
// 规则里的 page_key 就成了陈旧值(正是本项目严禁的「存了不生效」缺陷)。因此选页与
// 缓存 TTL 都改由 challenge_page.lua 运行时依据 $om_site_id + pages/index.lua 解析,
// 页面改动因此真正零 reload 生效。challenge_uri 仍内联:它只在「系统设置」保存时变,
// 那条路径本来就走 triggerWafSync → reload。
func renderHumanRule(spec challengeSpec, acfg db.AnubisConfig) string {
	challengeURI := "/.om-challenge/"
	if strings.EqualFold(strings.TrimSpace(acfg.PageRewrite), "off") {
		// 不接管挑战页 → 直接让浏览器访问 Anubis 官方页。
		challengeURI = "/.within.website/"
	}
	return fmt.Sprintf(`-- [openresty-manager] 人机验证(Anubis)站点规则,请勿直接编辑;修改在后台「防护策略」页。
-- 执行次序依赖文件名前缀(cc- < custom- < human-),不要改名。
local anubis = require("anubis")
return anubis.check({
    site_id       = %d,
    mode          = %s,
    domains       = { %s },
    require_https = %s,
    challenge_uri = %s,
    fail_open     = %s,
    exempt_paths  = { %s },
    exempt_ua     = { %s },
    exempt_ip     = { %s },
})
`,
		spec.SiteId,
		jsonQuote(spec.Mode),
		luaStringList(spec.Domains),
		protoBool(acfg.RequireHttps),
		jsonQuote(challengeURI),
		protoBool(acfg.FailOpen),
		luaStringList(spec.ExemptPaths),
		luaStringList(spec.ExemptUA),
		luaStringList(spec.ExemptIP),
	)
}

func protoBool(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// renderAnubisUpstream 生成 nginx 的 upstream 片段(util.NginxDir/conf/anubis.conf)。
//
// Enabled=false 时必须输出 "server ... down;" 而不是整段删掉 —— 站点 server 块里
// 静态 include 了 anubis_locations.conf,upstream 名缺失会让 nginx -t 直接失败。
func renderAnubisUpstream(acfg db.AnubisConfig) []byte {
	server := strings.TrimSpace(acfg.Bind)
	suffix := ""
	if !acfg.Enabled {
		suffix = " down"
	}
	if strings.EqualFold(strings.TrimSpace(acfg.Managed), "external") && server == "" {
		server = "127.0.0.1:8923"
	}
	if server == "" {
		server = "127.0.0.1:8923"
	}
	var sb strings.Builder
	sb.WriteString("# 由 openresty-manager 同步器生成,请勿手工编辑;修改在后台「系统设置 → 人机验证」。\n")
	sb.WriteString("# 名称必须与 anubis_locations.conf 里的 proxy_pass 一致。\n")
	sb.WriteString("upstream anubis_backend {\n")
	sb.WriteString(fmt.Sprintf("    server %s%s max_fails=0;\n", server, suffix))
	sb.WriteString("    keepalive 32;\n")
	sb.WriteString("}\n")
	return []byte(sb.String())
}
