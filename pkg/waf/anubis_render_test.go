package waf

import (
	"strings"
	"testing"

	"om/pkg/db"
)

// 人机验证渲染层单测(方案 §12.2 L0 清单)。
//
// 这一层是整条链路上唯一「错了就让 Anubis 起不来」的地方:status_codes 缺失或
// bots 为空都会让进程 log.Fatalf 退出,而 CEL 表达式里一个未转义的引号就能让
// YAML 解析失败。因此这里断言的是产物字节层面的契约,而不是内部结构。

// anubisAcfg 复刻 db.AnubisConfig.applyDefaults 给出的生产默认值。测试里显式写出来
// 而不是去调未导出的 applyDefaults:这样「默认值是什么」在断言里一目了然,
// 默认值被改动时也会立刻在这里暴露,而不是让测试静默跟随。
func anubisAcfg() db.AnubisConfig {
	return db.AnubisConfig{
		Managed:           "managed",
		Bind:              "127.0.0.1:8923",
		PolicyPreset:      "minimal",
		DefaultDifficulty: 4,
		DefaultAlgorithm:  "fast",
		CookieSecure:      true,
		RequireHttps:      true,
		FailOpen:          true,
		PageRewrite:       "native",
		PageSync:          "db",
		PageCacheTtl:      1,
	}
}

func challengeFixtureState(mode string, diff int, algo string) (
	[]db.WafSiteBinding, []db.Site, map[uint]db.WafPolicy) {

	site := db.Site{Name: "demo", Domains: `["www.example.com","*.example.com"]`}
	site.ID = 7

	pol := db.WafPolicy{Name: "p7", Enabled: true,
		ChallengeMode: mode, ChallengeDifficulty: diff, ChallengeAlgorithm: algo}
	pol.ID = 3

	b := db.WafSiteBinding{SiteId: 7, NodeId: 1, PolicyId: 3, Enabled: true}
	b.ID = 1

	return []db.WafSiteBinding{b}, []db.Site{site}, map[uint]db.WafPolicy{pol.ID: pol}
}

// TestChallengeSpecsFallback 校验难度与算法的三级回落,以及难度裁剪到 [1,12]。
// 回落顺序必须是 站点值 → 全局默认 → 硬默认,且超范围的值要夹紧而不是原样渲染 ——
// Anubis 对 difficulty<=0 的规则会直接判为非法配置。
func TestChallengeSpecsFallback(t *testing.T) {
	bindings, sites, policies := challengeFixtureState("enforce", 0, "")

	// 1) 站点为 0/空 → 沿用全局默认。
	acfg := anubisAcfg()
	acfg.DefaultDifficulty = 6
	acfg.DefaultAlgorithm = "slow"
	specs := challengeSpecs(bindings, sites, policies, acfg)
	if len(specs) != 1 {
		t.Fatalf("want 1 spec, got %d", len(specs))
	}
	if specs[0].Difficulty != 6 {
		t.Fatalf("difficulty should fall back to global 6, got %d", specs[0].Difficulty)
	}
	if specs[0].Algorithm != "slow" {
		t.Fatalf("algorithm should fall back to global slow, got %q", specs[0].Algorithm)
	}

	// 2) 站点值优先于全局值。
	bindings2, sites2, policies2 := challengeFixtureState("observe", 9, "sha256")
	specs2 := challengeSpecs(bindings2, sites2, policies2, acfg)
	if specs2[0].Difficulty != 9 || specs2[0].Algorithm != "sha256" {
		t.Fatalf("site value must win: %+v", specs2[0])
	}
	if specs2[0].Mode != "observe" {
		t.Fatalf("mode lost: %+v", specs2[0])
	}

	// 3) 站点与全局都为 0/空 → 硬默认 4 / fast。
	bare := db.AnubisConfig{}
	specs3 := challengeSpecs(bindings, sites, policies, bare)
	if specs3[0].Difficulty != 4 {
		t.Fatalf("hard default difficulty want 4, got %d", specs3[0].Difficulty)
	}
	if specs3[0].Algorithm != "fast" {
		t.Fatalf("hard default algorithm want fast, got %q", specs3[0].Algorithm)
	}

	// 4) 难度越界裁剪:13 → 12。
	bindings4, sites4, policies4 := challengeFixtureState("enforce", 13, "sha256")
	specs4 := challengeSpecs(bindings4, sites4, policies4, acfg)
	if specs4[0].Difficulty != 12 {
		t.Fatalf("difficulty must clamp to 12, got %d", specs4[0].Difficulty)
	}
	if specs4[0].Algorithm != "sha256" {
		t.Fatalf("valid site algorithm must win, got %q", specs4[0].Algorithm)
	}

	// 4b) 站点与全局的算法都在白名单外 → 必须落到 fast。渲染出 Anubis 不认的算法名
	// 会让整个 policy.yaml 校验失败、进程退出,因此这条是硬约束。
	bogus := anubisAcfg()
	bogus.DefaultAlgorithm = "quantum"
	bindings5, sites5, policies5 := challengeFixtureState("enforce", 4, "nope")
	if a := challengeSpecs(bindings5, sites5, policies5, bogus)[0].Algorithm; a != "fast" {
		t.Fatalf("unknown algorithm must fall back to fast, got %q", a)
	}
	// 站点值非法但全局值合法 → 沿回落链取全局值(依然保证白名单内)。
	slowAcfg := anubisAcfg()
	slowAcfg.DefaultAlgorithm = "slow"
	if a := challengeSpecs(bindings5, sites5, policies5, slowAcfg)[0].Algorithm; a != "slow" {
		t.Fatalf("invalid site value should defer to valid global default, got %q", a)
	}

	// 5) 域名归一化:通配保留前导点,精确域原样,结果排序稳定。
	got := specs[0].Domains
	want := []string{".example.com", "www.example.com"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("domains mismatch: got %v want %v", got, want)
	}

	// 6) challenge_mode=off 不产出任何规格(全局开了但站点没开 → 进程可运行但不挑人)。
	bindingsOff, sitesOff, policiesOff := challengeFixtureState("off", 0, "")
	if s := challengeSpecs(bindingsOff, sitesOff, policiesOff, acfg); len(s) != 0 {
		t.Fatalf("mode off must yield no specs, got %d", len(s))
	}
	// 非法模式同样按 off 处理,不能凭空造出一条无人理解的规则。
	bindings6, sites6, policies6 := challengeFixtureState("bogus", 0, "")
	if s := challengeSpecs(bindings6, sites6, policies6, acfg); len(s) != 0 {
		t.Fatalf("bogus mode must yield no specs, got %d", len(s))
	}
	// 绑定停用 / 策略停用 / 站点无域名 三种情况都必须不产出规则。
	b7, s7, p7 := challengeFixtureState("enforce", 4, "")
	b7[0].Enabled = false
	if n := len(challengeSpecs(b7, s7, p7, acfg)); n != 0 {
		t.Fatalf("disabled binding must yield no specs, got %d", n)
	}
	b8, s8, p8 := challengeFixtureState("enforce", 4, "")
	pol8 := p8[3]
	pol8.Enabled = false
	p8[3] = pol8
	_ = b8
	if n := len(challengeSpecs(b8, s8, p8, acfg)); n != 0 {
		t.Fatalf("disabled policy must yield no specs, got %d", n)
	}
	b9, s9, p9 := challengeFixtureState("enforce", 4, "")
	s9[0].Domains = `[]`
	if n := len(challengeSpecs(b9, s9, p9, acfg)); n != 0 {
		t.Fatalf("domainless site must yield no specs, got %d", n)
	}
}

// TestRenderAnubisPolicyStable 校验策略文件的两条硬契约:同输入两次字节一致(幂等
// 指纹的前提),以及 status_codes/bots 的必填项恒在。DENY 若是 Anubis 默认的 200,
// subrequest 模式会把拒绝当成认证通过 —— 这是本方案里最危险的一个坑。
func TestRenderAnubisPolicyStable(t *testing.T) {
	bindings, sites, policies := challengeFixtureState("enforce", 5, "fast")
	acfg := anubisAcfg()

	y1 := string(renderAnubisPolicy(challengeSpecs(bindings, sites, policies, acfg), acfg))
	y2 := string(renderAnubisPolicy(challengeSpecs(bindings, sites, policies, acfg), acfg))
	if y1 != y2 {
		t.Fatalf("policy.yaml not byte-stable:\n%s\n---\n%s", y1, y2)
	}

	for _, want := range []string{
		"status_codes:",
		"CHALLENGE: 401",
		"DENY: 403",
		"bots:",
		`- name: "om-challenge-site-7"`,
		"action: CHALLENGE",
		`difficulty: 5`,
		`algorithm: "fast"`,
		`- name: "om-default-allow"`,
		"action: ALLOW",
	} {
		if !strings.Contains(y1, want) {
			t.Fatalf("policy.yaml missing %q:\n%s", want, y1)
		}
	}
	// DENY 必须是 403,不能出现 Anubis 的默认 200。
	if strings.Contains(y1, "DENY: 200") {
		t.Fatal("DENY must not stay at Anubis default 200")
	}
	// bots 永不为空:至少要有一行以 "  - " 开头的规则。
	if !strings.Contains(y1, "\n  - ") {
		t.Fatal("bots list must never be empty (Anubis log.Fatalf otherwise)")
	}

	// observe 与 enforce 必须产出相同规则:切模式因此不需要重启 Anubis,
	// 已持有 pass 的客户端不会被迫重解挑战。
	bindingsO, sitesO, polO := challengeFixtureState("observe", 5, "fast")
	yObs := string(renderAnubisPolicy(challengeSpecs(bindingsO, sitesO, polO, acfg), acfg))
	if strings.Contains(yObs, "observe") || yObs != y1 {
		t.Fatalf("observe/enforce policy must be identical:\nobs=%q\nenf=%q", yObs, y1)
	}

	// 零规格时仍要能起来(只有兜底 ALLOW)。
	empty := string(renderAnubisPolicy(nil, acfg))
	if !strings.Contains(empty, "om-default-allow") || strings.Contains(empty, "om-challenge-site-") {
		t.Fatalf("empty spec set must only emit fallback ALLOW:\n%s", empty)
	}

	// policy_preset=default 的官方导入必须排在站点规则之前:Anubis 取首条命中规则。
	defAcfg := anubisAcfg()
	defAcfg.PolicyPreset = "default"
	yDef := string(renderAnubisPolicy(challengeSpecs(bindings, sites, policies, defAcfg), defAcfg))
	iImport := strings.Index(yDef, "import: (data)/meta/default-config.yaml")
	iSite := strings.Index(yDef, "om-challenge-site-7")
	if iImport < 0 || iSite < 0 || iImport > iSite {
		t.Fatalf("official preset import must precede site rules (import=%d site=%d):\n%s",
			iImport, iSite, yDef)
	}
}

// TestRenderAnubisPolicyQuote 校验用户可控字符串的转义:站点域名来自后台输入,
// 一个双引号或反斜杠就能让整份 policy.yaml 解析失败,进而让 Anubis 退出、
// 全部受保护站点连带 fail-open。
func TestRenderAnubisPolicyQuote(t *testing.T) {
	specs := []challengeSpec{{
		SiteId: 11,
		// 故意混入引号、反斜杠与换行。
		Domains:    []string{`we"ird.com`, `back\slash.com`, "multi\nline.com", ".wild.com"},
		Mode:       "enforce",
		Difficulty: 4,
		Algorithm:  "fast",
		ExemptUA:   []string{`bad"ua`},
	}}
	yaml := string(renderAnubisPolicy(specs, anubisAcfg()))

	// 每条 expression 必须在一行内闭合:换行若未转义会造出多余 YAML 行。
	for _, line := range strings.Split(yaml, "\n") {
		if strings.Contains(line, "expression:") &&
			!strings.HasPrefix(strings.TrimSpace(line), "- expression:") &&
			!strings.HasPrefix(strings.TrimSpace(line), "expression:") {
			t.Fatalf("unexpected expression line shape: %q", line)
		}
	}
	if !strings.Contains(yaml, `expression: "host == \"we\\\"ird.com\"`) {
		t.Fatalf("quote not escaped:\n%s", yaml)
	}
	if strings.Contains(yaml, "multi\nline.com") {
		t.Fatal("newline leaked raw into policy.yaml")
	}
	// 两层 jsonQuote(域名串一层 + 整条 expression 一层)会把换行转义叠加成 \\n:
	// 内层 \n 的两个字符里,反斜杠本身又被外层再转义一次。关键是绝不允许裸换行。
	if !strings.Contains(yaml, `multi\\nline.com`) {
		t.Fatalf("newline must stay escaped, never raw:\n%s", yaml)
	}
	// 通配域必须走 endsWith,而不是字符串相等。expression 整体又被 jsonQuote 包了一层,
	// 因此里面的引号在字节层面呈 \" —— 断言必须按转义后的形态写。
	if !strings.Contains(yaml, `host.endsWith(\".wild.com\")`) {
		t.Fatalf("wildcard domain must compile to endsWith:\n%s", yaml)
	}
	// 反斜杠要叠加转义:内层 jsonQuote 把 1 个 `\` 转成 2 个,外层再把这 2 个转成 4 个。
	if !strings.Contains(yaml, `back\\\\slash.com`) {
		t.Fatalf("backslash not double-escaped:\n%s", yaml)
	}
}

// TestRenderHumanRuleFields 校验站点 Lua 规则里的关键字面量。
//
// 两处刻意的设计必须被断言住:
//   - PageRewrite=off 时 challenge_uri 回落到 /.within.website/ —— 这是「一键关掉
//     页面定制、零风险回滚」的唯一路径;
//   - 不内联 page_key:页面由 SyncPages 落盘且不触发 reload,内联就会产生陈旧值。
func TestRenderHumanRuleFields(t *testing.T) {
	spec := challengeSpec{
		SiteId:      7,
		Domains:     []string{".example.com", "www.example.com"},
		Mode:        "enforce",
		Difficulty:  4,
		Algorithm:   "fast",
		ExemptPaths: []string{"/.well-known/", "/robots.txt"},
		ExemptUA:    []string{"googlebot"},
		ExemptIP:    []string{"10.0.0.0/8"},
	}

	acfg := anubisAcfg()
	acfg.RequireHttps = true
	acfg.FailOpen = true
	out := renderHumanRule(spec, acfg)

	for _, want := range []string{
		`require("anubis")`,
		"anubis.check({",
		"site_id       = 7",
		`mode          = "enforce"`,
		`".example.com"`,
		`require_https = true`,
		`challenge_uri = "/.om-challenge/"`,
		`fail_open     = true`,
		`"/.well-known/"`,
		`"/robots.txt"`,
		`"googlebot"`,
		`"10.0.0.0/8"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("human rule missing %q:\n%s", want, out)
		}
	}
	// 陈旧值来源必须被切断:选页与 TTL 都在运行时解析。
	if strings.Contains(out, "page_key") || strings.Contains(out, "page_ttl") {
		t.Fatalf("human rule must not inline page_key/page_ttl:\n%s", out)
	}
	// 文件名前缀次序依赖 cc- < custom- < human-,注释要说清楚以免日后改名破坏。
	if !strings.Contains(out, "cc- < custom- < human-") {
		t.Fatalf("human rule must document the ordering dependency:\n%s", out)
	}

	// PageRewrite=off → 官方页直连,回滚干净。
	off := anubisAcfg()
	off.PageRewrite = "off"
	offOut := renderHumanRule(spec, off)
	if !strings.Contains(offOut, `challenge_uri = "/.within.website/"`) {
		t.Fatalf("page_rewrite=off must point to the native page:\n%s", offOut)
	}

	// fail_open / require_https 为 false 时要如实渲染 false,不能出现"存了不生效"。
	strict := anubisAcfg()
	strict.FailOpen = false
	strict.RequireHttps = false
	strictOut := renderHumanRule(spec, strict)
	if !strings.Contains(strictOut, "fail_open     = false") ||
		!strings.Contains(strictOut, "require_https = false") {
		t.Fatalf("booleans must be rendered faithfully:\n%s", strictOut)
	}
}

// TestHostExpressionEdgeCases 校验域名→CEL 的边界:空列表必须编译成恒假表达式,
// 否则会产出一条匹配所有站点的规则(等于把全部流量送进挑战)。
func TestHostExpressionEdgeCases(t *testing.T) {
	if got := hostExpression(nil); got != "false" {
		t.Fatalf("empty domains must yield恒false, got %q", got)
	}
	if got := hostExpression([]string{"a.com", ".b.com"}); got != `host == "a.com" || host.endsWith(".b.com")` {
		t.Fatalf("expression mismatch: %q", got)
	}
	// 多条规格要按站点 ID 升序输出,保证指纹稳定。
	bindings, sites, policies := challengeFixtureState("enforce", 4, "")
	s2 := db.Site{Name: "s8", Domains: `["c.example.net"]`}
	s2.ID = 8
	b2 := db.WafSiteBinding{SiteId: 8, NodeId: 1, PolicyId: 3, Enabled: true}
	b2.ID = 2
	bindings = append(bindings, b2)
	sites = append(sites, s2)
	specs := challengeSpecs(bindings, sites, policies, anubisAcfg())
	if len(specs) != 2 || specs[0].SiteId != 7 || specs[1].SiteId != 8 {
		t.Fatalf("specs must be sorted by site id, got %+v", specs)
	}
}

// TestSplitListLimits 校验豁免表的上限与去重:这些串会内联进每条 Lua 规则并在
// 每个请求上执行,无上限会让单请求正则开销线性膨胀。
func TestSplitListLimits(t *testing.T) {
	raw := "/a\n/a\n#comment\n\n/b\n"
	got := splitList(raw, maxExemptEntries)
	if strings.Join(got, ",") != "/a,/b" {
		t.Fatalf("splitList must drop dup/blank/comment lines, got %v", got)
	}
	var big strings.Builder
	for i := 0; i < maxExemptEntries+40; i++ {
		big.WriteString("/p")
		big.WriteString(itoa(uint(i)))
		big.WriteByte('\n')
	}
	if n := len(splitList(big.String(), maxExemptEntries)); n != maxExemptEntries {
		t.Fatalf("want clamp to %d entries, got %d", maxExemptEntries, n)
	}
	if n := len(splitList(strings.Repeat("x", 600), 10)); n != 1 {
		t.Fatalf("single entry expected, got %d", n)
	}
	if got := splitList("   \n\t\n", 10); got != nil {
		t.Fatalf("blank input must yield nil, got %v", got)
	}
}

// TestChallengeValidators 校验暴露给控制面的白名单。关键约束:空串在算法字段是
// 合法的(=沿用全局默认),而非法值必须拒收而不是静默回落 —— 后者正是本项目
// 严禁的「保存成功但不生效」。
func TestChallengeValidators(t *testing.T) {
	for m, ok := range map[string]bool{"off": true, "observe": true, "enforce": true,
		"ENFORCE": true, " enforce ": true, "": false, "on": false, "force": false} {
		if ValidChallengeMode(m) != ok {
			t.Fatalf("ValidChallengeMode(%q)=%v want %v", m, !ok, ok)
		}
	}
	for a, ok := range map[string]bool{"": true, "fast": true, "argon2id": true,
		"metarefresh": true, "bogus": false, "sha-256": false} {
		if ValidChallengeAlgorithm(a) != ok {
			t.Fatalf("ValidChallengeAlgorithm(%q)=%v want %v", a, !ok, ok)
		}
	}
	for d, ok := range map[string]bool{"0": true, "1": true, "12": true, "13": false, "-1": false} {
		var v int
		switch d {
		case "0":
			v = 0
		case "1":
			v = 1
		case "12":
			v = 12
		case "13":
			v = 13
		default:
			v = -1
		}
		if ValidChallengeDifficulty(v) != ok {
			t.Fatalf("ValidChallengeDifficulty(%d) want %v", v, ok)
		}
	}
	if normalizeChallengeMode("EnForce") != "enforce" || normalizeChallengeMode("") != "off" {
		t.Fatal("normalizeChallengeMode mismatch")
	}
	if NormalizeChallengeAlgorithm(" SHA256 ") != "sha256" {
		t.Fatal("NormalizeChallengeAlgorithm must trim+lower")
	}
	// 远端引擎节点判定:配了自定义 reload 命令即视为远端,不产出 human-*.lua。
	if !isLocalEngineNode(db.WafNode{}) {
		t.Fatal("empty ReloadCmd must be treated as local engine")
	}
	if isLocalEngineNode(db.WafNode{ReloadCmd: "ssh x reload"}) {
		t.Fatal("custom ReloadCmd must be treated as remote node")
	}
}
