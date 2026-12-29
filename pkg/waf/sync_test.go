package waf

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"om/pkg/db"
	"om/pkg/util"
)

func sampleState() (db.WafNode, []db.WafSiteBinding, []db.Site, map[uint]db.Cert, map[uint]db.WafPolicy, map[uint][]db.WafRule) {
	node := db.WafNode{ConfigDir: "/tmp/uuwaf/conf", AcmeDir: "/tmp/uuwaf/acme", ReloadCmd: ""}
	node.ID = 1

	site := db.Site{Name: "demo", Domains: `["a.example.com","b.example.com"]`, CertId: 9}
	site.ID = 5

	binding := db.WafSiteBinding{SiteId: 5, NodeId: 1, PolicyId: 3, Enabled: true}
	binding.ID = 1

	cert := db.Cert{Name: "demo", Crt: "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----", Key: "-----BEGIN PRIVATE KEY-----\nK\n-----END PRIVATE KEY-----"}
	cert.ID = 9

	pol := db.WafPolicy{Name: "std", Enabled: true, CCWindow: 60, CCThreshold: 300, CCBlockTime: 300, SemanticLevel: 2}
	pol.ID = 3

	rule := db.WafRule{Name: "deny-foo", Stage: "request", ThreatLevel: "high", Enabled: true, Content: "return waf.RULE_BLOCK"}
	rule.ID = 7

	return node,
		[]db.WafSiteBinding{binding},
		[]db.Site{site},
		map[uint]db.Cert{cert.ID: cert},
		map[uint]db.WafPolicy{pol.ID: pol},
		map[uint][]db.WafRule{pol.ID: {rule}}
}

func TestRenderDeterminismAndFingerprint(t *testing.T) {
	node, bindings, sites, certs, policies, rules := sampleState()
	siteSet := map[db.Site]struct{}{}
	for _, s := range sites {
		siteSet[s] = struct{}{}
	}

	f1 := Render(node, bindings, siteSet, sites, certs, policies, rules, db.AnubisConfig{})
	fp1 := Fingerprint(f1)
	f2 := Render(node, bindings, siteSet, sites, certs, policies, rules, db.AnubisConfig{})
	fp2 := Fingerprint(f2)

	if fp1 != fp2 {
		t.Fatalf("fingerprint not stable: %s vs %s", fp1, fp2)
	}
	if fp1 == "" {
		t.Fatal("empty fingerprint")
	}
}

func TestRenderClassifiesFiles(t *testing.T) {
	node, bindings, sites, certs, policies, rules := sampleState()
	siteSet := map[db.Site]struct{}{}
	for _, s := range sites {
		siteSet[s] = struct{}{}
	}

	files := Render(node, bindings, siteSet, sites, certs, policies, rules, db.AnubisConfig{})

	var hasManifest, hasCC, hasCustom, hasCrt, hasKey bool
	for _, f := range files {
		switch {
		case f.Rel == "om_waf/manifest.json":
			hasManifest = true
		case strings.HasPrefix(f.Rel, "om_waf/rules/cc-"):
			hasCC = true
			if !strings.Contains(string(f.Data), "om-cc-5-") {
				t.Error("cc rule missing site id key prefix")
			}
		case strings.HasPrefix(f.Rel, "om_waf/rules/custom-"):
			hasCustom = true
		case f.Cert && strings.HasSuffix(f.Rel, ".crt"):
			hasCrt = true
		case f.Cert && strings.HasSuffix(f.Rel, ".key"):
			hasKey = true
		}
	}
	if !hasManifest || !hasCC || !hasCustom || !hasCrt || !hasKey {
		t.Fatalf("missing expected files: manifest=%v cc=%v custom=%v crt=%v key=%v",
			hasManifest, hasCC, hasCustom, hasCrt, hasKey)
	}
}

func TestBindingDisabledIsSkipped(t *testing.T) {
	node, bindings, sites, certs, policies, rules := sampleState()
	bindings[0].Enabled = false
	siteSet := map[db.Site]struct{}{}
	for _, s := range sites {
		siteSet[s] = struct{}{}
	}

	files := Render(node, bindings, siteSet, sites, certs, policies, rules, db.AnubisConfig{})
	for _, f := range files {
		if f.Rel == "om_waf/manifest.json" {
			// manifest 仍生成,但站点数为 0。
			if strings.Contains(string(f.Data), "\"site_id\": 5") {
				t.Fatal("disabled binding should not emit site 5")
			}
			return
		}
	}
	t.Fatal("manifest should always be produced")
}

func TestParseDomainsSorted(t *testing.T) {
	got := parseDomains(`["z.com","a.com"]`)
	if len(got) != 2 || got[0] != "a.com" || got[1] != "z.com" {
		t.Fatalf("domains not sorted: %v", got)
	}
}

// 确保同一策略被多个站点绑定时,custom 规则不会在 index.txt 里重复出现。
func TestIndexDedup(t *testing.T) {
	node, bindings, sites, certs, policies, rules := sampleState()
	// 再加一个站点,复用同一策略(policy 3)→ custom-3-7 会重复产出。
	s2 := db.Site{Name: "demo2", Domains: `["c.example.com"]`}
	s2.ID = 6
	b2 := db.WafSiteBinding{SiteId: 6, NodeId: 1, PolicyId: 3, Enabled: true}
	b2.ID = 2
	sites = append(sites, s2)
	bindings = append(bindings, b2)

	siteSet := map[db.Site]struct{}{}
	for _, s := range sites {
		siteSet[s] = struct{}{}
	}
	files := Render(node, bindings, siteSet, sites, certs, policies, rules, db.AnubisConfig{})

	var index string
	seen := map[string]int{}
	for _, f := range files {
		if f.Rel == "om_waf/index.txt" {
			index = string(f.Data)
		}
		if strings.HasPrefix(f.Rel, "om_waf/rules/") {
			seen[f.Rel]++
		}
	}
	for rel, n := range seen {
		if n != 1 {
			t.Fatalf("rule file %q emitted %d times, want 1", rel, n)
		}
	}
	lines := strings.Split(strings.TrimRight(index, "\n"), "\n")
	seenLine := map[string]bool{}
	for _, l := range lines {
		if l == "" {
			continue
		}
		if seenLine[l] {
			t.Fatalf("index.txt has duplicate line %q", l)
		}
		seenLine[l] = true
	}
}

// 确保自定义规则被注入站点限域 guard,且用户逻辑保留其后。
func TestCustomRuleHostScoped(t *testing.T) {
	node, bindings, sites, certs, policies, rules := sampleState()
	siteSet := map[db.Site]struct{}{}
	for _, s := range sites {
		siteSet[s] = struct{}{}
	}
	files := Render(node, bindings, siteSet, sites, certs, policies, rules, db.AnubisConfig{})

	var custom string
	for _, f := range files {
		if f.Rel == "om_waf/rules/custom-3-7.lua" {
			custom = string(f.Data)
		}
	}
	if custom == "" {
		t.Fatal("custom rule file not rendered")
	}
	if !strings.Contains(custom, `__om_domains = {"a.example.com", "b.example.com"}`) {
		t.Fatalf("custom rule missing host-scope domain guard:\n%s", custom)
	}
	if !strings.Contains(custom, "if not __om_match then") {
		t.Fatal("custom rule missing match guard clause")
	}
	// 用户原始逻辑仍需保留在 guard 之后。
	if !strings.Contains(custom, "return waf.RULE_BLOCK") {
		t.Fatal("custom rule lost user content")
	}
}

// 确保时间字段存在不会破坏结构编译(哨兵)。
func TestModelCompiles(t *testing.T) {
	_ = db.WafSyncState{NodeId: 1, SyncedAt: time.Now()}
}

// --- 人机验证(Anubis)与同步链路的集成断言(方案 §12.2 L0) ---

func anubisEnabledCfg() db.AnubisConfig {
	return db.AnubisConfig{Enabled: true, Managed: "managed",
		DefaultDifficulty: 4, DefaultAlgorithm: "fast",
		PageRewrite: "native", PageSync: "db", RequireHttps: true, FailOpen: true}
}

// TestRenderChallengeFingerprintLifecycle 校验 challenge_mode 开关会改变指纹(必须
// 触发 reload 让 worker 重加载规则),而切回 off 后 human-*.lua 与其 index.txt 行
// 必须彻底消失 —— 残留会让站点继续挑人(回滚失效)。
func TestRenderChallengeFingerprintLifecycle(t *testing.T) {
	node, bindings, sites, certs, policies, rules := sampleState()
	siteSet := map[db.Site]struct{}{}
	for _, s := range sites {
		siteSet[s] = struct{}{}
	}
	off := policies[3]
	off.ChallengeMode = "off"
	policies[3] = off

	on := anubisEnabledCfg()
	fOff := Fingerprint(Render(node, bindings, siteSet, sites, certs, policies, rules, on))

	enf := off
	enf.ChallengeMode = "enforce"
	policies[3] = enf
	filesEnf := Render(node, bindings, siteSet, sites, certs, policies, rules, on)
	fEnf := Fingerprint(filesEnf)
	if fOff == fEnf {
		t.Fatal("challenge_mode off→enforce must change fingerprint")
	}

	var index string
	human := ""
	var policyYaml, upstreamConf string
	for _, f := range filesEnf {
		switch f.Rel {
		case "om_waf/index.txt":
			index = string(f.Data)
		case "om_waf/rules/human-5.lua":
			human = string(f.Data)
		case "policy.yaml":
			if !f.Anubis {
				t.Fatal("policy.yaml must target the anubis dir")
			}
			policyYaml = string(f.Data)
		case "anubis.conf":
			if !f.Nginx {
				t.Fatal("anubis.conf must target the nginx conf dir")
			}
			upstreamConf = string(f.Data)
		}
	}
	if human == "" {
		t.Fatal("enforce must render human-5.lua")
	}
	if !strings.Contains(index, "om_waf/rules/human-5.lua") {
		t.Fatalf("index.txt must list the human rule:\n%s", index)
	}
	// 执行次序依赖字母序:cc- < custom- < human-。这里断言实际行序而非文件名。
	lines := strings.Fields(index)
	var ccIdx, customIdx, humanIdx = -1, -1, -1
	for i, l := range lines {
		switch {
		case strings.HasPrefix(l, "cc-") || strings.Contains(l, "/cc-"):
			ccIdx = i
		case strings.Contains(l, "/custom-"):
			customIdx = i
		case strings.Contains(l, "/human-"):
			humanIdx = i
		}
	}
	if !(ccIdx >= 0 && customIdx >= 0 && humanIdx > customIdx && customIdx > ccIdx) {
		t.Fatalf("index.txt order must be cc < custom < human: %v", lines)
	}
	if !strings.Contains(policyYaml, "om-challenge-site-5") {
		t.Fatalf("policy.yaml must carry the site CEL rule:\n%s", policyYaml)
	}
	if !strings.Contains(upstreamConf, "upstream anubis_backend") {
		t.Fatalf("anubis.conf must define the upstream:\n%s", upstreamConf)
	}
	if strings.Contains(upstreamConf, "down") {
		t.Fatalf("enabled config must not mark upstream down:\n%s", upstreamConf)
	}

	// 切回 off:human-*.lua 不再产出,index.txt 无残行(交给 cleanup 去实际删文件)。
	policies[3] = off
	filesBack := Render(node, bindings, siteSet, sites, certs, policies, rules, on)
	if Fingerprint(filesBack) != fOff {
		t.Fatal("fingerprint must return to the off baseline (idempotent toggle)")
	}
	for _, f := range filesBack {
		if strings.HasPrefix(f.Rel, "om_waf/rules/human-") {
			t.Fatal("off must not render human rules")
		}
		if f.Rel == "om_waf/index.txt" && strings.Contains(string(f.Data), "human-") {
			t.Fatalf("index.txt has stale human line:\n%s", f.Data)
		}
		// policy.yaml 仍要产出:进程可能已在跑,空 bots 会让它 log.Fatalf。
		if f.Rel == "policy.yaml" && !strings.Contains(string(f.Data), "om-default-allow") {
			t.Fatal("policy.yaml must keep the fallback ALLOW even with no specs")
		}
	}
}

// TestRenderRemoteNodeSkipsAnubis 校验远端引擎节点不装人机验证:policy.yaml 与
// anubis.conf 只在本地引擎落盘。远端节点没有 Anubis 进程,装了只会每请求 fail-open
// (静默失效),不如不装。
func TestRenderRemoteNodeSkipsAnubis(t *testing.T) {
	node, bindings, sites, certs, policies, rules := sampleState()
	node.ReloadCmd = "ssh other-node reload"
	siteSet := map[db.Site]struct{}{}
	for _, s := range sites {
		siteSet[s] = struct{}{}
	}
	pol := policies[3]
	pol.ChallengeMode = "enforce"
	policies[3] = pol

	for _, f := range Render(node, bindings, siteSet, sites, certs, policies, rules, anubisEnabledCfg()) {
		if strings.HasPrefix(f.Rel, "om_waf/rules/human-") || f.Anubis || f.Nginx {
			t.Fatalf("remote node must not receive anubis artifacts, got %q", f.Rel)
		}
	}
}

// TestRenderDisabledMarksUpstreamDown 校验 Enabled=false 时 upstream 名仍在且标 down:
// 站点模板静态 include 了 anubis_locations.conf,upstream 缺失会让 nginx -t 直接失败。
func TestRenderDisabledMarksUpstreamDown(t *testing.T) {
	acfg := anubisEnabledCfg()
	acfg.Enabled = false
	out := string(renderAnubisUpstream(acfg))
	if !strings.Contains(out, "upstream anubis_backend") || !strings.Contains(out, "down") {
		t.Fatalf("disabled config must keep upstream with down:\n%s", out)
	}
	if !strings.Contains(out, "127.0.0.1:8923") {
		t.Fatalf("upstream address must follow acfg.Bind:\n%s", out)
	}
	// external 形态:OM 不代管进程,但 upstream 必须指到用户填的地址且不能标 down。
	ext := anubisEnabledCfg()
	ext.Managed = "external"
	ext.Bind = "10.0.0.9:8923"
	extOut := string(renderAnubisUpstream(ext))
	if !strings.Contains(extOut, "10.0.0.9:8923") || strings.Contains(extOut, "down") {
		t.Fatalf("external upstream must point at the given address:\n%s", extOut)
	}
}

// TestSyncKeepsAnubisHookOnNoChange 校验方案里最关键的一条:指纹未变的早退分支
// 也必须调 anubisFn。Ensure 自身幂等,因此进程被外部 kill 后,任意一次触发都能自愈。
func TestSyncKeepsAnubisHookOnNoChange(t *testing.T) {
	dir := t.TempDir()
	if err := db.InitDB("sqlite", filepath.Join(dir, "data.db")); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer db.Close()

	node := db.WafNode{Name: "local", ConfigDir: filepath.Join(dir, "conf"), Enabled: true}
	if err := node.Insert(); err != nil {
		t.Fatalf("node: %v", err)
	}
	site := db.Site{Name: "s5", Domains: `["a.example.com"]`}
	if err := site.Insert(); err != nil {
		t.Fatalf("site: %v", err)
	}
	pol := db.WafPolicy{Name: "p", Enabled: true, CCWindow: 60, CCThreshold: 10,
		ChallengeMode: "enforce"}
	if err := pol.Insert(); err != nil {
		t.Fatalf("policy: %v", err)
	}
	b := db.WafSiteBinding{SiteId: site.ID, NodeId: node.ID, PolicyId: pol.ID, Enabled: true}
	if err := b.Insert(); err != nil {
		t.Fatalf("binding: %v", err)
	}
	acfg := anubisEnabledCfg()
	acfg.Binary = "/nonexistent/anubis" // 不真起进程,只验钩子被调到
	if err := acfg.Save(); err != nil {
		t.Fatalf("acfg: %v", err)
	}

	calls := 0
	SetAnubis(func() error { calls++; return nil })
	defer SetAnubis(nil)

	if _, err := Sync(node); err != nil {
		t.Fatalf("first sync: %v", err)
	}
	if calls != 1 {
		t.Fatalf("first sync must invoke the anubis hook once, got %d", calls)
	}
	// 第二次:指纹未变 → 走早退分支,仍必须调钩子。
	if _, err := Sync(node); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	if calls != 2 {
		t.Fatalf("no-change early exit must still invoke the anubis hook (crash self-healing), got %d", calls)
	}

	// 钩子报错必须等同 reload 失败落进 WafSyncState,前端下发结果才看得到。
	SetAnubis(func() error { return errors.New("boom") })
	pol.ChallengeMode = "observe"
	if err := pol.Update(); err != nil {
		t.Fatalf("policy update: %v", err)
	}
	st, err := Sync(node)
	if err == nil || st == nil || st.Result != "error" || !strings.Contains(st.Error, "boom") {
		t.Fatalf("anubis error must surface in sync state: err=%v st=%+v", err, st)
	}
	SetAnubis(nil)
}

// TestSyncConvergesAfterImageLayerReset 钉死 I-28。本地引擎的 config_dir(/opt/om/nginx/lua)
// 与 nginx conf 目录都烘在镜像层里(compose 只挂 om_data/om_acme/om_logs/om_sites),而
// WafSyncState 记在 om_data 卷的 data.db —— 容器重建后磁盘回到出厂内容、指纹却仍然匹配。
// 只看指纹会让 RebuildAll、cron 兜底、后台「立即下发」全部走早退分支:om_waf/ 被清空、
// anubis.conf 退回 "server ... down;",后台却仍显示「下发正常」(现网实测:挑战入口 502,
// 业务码 200,28 条规则文件一个不剩)。早退前必须按磁盘实际内容再判一次。
func TestSyncConvergesAfterImageLayerReset(t *testing.T) {
	dir := t.TempDir()
	if err := db.InitDB("sqlite", filepath.Join(dir, "data.db")); err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer db.Close()

	// 把两个落点重定向到临时目录,免得往真实(构建缓存里的)nginx 目录写产物。
	oldNginx, oldAnubis := util.NginxDir, util.AnubisDir
	sep := string(filepath.Separator)
	defer func() { util.NginxDir, util.AnubisDir = oldNginx, oldAnubis }()
	util.NginxDir = filepath.Join(dir, "nginx") + sep
	util.AnubisDir = filepath.Join(dir, "anubis") + sep

	node := db.WafNode{Name: "local", ConfigDir: filepath.Join(dir, "lua"), Enabled: true}
	if err := node.Insert(); err != nil {
		t.Fatalf("node: %v", err)
	}
	site := db.Site{Name: "s19", Domains: `["a.example.com"]`}
	if err := site.Insert(); err != nil {
		t.Fatalf("site: %v", err)
	}
	pol := db.WafPolicy{Name: "p", Enabled: true, CCWindow: 60, CCThreshold: 10,
		ChallengeMode: "enforce"}
	if err := pol.Insert(); err != nil {
		t.Fatalf("policy: %v", err)
	}
	b := db.WafSiteBinding{SiteId: site.ID, NodeId: node.ID, PolicyId: pol.ID, Enabled: true}
	if err := b.Insert(); err != nil {
		t.Fatalf("binding: %v", err)
	}
	acfg := anubisEnabledCfg()
	acfg.Binary = "/nonexistent/anubis"
	if err := acfg.Save(); err != nil {
		t.Fatalf("acfg: %v", err)
	}

	hooks := 0
	SetAnubis(func() error { hooks++; return nil })
	defer SetAnubis(nil)

	if _, err := Sync(node); err != nil {
		t.Fatalf("first sync: %v", err)
	}

	confPath := filepath.Join(util.NginxDir, "conf", "anubis.conf")
	manifestPath := filepath.Join(node.ConfigDir, "om_waf", "manifest.json")
	want, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("enabled anubis must render anubis.conf: %v", err)
	}
	if bytes.Contains(want, []byte("down")) {
		t.Fatalf("enabled upstream must not be down:\n%s", want)
	}
	// 基线:磁盘与期望一致,第二次 sync 必须走早退(不重写文件)。
	mtime0, err := os.Stat(confPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if _, err := Sync(node); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	mtime1, err := os.Stat(confPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if !mtime1.ModTime().Equal(mtime0.ModTime()) {
		t.Fatalf("no-drift path must not rewrite files (avoid reload churn)")
	}
	if hooks != 2 {
		t.Fatalf("early exit must still invoke the anubis hook, got %d", hooks)
	}

	// 模拟容器重建:conf 回到镜像里的出厂 down 版,规则目录整个消失(util.init 只建空目录)。
	baked := []byte("upstream anubis_backend {\n    server 127.0.0.1:8923 down max_fails=0;\n    keepalive 32;\n}\n")
	if err := os.WriteFile(confPath, baked, 0o644); err != nil {
		t.Fatalf("bake conf: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(node.ConfigDir, "om_waf")); err != nil {
		t.Fatalf("wipe rules: %v", err)
	}

	// 数据库一个字节都没动 → 指纹与早退前完全相同,只有磁盘校验能把状态救回来。
	st, err := Sync(node)
	if err != nil || st == nil || st.Result != "ok" {
		t.Fatalf("sync after image-layer reset must converge: err=%v st=%+v", err, st)
	}
	after, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("re-read conf: %v", err)
	}
	if !bytes.Equal(after, want) {
		t.Fatalf("upstream must converge back to the rendered content:\n got: %s\nwant: %s", after, want)
	}
	if _, err := os.ReadFile(manifestPath); err != nil {
		t.Fatalf("rule directory must be redeployed after the image layer reset it: %v", err)
	}
	fiAfter, err := os.Stat(confPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	// 收敛完必须回到静默态:第三次 sync 不再重写,否则会每分钟往现网打一次 reload。
	if _, err := Sync(node); err != nil {
		t.Fatalf("third sync: %v", err)
	}
	mtime2, err := os.Stat(confPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if !mtime2.ModTime().Equal(fiAfter.ModTime()) {
		t.Fatalf("converged state must go back to the early exit, not rewrite every tick")
	}
}
