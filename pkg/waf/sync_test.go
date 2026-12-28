package waf

import (
	"strings"
	"testing"
	"time"

	"om/pkg/db"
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

	rule := db.WafRule{PolicyId: 3, Name: "deny-foo", Stage: "request", ThreatLevel: "high", Enabled: true, Content: "return waf.RULE_BLOCK"}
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

	f1 := Render(node, bindings, siteSet, sites, certs, policies, rules)
	fp1 := Fingerprint(f1)
	f2 := Render(node, bindings, siteSet, sites, certs, policies, rules)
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

	files := Render(node, bindings, siteSet, sites, certs, policies, rules)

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

	files := Render(node, bindings, siteSet, sites, certs, policies, rules)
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
	files := Render(node, bindings, siteSet, sites, certs, policies, rules)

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
	files := Render(node, bindings, siteSet, sites, certs, policies, rules)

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
