package ngx

import (
	"om/pkg/db"
	"om/pkg/util"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

func renderLocations(t *testing.T, site *db.Site) string {
	t.Helper()
	out := buildLocations(site)
	if !strings.Contains(out, "location") {
		t.Fatalf("expect location block, got %q", out)
	}
	return out
}

// 旧数据没有 type 字段,必须继续按反向代理渲染,保证升级后重新下发的 conf 无差异。
func TestBuildLocationsKeepsProxyDefault(t *testing.T) {
	site := &db.Site{
		Name:      "api",
		Domains:   `["api.example.com"]`,
		Gzip:      true,
		Locations: `[{"path":"/","protocol":"http","upstream_id":7,"upstream_path":"/"}]`,
	}
	out := renderLocations(t, site)
	for _, want := range []string{
		"include waf_access.conf;",
		"set $proxy_backend '7';",
		"include proxy.conf;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "root") {
		t.Errorf("proxy location must not emit root:\n%s", out)
	}
}

func TestBuildLocationsStatic(t *testing.T) {
	site := &db.Site{
		Name:      "www",
		Domains:   `["waf.boyu.site"]`,
		Cache:     true,
		Gzip:      true,
		Locations: `[{"path":"/","type":"static","root":"waf.boyu.site","spa":true}]`,
	}
	out := renderLocations(t, site)
	root := filepath.ToSlash(util.SitesDir) + "waf.boyu.site"
	for _, want := range []string{
		"include waf_access.conf;",
		"root  " + root + ";",
		"try_files $uri $uri/ /index.html;",
		"include static_cache.conf;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "proxy") || strings.Contains(out, "include cache.conf;") {
		t.Errorf("static location must not carry proxy directives:\n%s", out)
	}
}

// 静态站点未填目录时按多页处理(=404),且回落到首个非通配符域名。
func TestBuildStaticRootDefaultsToFirstDomain(t *testing.T) {
	site := &db.Site{
		Name:      "www",
		Domains:   `["*.example.com", "docs.example.com"]`,
		Locations: `[{"path":"/","type":"static"}]`,
	}
	got := buildStaticRoot(site, gjson.Parse(`{}`))
	if want := filepath.ToSlash(util.SitesDir) + "docs.example.com"; got != want {
		t.Errorf("default dir = %q, want %q", got, want)
	}
	if !strings.Contains(buildLocations(site), "try_files $uri $uri/ =404;") {
		t.Error("static location without spa flag must fall back to =404")
	}
}

// 目录穿越与破坏 nginx 配置结构的字符必须被剔除,静态站点只能落在 SitesDir 之下。
func TestSanitizeRelDir(t *testing.T) {
	cases := map[string]string{
		"../../etc/nginx":     "etc/nginx",
		"/home/site/waf.boyu": "home/site/waf.boyu",
		"./x//y/../z":         "x/y/z",
		"waf.boyu.site":       "waf.boyu.site",
		"a{b; c d}":           "abcd",
		"bad!@#$%name":        "badname",
		"":                    "",
	}
	for in, want := range cases {
		if got := sanitizeRelDir(in); got != want {
			t.Errorf("sanitizeRelDir(%q) = %q, want %q", in, got, want)
		}
	}
}

// nginxSize must accept plain byte counts, a single k/m/g suffix and "0", and reject
// anything that could break out of the nginx directive (spaces, semicolons, braces, newlines).
func TestNgxSizeSanitizer(t *testing.T) {
	ok := []string{"20m", "500K", "1g", "1G", "1024", "0"}
	for _, in := range ok {
		if got := nginxSize(in); got != strings.TrimSpace(in) {
			t.Errorf("nginxSize(%q) = %q, want kept", in, got)
		}
	}
	bad := []string{"", "  ", "1 g", "1g; system", "-5", "abc", "1.5m", "2m3k", "{x}", "1m\n2m", "0x10"}
	for _, in := range bad {
		if got := nginxSize(in); got != "" {
			t.Errorf("nginxSize(%q) = %q, want rejected (empty)", in, got)
		}
	}
}

// A location-level body_limit renders a client_max_body_size line; absent/invalid values
// must not emit the directive (so the location keeps inheriting the server/http default).
func TestBuildLocationsBodyLimit(t *testing.T) {
	site := &db.Site{
		Name:    "api",
		Domains: `["api.example.com"]`,
		Locations: `[{"path":"/upload","type":"proxy","protocol":"http","upstream_id":3,"upstream_path":"/","body_limit":"500m"},` +
			`{"path":"/plain","type":"proxy","protocol":"http","upstream_id":3,"upstream_path":"/"},` +
			`{"path":"/evil","type":"proxy","protocol":"http","upstream_id":3,"upstream_path":"/","body_limit":"1m; include /etc/passwd" }]`,
	}
	out := renderLocations(t, site)
	if !strings.Contains(out, "client_max_body_size  500m;") {
		t.Errorf("expected /upload to render bounded body size:\n%s", out)
	}
	// The /plain block must not carry the directive; assert at least one block lacks it.
	if strings.Contains(out, "client_max_body_size  1m") {
		t.Errorf("injection attempt must be rejected, not rendered:\n%s", out)
	}
	// Exactly one valid directive should exist (from /upload only).
	if n := strings.Count(out, "client_max_body_size"); n != 1 {
		t.Errorf("want 1 client_max_body_size directive, got %d:\n%s", n, out)
	}
}

// The server template must parse and emit a server-level client_max_body_size when set,
// and keep the exact "    include anubis_locations.conf;" line (no blank line injected)
// when unset, so sites without the field render byte-for-byte as before.
func TestServerTemplateBodySize(t *testing.T) {
	tpl, err := NewTemplate("srv.tpl", srv_tpl)
	if err != nil {
		t.Fatalf("parse srv_tpl: %v", err)
	}
	withBody := &db.Site{
		Name:        "up",
		Domains:     `["a.example.com"]`,
		Listeners:   `[{"port":80}]`,
		Locations:   `[{"path":"/","type":"proxy","protocol":"http","upstream_id":1,"upstream_path":"/"}]`,
		MaxBodySize: "1g",
	}
	out, err := tpl.Parse(withBody)
	if err != nil {
		t.Fatalf("render with body: %v", err)
	}
	if !strings.Contains(string(out), "    client_max_body_size  1g;") {
		t.Errorf("server block missing indented body directive:\n%s", out)
	}

	noBody := &db.Site{
		Name:      "plain",
		Domains:   `["a.example.com"]`,
		Listeners: `[{"port":80}]`,
		Locations: `[{"path":"/","type":"proxy","protocol":"http","upstream_id":1,"upstream_path":"/"}]`,
	}
	out2, err := tpl.Parse(noBody)
	if err != nil {
		t.Fatalf("render without body: %v", err)
	}
	if strings.Contains(string(out2), "client_max_body_size") {
		t.Errorf("unset MaxBodySize must not emit directive:\n%s", out2)
	}
	if !strings.Contains(string(out2), "\n    include anubis_locations.conf;\n") {
		t.Errorf("unset case must keep the include line intact (no blank-line injection):\n%s", out2)
	}
}
