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
