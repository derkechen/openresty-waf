package ngx

import (
	"om/pkg/db"
	"om/pkg/util"
	"path/filepath"
	"strconv"
	"strings"
	"text/template"

	"github.com/tidwall/gjson"
)

const (
	defBufferSize = 65535
	// locationTypeStatic 标识一条本地静态站点规则,其余(含旧数据缺省)均按反向代理渲染。
	locationTypeStatic = "static"
	srv_tpl            = `{{ $site := . }}
server {
{{ buildListeners $site.Listeners $site.Ipv6 }}
{{ if $site.Http2 }}
    http2  on;
{{ end }}
    server_name {{ buildDomains $site.Domains }};
{{ if (gt $site.CertId 0) }}
    ssl_certificate      certs/{{ itoa $site.CertId }}.crt;
    ssl_certificate_key  certs/{{ itoa $site.CertId }}.key;
{{ end }}
    include log.conf;
    include acme_challenge.conf;
    set $om_site_id "{{ itoa $site.ID }}";
{{ bodySizeLine $site.MaxBodySize }}    include anubis_locations.conf;
{{ if $site.ForceSsl }}
    include force_ssl.conf;
{{ end }}
{{buildLocations $site }}
}
`
	ups_tpl = `{{ $ups := . }}
upstream {{ itoa $ups.ID }} {
{{ $ups.Config }}
}
`
)

type Template struct {
	tmpl *template.Template

	bp *BufferPool
}

func NewTemplate(name, data string) (*Template, error) {
	tmpl, err := template.New(name).Funcs(funcMap).Parse(data)
	if err != nil {
		return nil, err
	}

	return &Template{
		tmpl: tmpl,
		bp:   NewBufferPool(defBufferSize),
	}, nil
}

func (t *Template) Parse(conf any) ([]byte, error) {
	tmplBuf := t.bp.Get()
	defer t.bp.Put(tmplBuf)

	err := t.tmpl.Execute(tmplBuf, conf)
	if err != nil {
		return nil, err
	}

	// make a copy to ensure that we are no longer modifying the content of the buffer
	out := tmplBuf.Bytes()
	res := make([]byte, len(out))
	copy(res, out)

	return res, nil
}

var funcMap = template.FuncMap{
	"empty": func(input interface{}) bool {
		check, ok := input.(string)
		if ok {
			return check == ""
		}
		return true
	},
	"buildListeners": buildListeners,
	"buildDomains":   buildDomains,
	"buildLocations": buildLocations,
	"bodySizeLine":   func(in string) string { return bodySizeDirective(in, "    ") },
	"itoa":           itoa,
}

// nginxSize 清洗用户填写的请求体大小(client_max_body_size 取值)。
// 只接受「若干数字 + 可选的单个 k/m/g 后缀」或裸 "0";任何含空格、分号、花括号、
// 换行或其他字符的输入一律拒绝返回 "",让调用方跳过该行以保持继承上层默认,
// 从而杜绝把任意内容注入渲染出的 nginx 配置。
func nginxSize(in string) string {
	v := strings.TrimSpace(in)
	if v == "" {
		return ""
	}
	i := 0
	for i < len(v) && v[i] >= '0' && v[i] <= '9' {
		i++
	}
	if i == 0 {
		return "" // 必须以数字开头
	}
	rest := v[i:]
	if rest == "" {
		return v // 纯字节数,如 "1024" 或 "0"(0 表示该处不限)
	}
	if len(rest) == 1 {
		switch rest[0] {
		case 'k', 'K', 'm', 'M', 'g', 'G':
			return v
		}
	}
	return ""
}

// bodySizeDirective 生成一行带缩进的 client_max_body_size 指令;清洗后为空则返回空串(不写)。
func bodySizeDirective(in, indent string) string {
	size := nginxSize(in)
	if size == "" {
		return ""
	}
	return indent + "client_max_body_size  " + size + ";\n"
}

func buildListeners(input string, ipv6 bool) string {
	listeners := gjson.Parse(input).Array()
	sb := strings.Builder{}
	for _, listener := range listeners {
		port := listener.Get("port").Uint()
		if port != 0 {
			ssl := listener.Get("ssl").Bool()
			if ipv6 {
				sb.WriteString("    listen [::]:" + strconv.FormatUint(uint64(port), 10))
			} else {
				sb.WriteString("    listen " + strconv.FormatUint(uint64(port), 10))
			}

			if ssl {
				sb.WriteString(" ssl")
			}
			sb.WriteString(";\n")
		}
	}
	return sb.String()
}

func buildDomains(input string) string {
	domains := gjson.Parse(input).Array()
	sb := strings.Builder{}
	for _, domain := range domains {
		if domain.String() != "" {
			sb.WriteString(" '" + strings.ReplaceAll(domain.String(), "'", "\\'") + "'")
		}
	}
	return sb.String()
}

func buildLocations(site *db.Site) string {
	locations := gjson.Parse(site.Locations).Array()
	sb := strings.Builder{}
	for _, location := range locations {
		path := location.Get("path").String()
		if path != "" && !strings.ContainsAny(path, "{;\n") {
			sb.WriteString("    location " + path + " {\n")
			sb.WriteString("        include waf_access.conf;\n")
			// location 级请求体上限:仅当填写了合法的 body_limit 才覆盖,否则继承 server/http 默认。
			sb.WriteString(bodySizeDirective(location.Get("body_limit").String(), "        "))
			if location.Get("type").String() == locationTypeStatic {
				buildStaticLocation(&sb, site, location)
			} else {
				buildProxyLocation(&sb, site, location)
			}
			sb.WriteString("    }\n")
		}
	}
	return sb.String()
}

// buildProxyLocation 渲染反代规则:与改造前的输出保持一致,确保旧站点重新下发后 conf 无差异。
func buildProxyLocation(sb *strings.Builder, site *db.Site, location gjson.Result) {
	sb.WriteString("        set $proxy_scheme  '" + strings.ReplaceAll(location.Get("protocol").String(), "'", "\\'") + "';\n")
	sb.WriteString("        set $proxy_backend '" + strings.ReplaceAll(location.Get("upstream_id").String(), "'", "\\'") + "';\n")
	sb.WriteString("        set $proxy_uri     '" + strings.ReplaceAll(location.Get("upstream_path").String(), "'", "\\'") + "';\n")
	sb.WriteString("        include websocket.conf;\n")
	sb.WriteString("        include proxy_ip.conf;\n")
	if !site.Gzip {
		sb.WriteString("        gzip    off;\n")
	}
	if site.Cache {
		sb.WriteString("        include cache.conf;\n")
	}
	if site.Hsts {
		sb.WriteString("        include hsts.conf;\n")
	}
	sb.WriteString("        include proxy.conf;\n")
	sb.WriteString("        include error_page.conf;\n")
}

// buildStaticLocation 渲染本地静态站点规则。回源目标是 util.SitesDir 下的子目录,
// 缓存开关走 static_cache.conf(下发 Cache-Control)而非 cache.conf(proxy_cache 对本地文件无意义)。
func buildStaticLocation(sb *strings.Builder, site *db.Site, location gjson.Result) {
	sb.WriteString("        root  " + buildStaticRoot(site, location) + ";\n")
	sb.WriteString("        index index.html index.htm;\n")
	if location.Get("spa").Bool() {
		// 前端路由 history 模式:未命中的路径回落到入口页,由前端接管路由。
		sb.WriteString("        try_files $uri $uri/ /index.html;\n")
	} else {
		sb.WriteString("        try_files $uri $uri/ =404;\n")
	}
	if !site.Gzip {
		sb.WriteString("        gzip    off;\n")
	}
	if site.Cache {
		sb.WriteString("        include static_cache.conf;\n")
	}
	if site.Hsts {
		sb.WriteString("        include hsts.conf;\n")
	}
	sb.WriteString("        include error_page.conf;\n")
}

// buildStaticRoot 拼出静态 location 的绝对目录。统一限在 SitesDir 之下,
// nginx 参数按空白分词且花括号/分号会破坏配置结构,因此必须整段清洗后再拼接。
func buildStaticRoot(site *db.Site, location gjson.Result) string {
	sub := location.Get("root").String()
	if strings.TrimSpace(sub) == "" {
		sub = defaultSiteDir(site)
	}
	sub = sanitizeRelDir(sub)
	if sub == "" {
		sub = "site-" + itoa(site.ID)
	}
	return filepath.ToSlash(util.SitesDir) + sub
}

// defaultSiteDir 未填目录时用站点域名作为子目录名,保持宿主机目录可预测。
// 优先取精确域名;通配符只剥掉 "*." 作为待选,避免 *.example.com 抢占一个具名站点的目录。
func defaultSiteDir(site *db.Site) string {
	fallback := ""
	for _, domain := range gjson.Parse(site.Domains).Array() {
		name := strings.TrimSpace(domain.String())
		wildcard := strings.HasPrefix(name, "*.")
		if wildcard {
			name = strings.TrimPrefix(name, "*.")
		}
		name = sanitizeRelDir(name)
		if name == "" {
			continue
		}
		if !wildcard {
			return name
		}
		if fallback == "" {
			fallback = name
		}
	}
	return fallback
}

// sanitizeRelDir 把用户填写的目录收敛成 SitesDir 下的安全相对路径:
// 剔掉空段、"." 与 ".."(防目录穿越),并把字符限制在 nginx 路径可直接书写的集合内。
func sanitizeRelDir(in string) string {
	segments := make([]string, 0, 4)
	for _, seg := range strings.Split(filepath.ToSlash(strings.TrimSpace(in)), "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		segments = append(segments, seg)
	}
	var sb strings.Builder
	for _, r := range strings.Join(segments, "/") {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '-' || r == '_' || r == '/' {
			sb.WriteRune(r)
		}
	}
	return strings.Trim(sb.String(), "/")
}

func itoa(input uint) string {
	return strconv.FormatUint(uint64(input), 10)
}
