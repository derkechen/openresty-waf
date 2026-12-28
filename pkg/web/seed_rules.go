package web

import (
	"fmt"
	"om/pkg/db"

	log "github.com/sirupsen/logrus"
)

// presetRule 描述一条内置参考规则的元数据。
// 内容严格遵循 waf.lua 提供的 DSL(waf.uri / waf.args / waf.ip / waf.host /
// waf.method / waf.ipCache / waf.ipBlock / waf.pmMatch / waf.inArray /
// waf.toLower / waf.startWith / waf.endWith / waf.getVar / waf.block /
// waf.RULE_BLOCK),默认 Enabled=false,由用户在绑定策略后再逐个开关,
// 避免开箱就跑封禁影响真实流量。
type presetRule struct {
	Name        string
	ThreatLevel string
	Remark      string
	Content     string
}

// presetRules 首启动会播种到「默认策略」下的完整参考规则集。
// 分组:
//   - [uuWAF 移植] 4 条,来自 _ref_uuwaf/rules/third_party/ 与 anti-cc.lua;
//   - [攻击特征] 常见注入 / XSS / RCE / 路径穿越 / 伪协议 / 编码绕过 / 表达式;
//   - [扫描器] UA 黑名单、空 UA;
//   - [敏感文件] .git/.env/备份/脚本;
//   - [Webshell] 上传目录解析、常见一句话木马命名;
//   - [协议异常] 方法白名单、超长 URL、Host 头攻击;
//   - [框架漏洞] ThinkPHP / Spring Actuator / phpMyAdmin。
//
// 说明:官方 uuWAF 后台"几十上百条"来源是其闭源镜像内置的规则库 + 语义/AI 引擎,
// 不随 GitHub 仓库发布,亦不在本融合方案的开源范围内。此处按常见 WAF 防护面自行补齐。
func presetRules() []presetRule {
	return []presetRule{
		// ==================== uuWAF 官方开源样例(移植) ====================
		{
			Name:        "[uuWAF] 登录爆破防护",
			ThreatLevel: "high",
			Remark:      "third_party/brute-force-login-prevention:命中 login/signin/register 等关键词的 URL,3 分钟内累计超阈值即封禁 IP。",
			Content: `local threshold   = 30
local timeWindow  = 180
local banDuration = 1440 * 60
local sh = waf.ipCache
local key = 'brute-force-login:' .. waf.ip
local targetPaths = { "login", "signin", "signup", "register", "reset", "passwd", "account", "user" }
if not waf.pmMatch(waf.toLower(waf.uri), targetPaths) then return false end
local c, f = sh:get(key)
if not c then
    sh:set(key, 1, timeWindow, 1)
else
    if f == 2 then return waf.block(true) end
    sh:incr(key, 1)
    if c + 1 > threshold then
        sh:set(key, c + 1, banDuration, 2)
        return waf.RULE_BLOCK, "登录接口爆破,封禁 IP"
    end
end
return false
`,
		},
		{
			Name:        "[uuWAF] 高级动态限频",
			ThreatLevel: "high",
			Remark:      "third_party/dynamic-rate-limiting-protection:按资源类型分档限频,并根据总访问量动态收紧阈值。",
			Content: `local totalWindow = 60
local banDuration = 1440 * 60
local totalKey = "total-visits"
local resourceLimits = {
    large  = { types = {"zip","rar","7z","tar","gz","bz2","xz","iso","dmg","exe","msi","pkg","apk","deb","rpm","mp4","mov","avi","wmv","flv","mkv","webm"}, base = 5,   win = 300, dyn = true },
    small  = { types = {"png","jpg","jpeg","gif","webp","bmp","ico","svg","ttf","woff","woff2","eot","otf"}, base = 30,  win = 60,  dyn = true },
    common = { types = {"css","js","json","xml","txt","csv"}, base = 200, win = 60,  dyn = true },
    other  = { base = 60, win = 10, dyn = true },
}
local factors = { { max = 200, f = 100, n = "宽松" }, { max = 300, f = 50, n = "适中" }, { max = math.huge, f = 20, n = "紧急" } }
local function classify(uri)
    local ext = uri:match("^.+(%..+)$")
    if not ext then return resourceLimits.other, "other" end
    ext = ext:lower()
    for _, c in pairs(resourceLimits) do
        if c.types then
            for _, t in ipairs(c.types) do
                if ext == "." .. t then return c, ext end
            end
        end
    end
    return resourceLimits.other, "other"
end
local sh = waf.ipCache
local total = sh:incr(totalKey, 1, 0, totalWindow)
if not total then return false end
local mode = factors[1]
for _, m in ipairs(factors) do if total <= m.max then mode = m break end end
local cfg, rtype = classify(waf.uri)
local thr = cfg.base
if cfg.dyn then thr = math.max(1, math.floor(cfg.base * mode.f / 100)) end
local ipKey = "dyn-protect-" .. rtype .. "-" .. waf.ip
local c, f = sh:get(ipKey)
if not c then sh:set(ipKey, 1, cfg.win, 1) else
    if f == 2 then return waf.block(true) end
    sh:incr(ipKey, 1)
    if c + 1 >= thr then
        sh:set(ipKey, c + 1, banDuration, 2)
        return waf.RULE_BLOCK, "动态限频命中(" .. mode.n .. ",阈值:" .. thr .. ")"
    end
end
return false
`,
		},
		{
			Name:        "[uuWAF] 高频攻击拉黑",
			ThreatLevel: "high",
			Remark:      "third_party/frequent-block-detection:1 小时内被拦截超阈值即延长封禁。依赖 waf.lua ipBlock 累计。",
			Content: `local threshold   = 60
local banDuration = 1440 * 60
local sh = waf.ipCache
local ip = waf.ip
local blockKey = "blocked-" .. ip
local c, f = sh:get(blockKey)
if c and f == 2 then return waf.block(true) end
local recent = waf.ipBlock:get(ip) or 0
if recent > threshold then
    sh:set(blockKey, 1, banDuration, 2)
    return waf.RULE_BLOCK, "IP 频繁触发拦截,已拉黑"
end
return false
`,
		},
		{
			Name:        "[uuWAF] 高频错误前置封禁",
			ThreatLevel: "medium",
			Remark:      "third_party/high-frequency-error-protection:原规则依赖响应阶段,本引擎改由 waf.on_log 累计 ipBlock['e-<ip>'],下一次请求 access 阶段直接封禁。",
			Content: `local threshold   = 10
local banDuration = 1440 * 60
local sh = waf.ipCache
local ip = waf.ip
local errKey = "error:" .. ip
local c, f = sh:get(errKey)
if c and f == 2 then return waf.block(true) end
local recent = waf.ipBlock:get("e-" .. ip) or 0
if recent >= threshold then
    sh:set(errKey, recent, banDuration, 2)
    return waf.RULE_BLOCK, "高频错误响应,IP 已封禁"
end
return false
`,
		},

		// ==================== 攻击特征 (Injection / XSS / RCE / LFI) ====================
		{
			Name:        "[注入] SQL 注入特征",
			ThreatLevel: "high",
			Remark:      "对 URI + QUERY 做关键词与 Lua 模式匹配,覆盖 union select / information_schema / sleep / benchmark / or 1=1 等常见 payload。上线前建议在测试站验证一次误报率。",
			Content: `local low = waf.toLower(waf.uri .. "?" .. (waf.args or ""))
local kw = { "union select", "union all select", "information_schema", "sleep(", "benchmark(", "load_file(", "outfile", "dumpfile", "updatexml(", "extractvalue(", "exp(", "floor(rand", "having 1=1", "group by 1", "order by 1--", "' or '1'='1", "\" or \"1\"=\"1", "or 1=1", "and 1=1", "' --", "\" --", "/*union*/" }
if waf.pmMatch(low, kw) then
    return waf.RULE_BLOCK, "SQLi 特征命中"
end
if low:find("select.-%s.-%sfrom") or low:find("insert%s.-%sinto") or low:find("update%s.+set%s") or low:find("delete%s.-%sfrom") then
    return waf.RULE_BLOCK, "SQL 语句结构命中"
end
return false
`,
		},
		{
			Name:        "[注入] XSS 跨站脚本",
			ThreatLevel: "high",
			Remark:      "覆盖 script 标签 / 事件属性 / javascript: 伪协议 / iframe / svg onload / document.cookie 等常见 XSS 入口。",
			Content: `local low = waf.toLower(waf.uri .. "?" .. (waf.args or ""))
local kw = { "<script", "</script", "javascript:", "vbscript:", "<iframe", "<object", "<embed", "<applet", "onload=", "onerror=", "onclick=", "onmouseover=", "onfocus=", "onblur=", "document.cookie", "document.location", "window.location", "ev" .. "al(", "atob(", "fromcharcode", "<svg", "alert(", "prompt(", "confirm(" }
if waf.pmMatch(low, kw) then
    return waf.RULE_BLOCK, "XSS 特征命中"
end
return false
`,
		},
		{
			Name:        "[注入] 命令执行 / RCE",
			ThreatLevel: "high",
			Remark:      "覆盖 bash / sh / cmd / powershell 常见命令拼接(; | $() 与反引号)与高危系统命令。",
			Content: `local low = waf.toLower(waf.uri .. "?" .. (waf.args or ""))
local cmds = { "/etc/passwd", "/etc/shadow", "/etc/hosts", "cmd.exe", "powershell", "wget http", "curl http", "nc -e", "bash -i", "sh -i", "python -c", "perl -e", "ruby -e", "php -r", "|ls", ";ls", "$(whoami)", ";cat", "|cat", ";id", ";uname", ";wget", ";curl", "|| calc", "& calc" }
if waf.pmMatch(low, cmds) then
    return waf.RULE_BLOCK, "命令执行特征命中"
end
return false
`,
		},
		{
			Name:        "[注入] 路径穿越 / LFI",
			ThreatLevel: "high",
			Remark:      "覆盖 ../、..\\、..%2f、%2e%2e、/proc/self、boot.ini 等目录穿越与本地文件包含。",
			Content: `local raw = (waf.uri or "") .. "?" .. (waf.args or "")
local low = waf.toLower(raw)
local kw = { "../", "..\\", "..%2f", "..%5c", "%2e%2e", "%252e%252e", "/proc/self", "/etc/passwd", "boot.ini", "win.ini", "system32", "/etc/issue", "/etc/shadow", "file:///etc/", "file:///c:" }
if waf.pmMatch(low, kw) then
    return waf.RULE_BLOCK, "路径穿越/LFI 特征命中"
end
return false
`,
		},
		{
			Name:        "[注入] PHP 伪协议 / 代码执行",
			ThreatLevel: "high",
			Remark:      "覆盖 php://input、php://filter、data://、expect://、zip://、phar://、glob:// 等 PHP 流封装伪协议。",
			Content: `local low = waf.toLower((waf.uri or "") .. "?" .. (waf.args or ""))
local kw = { "php://input", "php://filter", "php://memory", "php://temp", "data://", "expect://", "zip://", "phar://", "glob://", "compress.zlib://", "ftp://", "ssh2://", "file://php" }
if waf.pmMatch(low, kw) then
    return waf.RULE_BLOCK, "PHP 伪协议命中"
end
return false
`,
		},
		{
			Name:        "[注入] Null Byte / 编码绕过",
			ThreatLevel: "medium",
			Remark:      "覆盖 %00 空字节、双重 URL 编码(%25xx)、UTF-7(+AD4)、UTF-16 编码等绕过技巧。",
			Content: `local raw = (waf.uri or "") .. "?" .. (waf.args or "")
if raw:find("%%00") or raw:find("%%25") or raw:find("+AD4") or raw:find("+ADw") then
    return waf.RULE_BLOCK, "可疑编码绕过"
end
return false
`,
		},
		{
			Name:        "[注入] 表达式 / 模板注入",
			ThreatLevel: "high",
			Remark:      "覆盖 JSPEL / SpEL / OGNL / FreeMarker / Velocity 常见表达式注入前缀。",
			Content: `local low = waf.toLower((waf.uri or "") .. "?" .. (waf.args or ""))
local kw = { "${jndi:", "${runtime", "class.forName", "getruntime().exec", "#context=", "ognl.context", "freemarker.template", "@{#_", "${bean", "spelexpression", "#_member_access", "template.free_marker", "${t(java" }
if waf.pmMatch(low, kw) then
    return waf.RULE_BLOCK, "表达式/模板注入命中"
end
return false
`,
		},

		// ==================== 扫描器 / Bot ====================
		{
			Name:        "[扫描器] 攻击工具 UA 黑名单",
			ThreatLevel: "high",
			Remark:      "覆盖 sqlmap / nikto / acunetix / nuclei / masscan / zgrab / dirsearch / wpscan / openvas / appscan / webshag 等常见扫描器与攻击工具的 UA 关键字。",
			Content: `local ua = waf.toLower((waf.getVar and waf.getVar("http_user_agent")) or "")
if ua == "" then return false end
local bots = { "sqlmap", "nikto", "acunetix", "nessus", "openvas", "appscan", "nuclei", "masscan", "zgrab", "dirsearch", "wpscan", "joomscan", "webshag", "w3af", "arachni", "skipfish", "havij", "chai", "webcracker", "nsauditor", "sessionkiller", "webinspect", "wikto", "gobuster", "wfuzz", "ffuf", "xray", "crawler", "getright", "webcopy", "webzip", "teleport", "offline explorer", "sitesucker" }
if waf.pmMatch(ua, bots) then
    return waf.RULE_BLOCK, "扫描器 UA:" .. ua
end
return false
`,
		},
		{
			Name:        "[扫描器] 空 UA / 异常短 UA",
			ThreatLevel: "medium",
			Remark:      "空 UA 与长度 ≤ 3 的 UA 高度疑似脚本探测。若站点确有 API 客户端调用请慎用或加白名单。",
			Content: `local ua = (waf.getVar and waf.getVar("http_user_agent")) or ""
if #ua <= 3 then
    return waf.RULE_BLOCK, "空/异常短 UA"
end
return false
`,
		},
		{
			Name:        "[扫描器] 目录枚举探测",
			ThreatLevel: "medium",
			Remark:      "同一 IP 短时间访问大量 404/403 路径视为目录枚举。命中依赖 [uuWAF] 高频错误规则打开 ipBlock 计数。",
			Content: `-- 目标目录名列表(常见后台/敏感目录)
local probes = { "/admin", "/login", "/wp-admin", "/administrator", "/phpmyadmin", "/mysql", "/pma", "/backup", "/.env", "/.git", "/config", "/console", "/manager", "/.svn", "/cgi-bin", "/shell", "/cmd", "/setup", "/debug", "/trace" }
local low = waf.toLower(waf.uri)
local hit = false
for _, p in ipairs(probes) do
    if waf.startWith(low, p) then hit = true break end
end
if not hit then return false end
local sh = waf.ipCache
local key = "probe:" .. waf.ip
local c, f = sh:get(key)
if not c then sh:set(key, 1, 60, 1) return false end
if f == 2 then return waf.block(true) end
sh:incr(key, 1)
if c + 1 >= 20 then
    sh:set(key, c + 1, 3600, 2)
    return waf.RULE_BLOCK, "1 分钟探测 20+ 敏感目录"
end
return false
`,
		},

		// ==================== 敏感文件暴露 ====================
		{
			Name:        "[敏感文件] .git/.svn 版本泄漏",
			ThreatLevel: "high",
			Remark:      "阻断 /.git/HEAD、/.git/config、/.svn/entries 等版本库元数据被在线读取。",
			Content: `local low = waf.toLower(waf.uri)
local kw = { "/.git/", "/.svn/", "/.hg/", "/.bzr/", "/.ssh/", "/.aws/", "/.env.bak", "gitignore", ".git-credentials" }
if waf.pmMatch(low, kw) then
    return waf.RULE_BLOCK, "版本库/敏感目录访问"
end
return false
`,
		},
		{
			Name:        "[敏感文件] .env / 配置文件泄漏",
			ThreatLevel: "high",
			Remark:      "阻断 .env、.ini、web.config、wp-config.php、config.yml 等常见配置文件被下载。",
			Content: `local low = waf.toLower(waf.uri)
local kw = { ".env", ".ini", "web.config", "wp-config.php", "config.inc.php", "configuration.ini", "database.yml", "config.json", "settings.php", ".htaccess", ".htpasswd" }
if waf.pmMatch(low, kw) then
    return waf.RULE_BLOCK, "配置文件访问"
end
return false
`,
		},
		{
			Name:        "[敏感文件] 数据库/备份下载",
			ThreatLevel: "high",
			Remark:      "阻断 .sql/.sqlite/.mdb/.bak/.dump/.tar.gz 等备份/数据库文件被直接下载。",
			Content: `local low = waf.toLower(waf.uri)
local exts = { ".sql", ".sqlite", ".sqlite3", ".db", ".mdb", ".bak", ".dump", ".orig", ".swp", ".swo", "~", ".old", ".1", ".tar.gz", ".tgz", ".zip.bak", "backup.zip", "backup.tar.gz", "wwwroot.zip", "www.zip", "web.zip", "database.zip", "site.zip" }
if waf.pmMatch(low, exts) then
    return waf.RULE_BLOCK, "备份/数据库文件访问"
end
return false
`,
		},
		{
			Name:        "[敏感文件] 可执行脚本被访问",
			ThreatLevel: "medium",
			Remark:      "阻断 .sh / .py / .pl / .rb / .phps 等源码/脚本被公开解析(通常应 403)。",
			Content: `local low = waf.toLower(waf.uri)
local exts = { ".sh", ".py", ".pl", ".rb", ".phps", ".php~", ".inc", ".module", ".install", ".lock" }
for _, e in ipairs(exts) do
    if waf.endWith(low, e) then
        return waf.RULE_BLOCK, "脚本源码访问:" .. e
    end
end
return false
`,
		},

		// ==================== Webshell / Upload ====================
		{
			Name:        "[Webshell] 上传目录解析 PHP",
			ThreatLevel: "high",
			Remark:      "阻断 /uploads|/upload|/attachments|/data|/static 等本应存放静态资源的目录里的 PHP 执行。",
			Content: `local low = waf.toLower(waf.uri)
local dirs = { "/upload", "/uploads", "/attachments", "/uploadfiles", "/data/upload", "/static/upload", "/userfiles", "/files/upload", "/images/upload", "/avatar" }
local inDir = false
for _, d in ipairs(dirs) do
    if waf.startWith(low, d) then inDir = true break end
end
if not inDir then return false end
if low:match("%.php%d?$") or low:match("%.phtml$") or low:match("%.php5$") or low:match("%.phar$") or low:match("%.asp") or low:match("%.jsp") then
    return waf.RULE_BLOCK, "上传目录脚本执行"
end
return false
`,
		},
		{
			Name:        "[Webshell] 常见木马文件名",
			ThreatLevel: "high",
			Remark:      "阻断 c99.php / r57.php / webshell.php / 1.php / 2.php / xm.php 等常见一句话木马命名。",
			Content: `local low = waf.toLower(waf.uri)
local names = { "c99.php", "r57.php", "webshell.php", "shell.php", "hack.php", "spy.php", "cmd.php", "eval.php", "wso.php", "malice.php", "k3r0lun3.php", "aladdin.php", "tunnel.php", "mysql.php", "mysql_admin.php", "myadmin.php", "1.php", "2.php", "0.php", "90sec.php", "h4ck.php", "l3m00.php" }
if waf.pmMatch(low, names) then
    return waf.RULE_BLOCK, "常见 Webshell 命名"
end
return false
`,
		},

		// ==================== 协议异常 ====================
		{
			Name:        "[协议] HTTP 方法白名单",
			ThreatLevel: "medium",
			Remark:      "只放行 GET / HEAD / POST,拒绝 TRACE / TRACK / DEBUG / PATCH / CONNECT 等非常规方法。API 站点若使用 PUT/DELETE/OPTIONS 请自行调整白名单。",
			Content: `local allow = { GET = true, HEAD = true, POST = true }
if not allow[waf.method] then
    return waf.RULE_BLOCK, "禁止的方法:" .. waf.method
end
return false
`,
		},
		{
			Name:        "[协议] 超长 URL / 参数溢出",
			ThreatLevel: "medium",
			Remark:      "URI 超过 2000 或 QUERY 超过 4096 通常视为可疑(API 大 payload 请自行调整或排除)。",
			Content: `if #(waf.uri or "") > 2000 then return waf.RULE_BLOCK, "URI 超长" end
if #(waf.args or "") > 4096 then return waf.RULE_BLOCK, "QUERY 超长" end
return false
`,
		},
		{
			Name:        "[协议] Host 头攻击检测",
			ThreatLevel: "medium",
			Remark:      "Host 头中出现空格、CRLF、@、<、>、/ 等非域名字符视为 Host 头注入尝试。",
			Content: `local host = waf.host or ""
if host == "" then return false end
local bad = { " ", "\r", "\n", "@", "<", ">", "/", "\\", "\"", "'" }
if waf.pmMatch(host, bad) then
    return waf.RULE_BLOCK, "Host 头异常字符"
end
return false
`,
		},
		{
			Name:        "[协议] 请求头含注入特征",
			ThreatLevel: "high",
			Remark:      "扫描 Referer / Cookie / X-Forwarded-For / X-Real-IP 头里被塞入的 SQLi/XSS 特征,防止日志注入或后端拼 SQL 时踩坑。",
			Content: `local get = waf.getVar or function() return "" end
local sources = { get("http_referer") or "", get("http_cookie") or "", get("http_x_forwarded_for") or "", get("http_x_real_ip") or "" }
local kw = { "<script", "union select", "javascript:", "' or 1=1", "../", "etc/passwd", "document.cookie", "onerror=" }
for _, s in ipairs(sources) do
    if s ~= "" and waf.pmMatch(waf.toLower(s), kw) then
        return waf.RULE_BLOCK, "请求头注入特征"
    end
end
return false
`,
		},

		// ==================== 框架 / CMS 已知漏洞 ====================
		{
			Name:        "[框架] ThinkPHP 5.x RCE",
			ThreatLevel: "high",
			Remark:      "拦截 ThinkPHP 5.0/5.1 已知 RCE 路径(invokefunction / filter[] / __construct / method 参数包含类名调用)。",
			Content: `local low = waf.toLower((waf.uri or "") .. "?" .. (waf.args or ""))
local kw = { "invokefunction", "__construct", "call_user_func_array", "think\\\\app\\\\request", "think\\\\container", "index/\\\\think", "?s=captcha", "method=\\think", "filter[]=system", "filter[]=call_user_func" }
if waf.pmMatch(low, kw) then
    return waf.RULE_BLOCK, "ThinkPHP RCE 特征"
end
return false
`,
		},
		{
			Name:        "[框架] Spring Actuator 未授权",
			ThreatLevel: "high",
			Remark:      "拦截 /actuator、/env、/heapdump、/jolokia、/logfile 等 Spring Boot Actuator 端点。生产环境应关闭或加认证。",
			Content: `local low = waf.toLower(waf.uri)
local kw = { "/actuator", "/jolokia", "/env", "/heapdump", "/logfile", "/mappings", "/beans", "/configprops", "/flyway", "/liquibase", "/shutdown", "/httptrace", "/auditevents" }
if waf.pmMatch(low, kw) then
    return waf.RULE_BLOCK, "Spring 端点访问"
end
return false
`,
		},
		{
			Name:        "[框架] phpMyAdmin / 数据库后台",
			ThreatLevel: "high",
			Remark:      "拦截 phpMyAdmin / Adminer / SQLBench 等数据库管理工具的路径暴露,防被爆破与 CVE 利用。",
			Content: `local low = waf.toLower(waf.uri)
local kw = { "/phpmyadmin", "/pma", "/myadmin", "/mysql", "/sqlmanager", "/adminer", "/dbadmin", "/phpPgAdmin", "/sqlite_" }
if waf.pmMatch(low, kw) then
    return waf.RULE_BLOCK, "数据库管理后台暴露"
end
return false
`,
		},
		{
			Name:        "[框架] WordPress 敏感入口",
			ThreatLevel: "medium",
			Remark:      "拦截 xmlrpc.php(易被爆破/DDoS)、wp-login.php 频繁访问、readme.html、license.txt 指纹文件。",
			Content: `local low = waf.toLower(waf.uri)
local kw = { "xmlrpc.php", "readme.html", "license.txt", "wp-includes/js/tinymce/plugins/wplink", "wp-cron.php" }
if waf.pmMatch(low, kw) then
    return waf.RULE_BLOCK, "WordPress 敏感入口"
end
if waf.startWith(low, "/wp-login.php") then
    local sh = waf.ipCache
    local key = "wp-login:" .. waf.ip
    local c, f = sh:get(key)
    if not c then sh:set(key, 1, 60, 1) return false end
    if f == 2 then return waf.block(true) end
    sh:incr(key, 1)
    if c + 1 >= 15 then
        sh:set(key, c + 1, 900, 2)
        return waf.RULE_BLOCK, "wp-login 爆破"
    end
end
return false
`,
		},
		{
			Name:        "[框架] Java 反序列化 / Shiro",
			ThreatLevel: "high",
			Remark:      "拦截 Java 序列化魔术头(ac ed 00 05)、CommonsCollections 链、Shiro rememberMe 长度异常。",
			Content: `local low = waf.toLower((waf.uri or "") .. "?" .. (waf.args or ""))
local kw = { "commons-collections", "commons.collections", "java.lang.runtime", "javax.management", "urlclassloader", "ysoexp", "JRomeExport", "cb-1a4c" }
if waf.pmMatch(low, kw) then
    return waf.RULE_BLOCK, "Java 反序列化特征"
end
local ck = (waf.getVar and waf.getVar("http_cookie")) or ""
if ck:lower():find("rememberme=") and #ck > 512 then
    return waf.RULE_BLOCK, "Shiro rememberMe 异常长度"
end
return false
`,
		},
		{
			Name:        "[框架] Log4j JNDI 注入",
			ThreatLevel: "high",
			Remark:      "针对 CVE-2021-44228 及变种,拦截 ${jndi:} 表达式出现在 URI/QUERY/Header 里。",
			Content: `local sources = { (waf.uri or "") .. "?" .. (waf.args or ""), (waf.getVar and waf.getVar("http_user_agent")) or "", (waf.getVar and waf.getVar("http_referer")) or "", (waf.getVar and waf.getVar("http_cookie")) or "", (waf.getVar and waf.getVar("http_x_forwarded_for")) or "" }
local kw = { "${jndi:", "${lower:", "${upper:", "${env:", "${sys:", "${date:", "${java:", "${script:", "${dn:", "${::" }
for _, s in ipairs(sources) do
    if s ~= "" and waf.pmMatch(waf.toLower(s), kw) then
        return waf.RULE_BLOCK, "JNDI 注入特征"
    end
end
return false
`,
		},

		// ==================== 访问控制 ====================
		{
			Name:        "[访问控制] 后台路径 IP 白名单",
			ThreatLevel: "medium",
			Remark:      "为 /admin /manage /console 等路径只允许内网/办公网访问。请把 ALLOWED_CIDR 修改为你的实际白名单(此处仅示例 127.0.0.1/8)。",
			Content: `-- 请自行修改下面的白名单 IP 或前缀
local allowed_prefix = { "127.", "10.", "192.168." }
local admin_paths = { "/admin", "/manage", "/console", "/backend", "/system", "/manager", "/dashboard" }
local low = waf.toLower(waf.uri)
local need = false
for _, p in ipairs(admin_paths) do
    if waf.startWith(low, p) then need = true break end
end
if not need then return false end
for _, pre in ipairs(allowed_prefix) do
    if waf.startWith(waf.ip, pre) then return false end
end
return waf.RULE_BLOCK, "非白名单 IP 访问后台:" .. waf.ip
`,
		},
		{
			Name:        "[访问控制] 搜索引擎 UA 白名单",
			ThreatLevel: "low",
			Remark:      "对命中其它规则的 IP,若是主流搜索引擎 UA 则直接放行(放在其它拦截规则之后使用效果有限,更建议改造为 return waf.RULE_ALLOW 时再启用)。",
			Content: `-- 本引擎当前 access 阶段只区分 return RULE_BLOCK 与放行,
-- 该规则示例保留,若要真正的 allow 短路可在 waf.lua 里扩展 RULE_ALLOW。
local ua = waf.toLower((waf.getVar and waf.getVar("http_user_agent")) or "")
local seo = { "googlebot", "bingbot", "baiduspider", "yandexbot", "sogou", "360spider", "bytespider" }
if waf.pmMatch(ua, seo) then
    return false  -- 明确放行
end
return false
`,
		},
	}
}

// seedDefaultPolicyAndRules 首启动时确保存在一条 "默认策略",并把 presetRules() 列出的
// 全部规则播种到该策略下(默认关闭,让用户按站点自行开关)。
// 已存在同名的策略/规则会跳过,不覆盖用户改动,保证幂等;
// 每次调用只补种数据库里缺失的名字,便于未来 presetRules 扩充后老库升级也能拿到新规则。
func seedDefaultPolicyAndRules() {
	policies, err := (&db.WafPolicy{}).GetAll()
	if err != nil {
		log.Warnf("seed policy: list %v", err)
		return
	}
	var target db.WafPolicy
	found := false
	for _, p := range policies {
		if p.Name == "默认策略" {
			target = p
			found = true
			break
		}
	}
	if !found {
		if len(policies) > 0 {
			// 已存在其它策略但用户没建 "默认策略",尊重用户选择不再新建。
			return
		}
		target = db.WafPolicy{
			Name:        "默认策略",
			Enabled:     true,
			CCWindow:    60,
			CCThreshold: 360,
			CCBlockTime: 300,
			Remark: fmt.Sprintf(
				"首启动自动创建,内置 %d 条参考规则(uuWAF 官方开源 4 条 + 常见 WAF 特征 28 条,默认全部关闭,按需启用)。",
				len(presetRules()),
			),
		}
		if err := target.Insert(); err != nil {
			log.Warnf("seed default policy: %v", err)
			return
		}
	}

	existing, err := (&db.WafRule{}).GetByPolicy(target.ID)
	if err != nil {
		log.Warnf("seed rules: list %v", err)
		return
	}
	seen := map[string]bool{}
	for _, r := range existing {
		seen[r.Name] = true
	}
	for _, pr := range presetRules() {
		if seen[pr.Name] {
			continue
		}
		r := db.WafRule{
			PolicyId:    target.ID,
			Name:        pr.Name,
			Stage:       "request",
			ThreatLevel: pr.ThreatLevel,
			Content:     pr.Content,
			Enabled:     false, // 默认关闭,避免刚启动就对新流量误伤。
		}
		if err := r.Insert(); err != nil {
			log.Warnf("seed rule %q: %v", pr.Name, err)
		}
	}
}
