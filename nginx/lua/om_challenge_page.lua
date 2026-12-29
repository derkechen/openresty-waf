-- nginx/lua/om_challenge_page.lua —— 人机验证挑战页的反代 + HTML 改写层。
--
-- 为什么这是一个 require 出来的模块,而 content_by_lua_file 指向的 challenge_page.lua
-- 只是两行 shim:*_by_lua_file 的 chunk 每个请求都会重新执行,写在那里面的 local 缓存
-- 每请求归零,「worker 本地 TTL 缓存」就不成立。模块级 local 才是 worker 级持久态。
--
-- 职责边界(见 docs/anubis-human-verification.md §6.6):
--   * 只做表现层改写,不做任何授权判定 —— 判定权始终在 Anubis 的 check 端点;
--   * 任何一步失败都退回「原样输出 Anubis 的响应」,宁可不定制,也不能把站点白屏;
--   * 绝不删除 Anubis 原始 <head> 里的任何节点:挑战数据 templ.JSONScript
--     (anubis_challenge / anubis_version / anubis_base_prefix / anubis_public_url)
--     与 proofofwork.templ 里的 <script id="anubis-main" src=".../js/main.mjs"> 是 PoW
--     能跑完的唯一前提(bench.mjs 属于 /~benchmark 调试页,不在这条链路上)。
--
-- 同理,<h1 id="title"> 是 JS 的所有物:main.ts 会 g("title") 后反复 innerHTML= 改写它,
-- 所以本模块的 title 字段只替换 <head> 里的 <title>(浏览器标签页),不动那个可见大标题。
--
-- 一个必须处理好的闭环:Anubis 的 JS 用 window.location.href 当解题后的回跳目标,
-- 而那个 URL 是我们自己的 /.om-challenge/?redir=<原 URL>。若不处理,解完跳回来会再
-- 次渲染一张新挑战页(RenderIndex 每次都签发新 challenge,不看 pass Cookie)→ 死循环。
-- 因此这里在渲染前先对 redir 打一次 check:已通过就直接 302 回原 URL。
-- 用 check 而不是自己去解析 pass JWT —— 判定权仍归 Anubis,规则改了这里自动跟随。

local _M = {}

local PAGE_DIR      = "/opt/om/data/human/pages/"
local CHECK_URI     = "/__anubis_check"
local PAGE_UPSTREAM = "/__anubis_page"
local NATIVE_URI    = "/.within.website/"
local SELF_PREFIX   = "/.om-challenge/"
local MAX_HTML      = 512 * 1024
local MAX_INFLATED  = 1024 * 1024

-- ============================================================================
-- worker 级状态(hold on:模块只加载一次,这些就是跨请求存活的东西)
-- ============================================================================

local idx_cache = nil          -- { data = <table|nil>, at = <number> }
local page_cache = {}          -- { [file] = <string|false> },随 index 换代整体丢弃
local cache_ttl = 1            -- 秒;0 = 每请求读盘(仅供排障)
local warned = {}              -- 同类告警每 worker 只打一次,避免刷爆 error.log

local function warn_once(tag, msg)
    if warned[tag] then return end
    warned[tag] = true
    ngx.log(ngx.WARN, "[challenge_page] ", tag, ": ", msg)
end

-- ============================================================================
-- 挑战入口自身的按 IP 限流(I-21)
--
-- 为什么需要:这个 location 刻意不 include waf_access.conf —— 包上的话,挑战页自己
-- 会再触发一次人机验证而死循环。代价是它连带绕开了抗 CC / IP 黑名单 / 地域 / URL 特征
-- 所有规则。现网实测:同一源 IP 对 /index.html 发 60 次/60s 会产生 1254 条 CC 事件,
-- 而对 /.om-challenge/ 发 14448 次/60.2s(≈240 次/秒)事件表里 **0 条** —— 而它恰好是
-- enforce 下唯一不需任何凭据就能访问、且每发都要让 Anubis 签一个新 nonce 的公开入口。
--
-- 三个细节都是上面改进项里写死的:只统计「确实会签发一张挑战」的入口请求(不统计
-- /.om-challenge/ 下的子路径,否则一张页会自己把自己打死);超限回 **429 + Retry-After**
-- 而不是走 waf.block() —— block 会 silent_close,对真浏览器完全不可读且把正常用户永久
-- 锁在门外,而 429 是「稍后再试」,浏览器会自己重试。
--
-- 阈值取 30 次/10 秒(≈ sustained 3 次/秒):正常用户一次进站只拉 1~2 张挑战页(解完就
-- 拿 pass),同时间开十几个标签页也远碰不到这个量;而实测未限流时单 IP 能到 240 次/秒。
-- 依据与流程见 test/anubis-improvement.md 的 I-21(方案 B);首次上线建议先在日志里
-- 看 24 小时的命中分布再调这里,而不是直接改成紧阈值。
-- 注意这里是**先读后加**而非原子 swap,瞬时有小幅超额 —— 在 30x 余量下无关紧要,
-- 换来的是「只拦截不拖慢」:未超阈路径上多一次 dict:get,WAF 主链路零开销。
-- ============================================================================

local RL_DICT   = "challenge_rl"
local RL_WINDOW = 10      -- 秒
local RL_MAX    = 30      -- 窗口内最多签发多少张挑战

local function rl_dict()
    local d = ngx.shared[RL_DICT]
    if not d then
        -- 字典没声明(自定义 nginx.conf 的分支)时必须是「不限流」而不是「报错」。
        warn_once("rl", "shared dict " .. RL_DICT .. " missing, rate limit disabled")
    end
    return d
end

-- 只把「入口本身」算作一次签发。写成接受 uri 参数的纯函数,是为了让拦截与计数共用
-- 同一个谓词、且能离线断言(它读的是 ngx.var.uri,不传进来的话就只能靠端到端一条腿)。
-- 两者一旦不同步就会得到「拦了自己不数的那类请求」;而把子路径也算进来,
-- 一张页自己就能把自己打死。
local function is_challenge_entry(uri)
    local u = uri or ""
    return u == SELF_PREFIX or u == SELF_PREFIX:sub(1, #SELF_PREFIX - 1)
end

-- 只读检查。返回 blocked, retry_after(秒), 当前计数。
local function rl_check(d, ip)
    local n = d:get("c-" .. ip)
    if not n or n < RL_MAX then return false end
    -- 计数键的 TTL 只能设不能读(shared dict 没有 ttl 访问器),所以窗口终点单独存一份。
    -- 它被淘汰了就退回整窗,宁可多等 10s 也不要给个 0 让客户端立刻重试。
    local exp = d:get("x-" .. ip)
    if not exp then return true, RL_WINDOW, n end
    local ra = math.ceil(exp - ngx.now())
    return true, (ra > 0 and ra or 1), n
end

-- 确实要签发一张挑战时才 +1(拦下来的请求不计数,否则封禁会自我延续)。
local function rl_record(d, ip)
    local n, err = d:incr("c-" .. ip, 1, 0, RL_WINDOW)
    if n == 1 and not err then
        d:set("x-" .. ip, ngx.now() + RL_WINDOW, RL_WINDOW + 1)
    end
end

-- 事件写回 waf 的同一条通道(schema 由 waf.lua 单点维护)。但挑战 location 没跑过
-- waf.run(),ctx 里的 ip/uri/host/method 还是**上一个请求**的,而且单请求一次写闸门
-- 会停在上次的 true。所以必须先把这四个字段换成本请求的并打开闸门,否则事件要么
-- 记到别人头上,要么整条被吞。
local function rl_event(count, retry_after)
    local ok, waf_mod = pcall(require, "waf")
    if not ok or not waf_mod or not waf_mod.ctx then return end
    local c = waf_mod.ctx
    c.ip = ngx.var.remote_addr or ""
    c.host = ngx.var.host or ""
    c.uri = ngx.var.uri or ""
    c.method = ngx.var.request_method or ""
    c._current_source = "challenge-rl"
    c._event_written = false
    pcall(function()
        waf_mod.log_event("rate_limit#" .. tostring(count) .. "#ra" .. tostring(retry_after), "challenge")
    end)
end

local function rl_reject(retry_after)
    -- 不设这一行就是 200:ngx.print 不会自己改状态码,而「看起来能打开但其实是限流」
    -- 是最难从客户端分辨的一类 bug。
    ngx.status = 429
    ngx.header["Retry-After"]   = tostring(retry_after)
    ngx.header["Content-Type"]  = "text/plain; charset=utf-8"
    ngx.header["Cache-Control"] = "no-store"
    -- 给机检留一个不需要解析 body 的谓词(与改写层的 x-om-challenge: rewritten 同族)。
    ngx.header["X-Om-Challenge"] = "rate-limited"
    -- 故意不给 HTML:这发是容量保护,不该再触发一次模板拼接/gunzip —— 那正是我们要防的成本。
    return ngx.print("too many challenges, retry in " .. retry_after .. "s\n")
end

-- ============================================================================
-- gzip:改写需要明文,但 Anubis 只在 Accept-Encoding 含 gzip 时才不随机 DENY。
--
-- 门禁 G1 实测:镜像含 --with-http_gunzip_module,/usr/lib/libz.so.1 可被 ffi.load。
-- 但 nginx 的 gunzip 只在「客户端不支持 gzip」时解压(见官方文档),而真实浏览器都支持
-- gzip → 单靠 gunzip on 拿不到明文。因此这里两条腿一起走:
--   客户端不支持 gzip → nginx gunzip 已解压,直接用;
--   客户端支持 gzip   → 响应仍是 gzip 流,用 zlib inflate 自己解。
-- zlib 不可用或解压失败时退回原样输出(连 Content-Encoding 一起透传),页面仍可用。
-- ============================================================================

local zlib, zlib_ver
local zlib_tried = false

local ZLIB_CANDIDATES = {
    "/usr/lib/libz.so.1",
    "/lib/libz.so.1",
    "/usr/lib/x86_64-linux-gnu/libz.so.1",
    "/usr/lib/aarch64-linux-gnu/libz.so.1",
    "/opt/homebrew/lib/libz.1.dylib",
    "z",
}

local function load_zlib()
    if zlib_tried then return zlib end
    zlib_tried = true
    local ok, ffi = pcall(require, "ffi")
    if not ok then return nil end
    for _, name in ipairs(ZLIB_CANDIDATES) do
        local lok, lib = pcall(ffi.load, name)
        if lok then
            local cok = pcall(ffi.cdef, [[
typedef struct {
    const char *next_in;
    unsigned int avail_in;
    unsigned long total_in;
    char *next_out;
    unsigned int avail_out;
    unsigned long total_out;
    const char *msg;
    void *state;
    void *zalloc;
    void *zfree;
    void *opaque;
    int data_type;
    unsigned long adler;
    unsigned long reserved;
} om_z_stream;
const char *zlibVersion(void);
int inflateInit2_(om_z_stream *strm, int windowBits, const char *version, int stream_size);
int inflate(om_z_stream *strm, int flush);
int inflateEnd(om_z_stream *strm);
]])
            if cok then
                local vok, v = pcall(function() return ffi.string(lib.zlibVersion()) end)
                if vok and v then
                    zlib, zlib_ver = lib, v
                    return lib
                end
            end
        end
    end
    return nil
end

local function is_gzip(s)
    return s and #s >= 2 and s:byte(1) == 0x1f and s:byte(2) == 0x8b
end

local CHUNK = 64 * 1024

-- gunzip:windowBits = 15+16 让 zlib 自己识别并剥掉 gzip 头。
local function gunzip(data)
    local lib = load_zlib()
    if not lib then return nil, "zlib unavailable" end
    local ffi = require("ffi")
    local s = ffi.new("om_z_stream")
    local rv = lib.inflateInit2_(s, 15 + 16, zlib_ver, ffi.sizeof("om_z_stream"))
    if rv ~= 0 then return nil, "inflateInit2_=" .. tostring(rv) end

    local out = ffi.new("char[?]", CHUNK)
    local parts = {}
    local total = 0
    s.next_in = data
    s.avail_in = #data

    while true do
        s.next_out = out
        s.avail_out = CHUNK
        local r = lib.inflate(s, 0) -- Z_NO_FLUSH
        local got = CHUNK - tonumber(s.avail_out)
        if got > 0 then
            parts[#parts + 1] = ffi.string(out, got)
            total = total + got
            if total > MAX_INFLATED then
                lib.inflateEnd(s)
                return nil, "inflated body too large"
            end
        end
        if r == 1 then lib.inflateEnd(s); return table.concat(parts) end -- Z_STREAM_END
        if r ~= 0 then
            lib.inflateEnd(s)
            return nil, "inflate=" .. tostring(r)
        end
        if tonumber(s.avail_in) == 0 then
            lib.inflateEnd(s)
            return nil, "truncated gzip stream"
        end
    end
end

-- ============================================================================
-- 磁盘页与索引读取(TTL 缓存)
-- ============================================================================

local function load_index()
    local now = ngx.now()
    if cache_ttl > 0 and idx_cache and (now - idx_cache.at) < cache_ttl then
        return idx_cache.data
    end
    local data
    local chunk, cerr = loadfile(PAGE_DIR .. "index.lua")
    if chunk then
        local ok, res = pcall(chunk)
        if ok and type(res) == "table" then data = res end
    end
    idx_cache = { data = data, at = now }
    -- 换代即丢弃页缓存:页面内容的生效上界因此恰好等于 ttl,不会更久。
    page_cache = {}
    if data and data.ttl then cache_ttl = tonumber(data.ttl) or 1 end
    if not data then warn_once("index", "cannot load index.lua: " .. tostring(cerr)) end
    return data
end

-- read_page 的 name 只来自 index.lua 里同步器自己写下的 file 字段(形如 site-7.html),
-- 但 index.lua 在 page_sync=disk 时可被用户编辑,所以这里仍然拒绝任何路径分隔符。
local function read_page(name)
    local cached = page_cache[name]
    if cached ~= nil then return cached or nil end
    if not name or name:find("/", 1, true) or name:find("\\", 1, true)
        or name:find("..", 1, true) or name:sub(1, 1) == "." then
        page_cache[name] = false
        return nil
    end
    local f = io.open(PAGE_DIR .. name, "rb")
    if not f then
        page_cache[name] = false
        return nil
    end
    local data = f:read(MAX_HTML + 1)
    f:close()
    if not data or #data > MAX_HTML then
        warn_once("page", "page too large or unreadable: " .. name)
        page_cache[name] = false
        return nil
    end
    page_cache[name] = data
    return data
end

-- ============================================================================
-- URL 安全
-- ============================================================================

local function host_of(url)
    local authority = url:match("^[a-zA-Z][a-zA-Z0-9+.-]*://([^/%?#]*)")
    if not authority then return nil end
    if authority:find("@", 1, true) then authority = authority:match("@(.*)$") end
    local h = authority:match("^%[([0-9a-zA-Z:.]+)%]") or authority:match("^([^:]*)")
    return h and h:lower() or nil
end

-- same_origin:只接受本站相对路径与同源绝对 URL。
-- 顺带关闭 Anubis redir 参数本身的开放重定向面(它原先可跳外域)。
local function same_origin(url)
    if not url or url == "" then return false end
    if url:sub(1, 2) == "//" then return false end -- 协议相对 URL = 外域
    if url:sub(1, 1) == "/" then
        -- 反斜杠在部分浏览器等价于 //,一并拒绝
        return url:sub(2, 2) ~= "\\"
    end
    local h = host_of(url)
    if not h then return false end
    local mine = string.lower(ngx.var.http_host or ngx.var.host or "")
    mine = mine:match("^([^:]*)") or mine
    return h == mine
end

local function path_of(url)
    if url:sub(1, 1) == "/" then
        return url:match("^([^?#]*)") or url
    end
    local rest = url:match("^[a-zA-Z][a-zA-Z0-9+.-]*://[^/%?#]*(.*)$")
    return rest or "/"
end

-- ============================================================================
-- 输出
-- ============================================================================

-- ngx.location.capture 返回的 res.header 键是**小写**的(与 ngx.resp.get_headers()
-- 同源)。写成 "Set-Cookie" / "Location" 会静默取到 nil —— 对改写层是致命的:
--   Set-Cookie 丢 → Anubis 判定客户端无 Cookie 能力 → 挑战永不可解;
--   Location 丢   → pass-challenge 的两跳闭环断开 → 挑战死循环。
-- 而且它不报错,只是安静地什么都不做。故统一走大小写无关取值。
local function hdr(h, name)
    if not h then return nil end
    return h[name] or h[name:lower()]
end

local function forward_cookies(res)
    local sc = res and res.header and hdr(res.header, "Set-Cookie")
    if not sc then return end
    -- Anubis 在挑战页响应里下发 TestCookieName;丢了会被判定为"无 Cookie 能力"而永不可解。
    -- 包一层 pcall:响应头已经发出时给 ngx.header 赋值会抛错,而"页面还能打开"比
    -- "Cookie 一定带上"更要紧(缺了只影响这一次尝试,下一跳会重新下发)。
    local ok, err = pcall(function()
        if type(sc) == "table" then
            ngx.header["Set-Cookie"] = sc
        else
            ngx.header["Set-Cookie"] = { sc }
        end
    end)
    if not ok then warn_once("cookie", tostring(err)) end
end

local function passthrough(res)
    if not res then
        -- 连上游都没摸到:回官方页,这是唯一还能把挑战走下去的路径。
        return ngx.redirect(NATIVE_URI .. (ngx.var.args and "?" .. ngx.var.args or ""), 307)
    end
    local h = res.header or {}
    local ct = hdr(h, "Content-Type")
    if ct then ngx.header["Content-Type"] = ct end
    local vy = hdr(h, "Vary")
    if vy then ngx.header["Vary"] = vy end
    forward_cookies(res)
    ngx.header["Cache-Control"] = "no-store"
    ngx.status = tonumber(res.status) or 200
    local body = res.body
    -- 降级也必须能读。/__anubis_page 是强行带 `Accept-Encoding: gzip` 去取页的(为绕开
    -- Anubis 那个同谓词的 1/64 随机 DENY),所以 res.body 常是压缩流;而真实客户端可能
    -- 压根没声明能收 gzip。把 Content-Encoding 原样转发给它,客户端拿到的是解不开的字节流
    -- —— 不白屏但并不比白屏可用。既然本模块已带 FFI zlib,降级路径同样先解掉再摘头;
    -- 只有真解不动时,才连同 Content-Encoding 一起原样透传(那种客户端自己能解)。
    if body and body ~= "" and is_gzip(body) then
        local plain, err = gunzip(body)
        if plain then
            body = plain
            ngx.header["Content-Encoding"] = nil
        else
            warn_once("gunzip", "passthrough keeps gzip: " .. tostring(err))
            local ce = hdr(h, "Content-Encoding")
            if ce then ngx.header["Content-Encoding"] = ce end
        end
    else
        local ce = hdr(h, "Content-Encoding")
        if ce then ngx.header["Content-Encoding"] = ce end
    end
    if body and body ~= "" then ngx.print(body) end
    return ngx.exit(ngx.status)
end

local function emit_html(body, res)
    forward_cookies(res)
    ngx.header["Content-Type"] = "text/html; charset=utf-8"
    -- 挑战页绝不能被缓存:第二次拿到过期 challenge 就解不开了。
    ngx.header["Cache-Control"] = "no-store"
    ngx.header["X-Om-Challenge"] = "rewritten"
    ngx.status = 200
    return ngx.print(body)
end

-- ============================================================================
-- 改写
-- ============================================================================

local function esc_text(s)
    s = (string.gsub(s, "&", "&amp;"))
    s = (string.gsub(s, "<", "&lt;"))
    s = (string.gsub(s, ">", "&gt;"))
    return s
end

-- 从后往前插入,先前面的节点会让已算好的偏移失效。
local function splice(html, pos, text)
    return html:sub(1, pos - 1) .. text .. html:sub(pos)
end

-- rewrite_native:只插入,不删除。
local function rewrite_native(html, page)
    local low = string.lower(html)
    local head_close = low:find("</head>", 1, true)
    local body_close = low:find("</body>", 1, true)
    if not head_close or not body_close then return nil, "no </head> or </body>" end

    local extra = page.head or ""
    if page.css and page.css ~= "" then
        extra = extra .. '<style id="om-challenge-css">' .. page.css .. "</style>\n"
    end
    html = splice(html, body_close, (page.body_foot or "") .. "\n")
    local body_open = low:find("<body", 1, true)
    if body_open then
        local gt = low:find(">", body_open, true)
        if gt then html = splice(html, gt + 1, "\n" .. (page.body_top or "")) end
    end
    html = splice(html, head_close, extra)

    -- title 放最后:它位于所有插入点之前,改长度不会影响上面已经用过的偏移。
    if page.title and page.title ~= "" then
        local l2 = string.lower(html)
        local ts = l2:find("<title", 1, true)
        if ts then
            local te = l2:find(">", ts, true)
            local tc = te and l2:find("</title>", te, true)
            if te and tc then
                html = html:sub(1, te) .. esc_text(page.title) .. html:sub(tc)
            end
        end
    end
    return html
end

local function extract_title(low, html)
    local ts = low:find("<title", 1, true)
    if not ts then return "" end
    local te = low:find(">", ts, true)
    local tc = te and low:find("</title>", te, true)
    if not te or not tc then return "" end
    return html:sub(te + 1, tc - 1)
end

-- rewrite_custom:整页模板。UI 保存时已强制两个占位符(pkg/waf/pages.go 的 validatePage),
-- 但 page_sync=disk 允许直接改磁盘文件,那里没有校验。所以运行时必须自己把关:
-- 占位符缺失就等于渲染出一张没有挑战数据的死页(用户永远解不完),
-- 按 §6.6 第 8 步的契约这属于「定制失败」,要退回原样输出而不是输出残页。
local function rewrite_custom(html, tpl, redir)
    if not tpl or tpl == "" then return nil, "empty template" end
    if not (tpl:find("{{ANUBIS_HEAD}}", 1, true) and tpl:find("{{ANUBIS_BODY}}", 1, true)) then
        return nil, "template lacks a required placeholder"
    end
    local low = string.lower(html)
    local hs = low:find("<head", 1, true)
    local he = low:find("</head>", 1, true)
    local bs = low:find("<body", 1, true)
    local be = low:find("</body>", 1, true)
    if not (hs and he and bs and be) then return nil, "cannot locate head/body" end
    local hgt = low:find(">", hs, true)
    local bgt = low:find(">", bs, true)
    if not (hgt and bgt) then return nil, "malformed head/body tag" end

    local head_inner = html:sub(hgt + 1, he - 1)
    local body_inner = html:sub(bgt + 1, be - 1)
    local title = extract_title(low, html)
    local subs = {
        ["{{ANUBIS_HEAD}}"]  = head_inner,
        ["{{ANUBIS_BODY}}"]  = body_inner,
        ["{{TITLE}}"]        = title,
        ["{{REDIR}}"]        = redir or "",
        ["{{HOST}}"]         = ngx.var.host or "",
    }
    local out = tpl
    for ph, val in pairs(subs) do
        -- 用函数作替换值:模板里若出现 % 之类的字符,纯字符串 gsub 会报错或误解码。
        out = out:gsub(ph, function() return val end)
    end
    if out:find("{{ANUBIS_HEAD}}", 1, true) or out:find("{{ANUBIS_BODY}}", 1, true) then
        return nil, "template lost a required placeholder"
    end
    return out
end

-- parse_native_file 把分节磁盘文件还原成 4 个片段。标记缺失视为解析失败(→ 原样输出)。
-- 先把四个标记的位置一次性扫出来再切片:在循环里回探下一个标记既难读也容易算错偏移。
local function parse_native_file(raw)
    local keys = { "head", "body_top", "body_foot", "css" }
    local marks = { "<!--OM:HEAD-->", "<!--OM:BODY-TOP-->", "<!--OM:BODY-FOOT-->", "<!--OM:CSS-->" }
    local at = {}
    local from = 1
    for i = 1, #marks do
        local s, e = raw:find(marks[i], from, true)
        if not s then return nil, "missing marker " .. marks[i] end
        at[i] = { start = s, end_ = e }
        from = e + 1
    end
    local out = {}
    for i = 1, #marks do
        local stop = (i < #marks) and (at[i + 1].start - 1) or #raw
        local v = raw:sub(at[i].end_ + 1, stop)
        v = v:gsub("^\n", ""):gsub("%s+$", "")
        out[keys[i]] = v
    end
    return out
end

-- ============================================================================
-- 主流程
-- ============================================================================

local function pick_page(idx)
    if not idx or type(idx.pages) ~= "table" then return nil end
    if idx.rewrite == "off" then return nil end
    local site_id = tonumber(ngx.var.om_site_id or "") or 0
    local meta = idx.pages["site-" .. tostring(site_id)]
    if type(meta) ~= "table" then meta = idx.pages["global"] end
    if type(meta) ~= "table" then return nil end
    local raw = read_page(meta.file)
    if not raw then return nil end
    local mode = meta.mode == "custom" and "custom" or "native"
    if mode == "native" then
        local parts, err = parse_native_file(raw)
        if not parts then
            warn_once("native", "unparsable page: " .. tostring(err))
            return nil
        end
        parts.title = meta.title
        parts.mode = "native"
        return parts
    end
    return { mode = "custom", tpl = raw, title = meta.title }
end

-- already_passed 对 redir 打一次 check:已通过就直跳,避免「解完挑战又拿到新挑战」。
local function already_passed(redir)
    local res = ngx.location.capture(CHECK_URI, {
        method = ngx.HTTP_GET,
        vars   = { anubis_orig_uri = path_of(redir) },
    })
    if not res then return false end
    local st = tonumber(res.status) or 0
    return st >= 200 and st < 300
end

function _M.main()
    -- I-21 的入口闸门。它必须落在任何 capture **之前**:一次 PAGE_UPSTREAM 抓取就是
    -- 一次 Anubis 签发 + 一次读盘改写,而那正是这里要保护的两种成本。
    local rl_d, rl_ip
    if is_challenge_entry(ngx.var.uri) then
        rl_ip = ngx.var.remote_addr or ""
        rl_d = rl_dict()
    end
    if rl_d then
        local blocked, ra, n = rl_check(rl_d, rl_ip)
        if blocked then
            rl_event(n, ra)
            return rl_reject(ra)
        end
    end

    local raw_redir = ngx.var.arg_redir or ""
    local redir = ""
    if raw_redir ~= "" then
        if same_origin(raw_redir) and not (path_of(raw_redir):sub(1, #SELF_PREFIX) == SELF_PREFIX) then
            redir = raw_redir
        else
            warn_once("redir", "dropped unsafe redir: " .. raw_redir:sub(1, 256))
        end
    end

    if redir ~= "" and already_passed(redir) then
        return ngx.redirect(redir, 302)
    end

    local args = "redir=" .. ngx.escape_uri(redir ~= "" and redir
        or (ngx.var.scheme .. "://" .. (ngx.var.http_host or ngx.var.host or "") .. "/"))
    local res = ngx.location.capture(PAGE_UPSTREAM, {
        method  = ngx.HTTP_GET,
        args    = args,
        headers = { ["Accept-Encoding"] = "identity" },
    })
    if not res then return passthrough(nil) end

    local st = tonumber(res.status) or 0
    if st >= 300 and st < 400 then
        -- 必须透传:这是 redir 闭环的一跳,吞掉就是挑战死循环。仅在同源前提下放行。
        local loc = res.header and hdr(res.header, "Location")
        if loc and loc ~= "" and same_origin(loc) then
            return ngx.redirect(loc, st)
        end
        warn_once("loc", "dropped non-same-origin Location: " .. tostring(loc):sub(1, 256))
        return passthrough(res)
    end
    if not res.body or res.body == "" then
        -- 每条 passthrough 都必须留下原因:定制静默失效是本项目最难查的一类问题,
        -- 光看客户端响应分不出「没页可用」和「改写报错」。
        warn_once("body", "upstream returned status=" .. st .. " with empty body")
        return passthrough(res)
    end
    -- 关键实测结论:Anubis 在 subrequest 模式下**用 401 呈现挑战页本身**
    -- (直连 `/.within.website/?redir=` 返回 401 且 HTML 完整)。若只认 200,
    -- 挑战页会整体落进 passthrough —— gzip 不解、模板不套,客户端拿到裸 gzip 流。
    -- 所以 200 与 status_codes.CHALLENGE(401) 都算「可改写的挑战页」;
    -- 403 才是 DENY,不在 v1 定制范围,原样透传。
    if st ~= 200 and st ~= 401 then
        warn_once("status", "unrewritable upstream status=" .. st)
        return passthrough(res)
    end
    -- 到这里才计数:DENY(403)、空体、重定向都不算「签发了一张挑战」。
    if rl_d then rl_record(rl_d, rl_ip) end

    local body = res.body
    if is_gzip(body) then
        local plain, err = gunzip(body)
        if not plain then
            warn_once("gunzip", tostring(err))
            return passthrough(res) -- 连 Content-Encoding 一起原样透传,浏览器仍能正常渲染
        end
        body = plain
    end

    -- load_index / pick_page 里要跑用户可编辑的 Lua 块,任何报错都必须降级而不是 500。
    -- 注意不要在这里 pcall ngx.redirect / ngx.exit —— 那会把它们的 "exit" 错误吞掉。
    local ok, page = pcall(function()
        return pick_page(load_index())
    end)
    if not ok then
        warn_once("select", "error: " .. tostring(page))
        return passthrough(res)
    end
    if not page then
        -- 后台没建过页时的正常路径,但仍要说清楚:否则排障时无法区分
        -- 「没页」与「有页但解析失败」。
        warn_once("select", "no usable page (site_id="
            .. tostring(ngx.var.om_site_id) .. ", rewrite="
            .. tostring((load_index() or {}).rewrite) .. ")")
        return passthrough(res)
    end

    -- 改写两个函数是纯字符串运算(不含 ngx.exit / ngx.redirect),因此可以安全 pcall。
    -- 不包的话,一个预料外的报错(比如用户模板里塞了超长串导致内存错)会直接 500,
    -- 违背第 8 步契约:任一步异常都必须退回原样输出,宁可不定制也不能白屏。
    local ok2, out, rerr
    if page.mode == "custom" then
        ok2, out, rerr = pcall(rewrite_custom, body, page.tpl, redir)
    else
        ok2, out, rerr = pcall(rewrite_native, body, page)
    end
    if not ok2 then
        warn_once("rewrite", "error: " .. tostring(out))
        return passthrough(res)
    end
    if not out then
        warn_once("rewrite", tostring(rerr))
        return passthrough(res)
    end
    return emit_html(out, res)
end

-- ============================================================================
-- 测试出口(test/scripts/anubis-rewrite-test.lua)
--
-- 下列函数都是纯字符串运算:不碰 ngx 的请求生命周期,也不产生 IO,因此能在 luajit
-- 里脱离 nginx 单独断言。用显式列表导出而不是改成全局函数,是为了让「离线改写测试
-- 覆盖哪几层」一眼可见 —— §12.2 的离线断言与用例 21(非法模板不白屏)全走这里。
-- ============================================================================
_M.rewrite_native    = rewrite_native
_M.rewrite_custom    = rewrite_custom
_M.parse_native_file = parse_native_file
_M.extract_title     = extract_title
_M.same_origin       = same_origin
_M.path_of           = path_of
_M.is_gzip           = is_gzip
-- I-21 限流的三个纯逻辑点。rl_check/rl_record 只依赖传进来的 dict,所以离线测试
-- 可以传一个假字典(get/incr/set)把窗口与 Retry-After 算术钉住 —— 不必真起 nginx。
_M.is_challenge_entry = is_challenge_entry
_M.rl_check           = rl_check
_M.rl_record          = rl_record
_M.RL_MAX             = RL_MAX
_M.RL_WINDOW          = RL_WINDOW

return _M
