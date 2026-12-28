-- waf.lua —— 将 uuWAF 开源规则引擎并入 openresty-manager 自身 OpenResty 的适配层。
--
-- 背景:官方 uusec/waf 镜像绑定 MySQL 且管理后台闭源。为满足"SQLite、去 MySQL、
-- Actions 单镜像部署"的融合目标,这里用一个精简引擎直接执行 OM 同步器渲染出的
-- uuWAF 风格规则文件(见 docs/api 的 waf.* DSL),状态复用 OM 已有的
-- ngx.shared.kvdb(SQLite 侧的真实来源在 Go 控制面,这里只做数据面拦截)。
--
-- 能力边界(务必知悉):
--   * 覆盖 uuWAF 请求阶段(access)规则 DSL,含正则(ngx.re)、请求头/查询/body 表、
--     kv/json 过滤器等,足以运行内置参考规则与自研正则规则;
--   * 不含闭源的语义/AI/RASP 引擎(checkSQLI/checkRCE/checkXSS/checkPT)、交互式人机
--     验证(checkRobot/checkTurnstile),以及响应阶段规则(waf.status/respBody)。

local ngx = ngx
local ngx_var = ngx.var
local ngx_log = ngx.log
local ngx_WARN = ngx.WARN
local string_lower = string.lower
local string_find = string.find
local string_sub = string.sub
local math_floor = math.floor

-- LuaJIT(OpenResty 为 Lua 5.1)不支持位运算,这里用纯算术把码点编码为 UTF-8。
local function utf8_char(cp)
    if not cp or cp < 0 or cp > 0x10FFFF then return "" end
    if cp < 0x80 then return string.char(cp) end
    if cp < 0x800 then
        return string.char(0xC0 + math_floor(cp / 0x40), 0x80 + cp % 0x40)
    end
    if cp < 0x10000 then
        return string.char(0xE0 + math_floor(cp / 0x1000),
            0x80 + math_floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
    end
    return string.char(0xF0 + math_floor(cp / 0x40000),
        0x80 + math_floor(cp / 0x1000) % 0x40,
        0x80 + math_floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
end

-- body 读取上限,超过则不解析(避免大包拖垮 worker)。
local BODY_LIMIT = 8 * 1024 * 1024

local _M = {
    RULE_BLOCK = 1,
    RULE_REDIRECT = 2,
    RULE_ALLOW = 3,
}

local kv = ngx.shared.kvdb
local ipblock = ngx.shared.ipblock or kv

-- JSON 事件日志:拦截命中后向 <nginx>/logs/waf_events.log 追写一行 JSON,
-- Go 侧 pkg/waf.IngestEvents 定时 tail 入库,供态势页聚合。使用 pcall 包裹 cjson
-- 避免在极旧镜像里因缺失导致整个 waf 模块加载失败(那样会连拦截都挂)。
local EVENT_LOG_PATH = "/opt/om/nginx/logs/waf_events.log"
local cjson_ok, cjson = pcall(require, "cjson.safe")
local om_ok, om_mod = pcall(require, "om")

-- 惰性表:首次按 key 取值时才计算 fn(),并缓存结果。用于 headers/query/form,
-- 让未用到这些上下文的普通请求不承担解析开销。
local function lazy(fn)
    local computed, store = false, nil
    return setmetatable({}, {
        __index = function(_, k)
            if not computed then
                computed = true
                store = fn() or {}
            end
            return store[k]
        end,
    })
end

-- ctx 前向声明:下方 write_event 需要以 upvalue 方式引用 ctx(ip/host/uri 等字段),
-- 而 ctx 本体在 helper 就绪后才实际创建。
local ctx

-- write_event:向 waf_events.log 追写一行 JSON。一个请求内只会写一次(以
-- ctx._event_written 为闸门),避免「RULE_BLOCK 回返 → ctx.block 默认写」与「block()
-- 直接写」叠加产生重复事件。任何异常都会静默吞噬,不能影响拦截主流程。
local function write_event(source, detail)
    if not cjson_ok or not ctx or ctx._event_written then return end
    ctx._event_written = true
    local ok, err = pcall(function()
        local ip = ctx.ip or ""
        local iso, country = "", ""
        if om_ok and om_mod and om_mod.ip_info then
            iso, country = om_mod.ip_info(ip)
            iso = iso or ""
            country = country or ""
        end
        local d = detail
        if type(d) == "table" then d = tostring(d[1] or "") end
        if type(d) ~= "string" then d = d and tostring(d) or "" end
        if #d > 512 then d = d:sub(1, 512) end
        local u = ctx.uri or ""
        if #u > 1024 then u = u:sub(1, 1024) end
        local line = cjson.encode({
            ts = ngx.now(),
            ip = ip,
            iso = iso,
            country = country,
            host = ctx.host or "",
            uri = u,
            method = ctx.method or "",
            action = "block",
            rule = source or "unknown",
            detail = d,
        })
        if not line then return end
        local f = io.open(EVENT_LOG_PATH, "a")
        if not f then return end
        f:write(line)
        f:write("\n")
        f:close()
    end)
    if not ok then
        ngx_log(ngx_WARN, "waf.write_event failed: ", tostring(err))
    end
end

-- 请求上下文与工具函数,暴露给规则脚本(全局 waf)。
ctx = {
    RULE_BLOCK = _M.RULE_BLOCK,
    RULE_REDIRECT = _M.RULE_REDIRECT,
    RULE_ALLOW = _M.RULE_ALLOW,
    ipCache = kv,
    -- ipBlock:独立的 IP 计数容器,用于「高频攻击/高频错误」这类基于历史命中数的规则。
    -- 由本文件的 _M.run()(命中拦截)与 _M.on_log()(4xx/5xx 响应)共同维护。
    ipBlock = ipblock,
    toLower = function(s)
        return s and string_lower(s) or ""
    end,
    startWith = function(s, prefix)
        if not s or not prefix then return false end
        return string_sub(s, 1, #prefix) == prefix
    end,
    endWith = function(s, suffix)
        if not s or not suffix then return false end
        local rev = #s - #suffix + 1
        return rev >= 1 and string_sub(s, rev) == suffix
    end,
    -- contains:subject 是否包含子串(纯文本查找,非模式)。
    contains = function(subject, sub)
        if not subject or not sub then return false end
        return string_find(subject, sub, 1, true) ~= nil
    end,
    -- pmMatch:subject 包含 patterns 中任意一项即返回 true(uuWAF 常见用法)。
    pmMatch = function(subject, patterns)
        if not subject or type(patterns) ~= "table" then return false end
        for _, p in ipairs(patterns) do
            if p and #p > 0 and string_find(subject, p, 1, true) then
                return true
            end
        end
        return false
    end,
    inArray = function(needle, arr)
        if type(arr) ~= "table" then return false end
        for _, v in ipairs(arr) do
            if v == needle then return true end
        end
        return false
    end,
    trim = function(s)
        if not s then return "" end
        return (s:gsub("^%s+", ""):gsub("%s+$", ""))
    end,
    strCounter = function(subject, sub)
        if not subject or not sub or sub == "" then return 0 end
        local count, init = 0, 1
        while true do
            local f = string_find(subject, sub, init, true)
            if not f then break end
            count = count + 1
            init = f + #sub
        end
        return count
    end,
    -- rgxMatch:PCRE(ngx.re)布尔匹配,opts 默认 "jo"(编译缓存 + 单次扫描)。
    rgxMatch = function(subject, pattern, opts)
        if not subject or not pattern then return false end
        local m, err = ngx.re.match(subject, pattern, opts or "jo")
        if err then
            ngx_log(ngx_WARN, "waf.rgxMatch error: ", err)
            return false
        end
        return m ~= nil
    end,
    -- regex:返回完整 ngx.re.match 结果(捕获表或 nil)。
    regex = function(subject, pattern, opts)
        if not subject or not pattern then return nil end
        return (ngx.re.match(subject, pattern, opts or "jo"))
    end,
    urlDecode = function(s)
        return s and ngx.unescape_uri(s) or ""
    end,
    base64Decode = function(s)
        if not s or s == "" then return nil end
        return ngx.decode_base64(s)
    end,
    htmlEntityDecode = function(s)
        if not s then return "" end
        -- 数字实体 &#123; / &#x7B;
        s = s:gsub("&#0x([%da-fA-F]+);", function(h)
            return utf8_char(tonumber(h, 16))
        end)
        s = s:gsub("&#(%d+);", function(d)
            return utf8_char(tonumber(d))
        end)
        s = s:gsub("&lt;", "<"):gsub("&gt;", ">"):gsub("&quot;", '"')
        s = s:gsub("&#39;", "'"):gsub("&apos;", "'"):gsub("&amp;", "&")
        return s
    end,
    getVar = function(name)
        return ngx_var[name]
    end,
    -- kvFilter:遍历表 v 的键值,对 value(或含 key)应用 match 函数;命中返回 true, 内容。
    -- match 约定:return truthy, capturedContent(或直接 return truthy)。
    kvFilter = function(v, match, keyToo)
        if type(v) ~= "table" or type(match) ~= "function" then return false, nil end
        for k, val in pairs(v) do
            local t = type(val)
            if t == "table" then
                for _, item in ipairs(val) do
                    if type(item) == "string" then
                        local ok, c = match(item)
                        if ok then return true, c or item end
                    end
                end
            elseif t == "string" then
                local ok, c = match(val)
                if ok then return true, c or val end
                if keyToo then
                    local ok2, c2 = match(k)
                    if ok2 then return true, c2 or k end
                end
            end
        end
        return false, nil
    end,
    -- jsonFilter:把 JSON 字符串解码后递归遍历所有字符串值套 match;解码失败则整体当字符串匹配。
    jsonFilter = function(raw, match)
        if type(match) ~= "function" then return false, nil end
        if type(raw) ~= "string" or raw == "" then return false, nil end
        local okc, cjson = pcall(require, "cjson.safe")
        local data
        if okc and cjson then data = cjson.decode(raw) end
        if data == nil then
            local ok, c = match(raw)
            if ok then return true, c or raw end
            return false, nil
        end
        local found, content
        local function walk(node)
            if found then return end
            if type(node) == "string" then
                local hit, c = match(node)
                if hit then found, content = true, c or node end
            elseif type(node) == "table" then
                for _, v in pairs(node) do walk(v) end
            end
        end
        walk(data)
        return found or false, content
    end,
    block = function(silent)
        -- silent 为 true 时不记录日志、直接切断;否则返回 403。
        -- 不管 silent 与否都先补一条拦截事件(同一个请求内只会写一次,见 write_event)。
        write_event(ctx._current_source, silent and "silent_close" or "block_direct")
        if silent then
            return ngx.exit(ngx.HTTP_CLOSE)
        end
        return ngx.exit(ngx.HTTP_FORBIDDEN)
    end,
}

_M.ctx = ctx

local rules = {}
local index_path = "/opt/om/nginx/lua/om_waf/index.txt"

-- 依据 index.txt 列表加载规则脚本(每个脚本 return false 或 waf.RULE_BLOCK)。
-- 保留文件名作为事件中的 rule 字段标识符,Go 侧可用它反查 WafRule 的 name/category/level。
function _M.load()
    rules = {}
    local f = io.open(index_path, "r")
    if not f then
        return 0
    end
    for line in f:lines() do
        local file = line:match("^%s*(.-)%s*$")
        if file ~= "" then
            local chunk, err = loadfile("/opt/om/nginx/lua/" .. file)
            if chunk then
                rules[#rules + 1] = { chunk = chunk, source = file }
            else
                ngx_log(ngx_WARN, "waf: load rule failed: ", file, " ", err)
            end
        end
    end
    f:close()
    return #rules
end

-- 请求头表(键大小写不敏感)。
local function build_headers()
    local h = ngx.req.get_headers(200)
    if not h then return {} end
    return setmetatable({}, {
        __index = function(_, k)
            return h[k] or h[string_lower(k)]
        end,
    })
end

-- 请求 body 惰性解析:RAW 原始串 + FORM 表单表;超过 BODY_LIMIT 只置 RAW=nil。
local function build_form()
    ngx.req.read_body()
    local cl = tonumber(ngx_var.content_length) or 0
    local raw
    if cl <= BODY_LIMIT then
        raw = ngx.req.get_body_data()
    end
    local form = { RAW = raw, FORM = nil, FILES = nil }
    if raw then
        local ok, post = pcall(ngx.req.get_post_args)
        if ok then form.FORM = post end
    end
    return form
end

-- 每个请求刷新上下文并按序执行规则。命中拦截即中断。
-- 直接调用而不用 pcall,以保证规则内部的 ngx.exit(waf.block)能正常终止请求。
function _M.run()
    ctx.uri = ngx_var.uri or ""
    ctx.ip = ngx_var.remote_addr or ""
    ctx.host = ngx_var.host or ""
    ctx.method = ngx_var.request_method or ""
    ctx.scheme = ngx_var.scheme or ""
    ctx.args = ngx_var.args or ""
    ctx._event_written = false
    ctx._current_source = nil

    -- 常用标量(直接读 ngx.var,开销极小)。
    local h = ngx.req.get_headers(200)
    ctx.userAgent = h and h["user-agent"] or ""
    ctx.referer = h and h["referer"] or ""
    ctx.reqContentType = h and h["content-type"] or ""
    ctx.XFF = h and (h["x-forwarded-for"] or h["x-real-ip"]) or ""
    ctx.reqContentLength = tonumber(h and h["content-length"]) or 0

    -- 重量结构惰性构建:仅在规则真正访问时才解析。
    ctx.reqHeaders = lazy(build_headers)
    ctx.queryString = lazy(function() return ngx.req.get_uri_args(200) end)
    ctx.form = lazy(build_form)

    _G.waf = ctx

    for i = 1, #rules do
        local r = rules[i]
        ctx._current_source = r.source
        local res, detail = r.chunk()
        if res == _M.RULE_BLOCK then
            -- 累计「本 IP 被规则拦截的次数」,供「高频攻击防护」等跨请求规则使用。
            -- 键名与 uuWAF 保持直觉一致:直接使用 IP,窗口 1 小时。
            if ctx.ip ~= "" then
                pcall(function() ipblock:incr(ctx.ip, 1, 0, 3600) end)
            end
            -- 先写事件,再触发 block;block 内部的 write_event 因闸门不会重复写。
            write_event(r.source, detail)
            return ctx.block(false)
        elseif res == _M.RULE_ALLOW then
            return
        end
    end
    ctx._current_source = nil
end

-- log 阶段:统计 4xx/5xx 响应,便于「高频错误防护」在后续请求里做前置封禁。
-- 键使用 "e-<ip>" 前缀,与拦截计数(裸 <ip>)隔离。
function _M.on_log()
    local ip = ngx_var.remote_addr
    if not ip or ip == "" then return end
    local status = tonumber(ngx_var.status) or 0
    if status < 400 then return end
    pcall(function() ipblock:incr("e-" .. ip, 1, 0, 600) end)
end

return _M
