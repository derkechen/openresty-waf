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

-- WAF 检查窗口:无论 body 多大,只把前 BODY_LIMIT 字节交给规则检查。
-- 注意这只决定"看多少",不决定"收多少"。真正拦下超大请求体的是入口的
-- client_max_body_size(见 nginx.conf,默认 20m,可按站点/路径覆盖)——超限由 Nginx
-- 在进入本引擎前就 413,不会走到这里。窗口外的 body 前缀仍会被扫,并对截断写一条
-- WARN 审计,绝不静默跳过。1 MiB 足够覆盖绝大多数攻击载荷前缀,又不至于把整包读进内存。
local BODY_LIMIT = 1024 * 1024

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
-- 需求 4:IP 黑白名单热加载模块。pcall 兜底 —— 加载失败则整个名单层跳过,
-- 不影响既有 CC / 自定义规则 / 人机验证防护。
local ip_list_ok, ip_list_mod = pcall(require, "ip_list")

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
-- action 缺省为 "block";人机验证等派生引擎会传 "challenge"/"observe"(见 anubis.lua)。
local function write_event(source, detail, action)
    if not cjson_ok or not ctx or ctx._event_written then return end
    ctx._event_written = true
    local ok, err = pcall(function()
        local ip = ctx.ip or ""
        local iso, country, province, city = "", "", "", ""
        if om_ok and om_mod and om_mod.ip_info then
            iso, country, province, city = om_mod.ip_info(ip)
            iso = iso or ""
            country = country or ""
            province = province or ""
            city = city or ""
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
            province = province,
            city = city,
            host = ctx.host or "",
            uri = u,
            method = ctx.method or "",
            action = action or "block",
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

-- 供派生规则(如人机验证)在返回 RULE_BLOCK 之前记录事件。
-- 沿用 ctx._current_source 与单请求一次写闸门(ctx._event_written),
-- 因此 _M.run() 里后续的 write_event 不会重复写同一条。
function _M.log_event(detail, action)
    write_event(ctx and ctx._current_source or "waf.lua", detail, action)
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

-- ============================================================================
-- DSL 声明式规则解释器。
-- 契约与 Go 侧 pkg/rules/dsl.go 保持同步:修改 field / op / transform 枚举时,
-- 两侧必须一起改,否则会出现「后台校验通过但引擎不识别」或反之。
--
-- 输入:一段 DSL JSON 字符串,形如
--   { version=1, action="block", logic="all", conditions=[{field,op,value,ci,not,transform}] } )
-- 命中语义:
--   action=block → (RULE_BLOCK, detail)
--   action=allow → (RULE_ALLOW)  — 直接放行,跳过后续规则
--   action=log   → 写事件不拦截,返回 false
-- 失败语义:JSON 解不开、版本不兼容、无 conditions → 一律返回 false,不阻断主流程。
-- ============================================================================

local function dsl_apply_transform(s, list)
    if type(s) ~= "string" or type(list) ~= "table" then return s end
    for _, t in ipairs(list) do
        if t == "lower" then
            s = string_lower(s)
        elseif t == "upper" then
            s = s:upper()
        elseif t == "trim" then
            s = (s:gsub("^%s+", ""):gsub("%s+$", ""))
        elseif t == "urlDecode" then
            s = ngx.unescape_uri(s)
        elseif t == "doubleUrlDecode" then
            s = ngx.unescape_uri(ngx.unescape_uri(s))
        elseif t == "htmlEntityDecode" then
            s = ctx.htmlEntityDecode(s)
        elseif t == "base64Decode" then
            s = ngx.decode_base64(s) or s
        elseif t == "removeWhitespace" then
            s = (s:gsub("%s+", ""))
        elseif t == "removeNull" then
            s = (s:gsub("%z", ""))
        end
    end
    return s
end

-- dsl_get_field 从 ctx 抽字段,支持 reqHeaders.<name> 点号形式。
-- 注意:ctx.reqHeaders / ctx.queryString 是惰性代理表(空表 + __index),
-- pairs() 不会遍历惰性代理。DSL 需要整表扫描时,这里直接取真实表,避免误匹配。
local function dsl_get_field(name)
    if not name then return nil end
    if name == "uri" then return ctx.uri end
    if name == "method" then return ctx.method end
    if name == "scheme" then return ctx.scheme end
    if name == "host" then return ctx.host end
    if name == "args" or name == "queryString" then return ctx.args end
    if name == "uriArgs" then return ngx.req.get_uri_args(200) end
    if name == "userAgent" then return ctx.userAgent end
    if name == "referer" then return ctx.referer end
    if name == "contentType" then return ctx.reqContentType end
    if name == "contentLength" then return ctx.reqContentLength end
    if name == "cookie" then return ctx.reqHeaders and ctx.reqHeaders["cookie"] end
    if name == "bodyRaw" then return ctx.form and ctx.form.RAW end
    if name == "formArgs" then return ctx.form and ctx.form.FORM end
    if name == "bodyJson" then return ctx.form and ctx.form.RAW end
    if name == "reqHeaders" then return ngx.req.get_headers(200) end
    if name == "ip" then return ctx.ip end
    if name == "xff" then return ctx.XFF end
    if name == "country" or name == "iso" then
        if om_ok and om_mod and om_mod.ip_info then
            local i, c = om_mod.ip_info(ctx.ip or "")
            return name == "iso" and i or c
        end
        return ""
    end
    -- reqHeaders.<name>:仅支持从 reqHeaders 取特定头(单键访问会触发惰性代理 __index)。
    local dot = string_find(name, ".", 1, true)
    if dot and string_sub(name, 1, dot - 1) == "reqHeaders" then
        local hdr = string_sub(name, dot + 1)
        return ctx.reqHeaders and ctx.reqHeaders[hdr]
    end
    return nil
end

-- dsl_one:对单个 string 跑一个条件(已 transform/lower 处理完的 subject)。
local function dsl_one(s, cond, ci)
    if type(s) == "number" then s = tostring(s) end
    if type(s) ~= "string" then return false end
    local op = cond.op
    local value = cond.value
    if ci then s = string_lower(s) end
    if op == "equals" then
        local v = ci and string_lower(tostring(value or "")) or tostring(value or "")
        return s == v
    elseif op == "notEquals" then
        local v = ci and string_lower(tostring(value or "")) or tostring(value or "")
        return s ~= v
    elseif op == "contains" or op == "notContains" then
        local v = ci and string_lower(tostring(value or "")) or tostring(value or "")
        local hit = v ~= "" and string_find(s, v, 1, true) ~= nil
        if op == "notContains" then return not hit end
        return hit
    elseif op == "startsWith" then
        local v = ci and string_lower(tostring(value or "")) or tostring(value or "")
        return string_sub(s, 1, #v) == v
    elseif op == "endsWith" then
        local v = ci and string_lower(tostring(value or "")) or tostring(value or "")
        local rev = #s - #v + 1
        return rev >= 1 and string_sub(s, rev) == v
    elseif op == "rgx" or op == "notRgx" then
        local hit = ctx.rgxMatch(s, value, ci and "ioj" or "jo")
        if op == "notRgx" then return not hit end
        return hit
    elseif op == "pm" then
        return ctx.pmMatch(s, value)
    elseif op == "in" then
        return ctx.inArray(s, value)
    elseif op == "gt" or op == "gte" or op == "lt" or op == "lte" then
        local n = tonumber(s)
        local v = tonumber(value)
        if not n or not v then return false end
        if op == "gt" then return n > v end
        if op == "gte" then return n >= v end
        if op == "lt" then return n < v end
        return n <= v
    end
    return false
end

-- dsl_match_one:一个条件对 subject 的匹配。table 型 subject 取 any-of 语义。
local function dsl_match_one(subject, cond)
    local op = cond.op
    if op == "exists" then
        local has = subject ~= nil and subject ~= ""
        if type(subject) == "table" then has = next(subject) ~= nil end
        if cond["not"] then has = not has end
        return has
    elseif op == "notExists" then
        local empty = subject == nil or subject == ""
        if type(subject) == "table" then empty = next(subject) == nil end
        if cond["not"] then empty = not empty end
        return empty
    end

    if subject == nil then
        -- 无字段时:仅 notEquals/notContains/notRgx/not 才有机会命中
        local neg = (op == "notEquals" or op == "notContains" or op == "notRgx")
        local hit = neg
        if cond["not"] then hit = not hit end
        return hit
    end

    local ci = cond.ci and true or false
    local hit = false
    if type(subject) == "table" then
        for _, v in pairs(subject) do
            if type(v) == "table" then
                for _, item in ipairs(v) do
                    local s = dsl_apply_transform(item, cond.transform)
                    if dsl_one(s, cond, ci) then hit = true; break end
                end
            else
                local s = dsl_apply_transform(v, cond.transform)
                if dsl_one(s, cond, ci) then hit = true end
            end
            if hit then break end
        end
    else
        local s = dsl_apply_transform(subject, cond.transform)
        hit = dsl_one(s, cond, ci)
    end
    if cond["not"] then hit = not hit end
    return hit
end

local function dsl_exec(dslJson)
    if not cjson_ok or type(dslJson) ~= "string" or dslJson == "" then
        return false
    end
    local doc = cjson.decode(dslJson)
    if type(doc) ~= "table" then return false end
    if doc.version and doc.version ~= 1 then
        ngx_log(ngx_WARN, "waf.dsl_exec: unsupported version ", tostring(doc.version))
        return false
    end
    local action = doc.action or "block"
    local logic = doc.logic or "all"
    local conds = doc.conditions
    if type(conds) ~= "table" or #conds == 0 then return false end

    local hitCount = 0
    local firstHit = nil
    for _, cond in ipairs(conds) do
        local raw = dsl_get_field(cond.field)
        local hit = dsl_match_one(raw, cond)
        if hit then
            hitCount = hitCount + 1
            if not firstHit then
                local v = type(cond.value) == "table" and "<list>" or tostring(cond.value or "")
                firstHit = (cond.field or "?") .. " " .. (cond.op or "?") .. " " .. v
            end
        end
        if logic == "all" and not hit then
            return false
        end
    end
    local matched = (logic == "all") or (hitCount > 0)
    if not matched then return false end

    if action == "allow" then
        return _M.RULE_ALLOW
    elseif action == "log" then
        write_event(ctx._current_source, "dsl_log:" .. (firstHit or ""))
        return false
    end
    return _M.RULE_BLOCK, "dsl:" .. (firstHit or "")
end

ctx.dsl_exec = dsl_exec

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

-- 请求 body 惰性解析:把"接收多少"与"检查多少"彻底分开。
--   * 接收上限:入口 nginx client_max_body_size 决定(默认 20m,可按站点/路径覆盖),
--     超限由 nginx 直接 413,根本不会走到这里 —— 这才是防大 body DoS 的真正闸门。
--   * 检查窗口:本函数无论 body 多大,只把前 BODY_LIMIT(1 MiB)字节交给规则。
-- 旧实现先 read_body() 再按请求头 Content-Length 判断,既拦不住大包(已经收完了),
-- 又依赖可伪造/可缺失(chunked)的 CL;且 body 溢写临时文件时 get_body_data() 返回 nil,
-- 规则什么都看不到。现改为:内存或临时文件都读头部 BODY_LIMIT 字节,截断时写 WARN 审计。
local function build_form()
    ngx.req.read_body()
    local raw
    local truncated = false

    local data = ngx.req.get_body_data()
    if data then
        -- body 较小、留在内存缓冲区:整段可用,但只取前 BODY_LIMIT 交规则。
        if #data > BODY_LIMIT then
            raw = string_sub(data, 1, BODY_LIMIT)
            truncated = true
        else
            raw = data
        end
    else
        -- body 大于 client_body_buffer_size 会溢写临时文件,get_body_data() 返回 nil。
        -- 旧实现到此直接放弃 → 落盘的大 body 完全逃过检查;这里补读文件头部。
        local file = ngx.req.get_body_file()
        if file then
            local f = io.open(file, "rb")
            if f then
                raw = f:read(BODY_LIMIT + 1)         -- 多读 1 字节用于判断是否被截断
                f:close()
                if raw and #raw > BODY_LIMIT then
                    raw = string_sub(raw, 1, BODY_LIMIT)
                    truncated = true
                end
            end
        end
    end

    if truncated then
        ngx_log(ngx_WARN, "waf: request body exceeds ", BODY_LIMIT,
            " bytes, only the first ", BODY_LIMIT, " bytes are inspected (rest forwarded unchecked)")
    end

    local form = { RAW = raw, FORM = nil, FILES = nil }
    if raw and not truncated then
        -- 仅在未截断时做结构化解析:截断后的 urlencoded/multipart 残包会让
        -- get_post_args() 误报或漏字段,不如明确放弃结构化检查,交给 RAW 前缀规则。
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

    -- 需求 4:黑白名单前置判定(遍历规则之前)。
    --   white → 写一条 allow 审计事件后直接放行,跳过 CC / 自定义规则 / 人机验证;
    --   black → 写拦截事件后直接 block。
    -- write_event 已按 ctx._event_written 保证单请求只写一次,不会与后续动作重复。
    if ip_list_ok and ip_list_mod and ip_list_mod.match then
        local verdict = ip_list_mod.match(ctx.ip)
        if verdict == "white" then
            write_event("ip-whitelist", "whitelist-allow", "allow")
            return
        elseif verdict == "black" then
            write_event("ip-blacklist", "blacklist", "block")
            return ctx.block(false)
        end
    end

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
    -- 子请求(如 /__anubis_check)的 401/403 属正常协议握手,
    -- 不得计入客户端错误频率,否则「高频错误防护」会把正常用户误封。
    if ngx_var.is_subrequest == "1" then return end
    local ip = ngx_var.remote_addr
    if not ip or ip == "" then return end
    local status = tonumber(ngx_var.status) or 0
    if status < 400 then return end
    pcall(function() ipblock:incr("e-" .. ip, 1, 0, 600) end)
end

return _M
