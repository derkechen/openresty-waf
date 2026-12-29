-- nginx/lua/anubis.lua —— 人机验证(Anubis PoW 挑战)数据面执行器。
--
-- 由同步器渲染的 om_waf/rules/human-<site>.lua 调用:
--     local anubis = require("anubis")
--     return anubis.check({ ... 渲染期内联的字面量参数 ... })
-- 因此本文件本身与站点无关,新增/修改站点只增删规则文件,不改这里。
--
-- 为什么用 Lua 驱动而不是原生 auth_request:auth_request 无法 fail-open(Anubis 挂了
-- 整站 500)、无法支持「观察模式」、不产生 waf_events.log(态势页看不到人机验证),
-- 且启停变更要重渲染全部站点 conf 并 reload。
--
-- 与 Anubis 的已核实契约:
--   * check 需要合法 X-Real-IP,否则 500(由 anubis_locations.conf 强制覆写);
--   * 需要挑战时返回 401(status_codes.CHALLENGE 必须渲染成 401);
--   * DENY 必须显式为 403 —— 默认 200 会被当成认证通过;
--   * 不传 --public-url 时不会自动 3xx,跳转由这里构造。

local waf_mod = require("waf")
local ctx = waf_mod.ctx

local CHECK_URI = "/__anubis_check"
local DEFAULT_CHALLENGE_URI = "/.within.website/"

local _M = {}

local ngx_log = ngx.log
local ngx_WARN = ngx.WARN
local ngx_var = ngx.var

-- ============================================================================
-- IP / CIDR 匹配(纯 Lua,无外部依赖)
-- ============================================================================

-- v4_octets:点分十进制 → 四个十进制段(非法返回 nil)。
local function v4_octets(s)
    local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
    return a, b, c, d
end

-- v4_to_int:点分十进制 → 32 位整数(LuaJIT 为 53 位双精度,足够无损)。
local function v4_to_int(s)
    local a, b, c, d = v4_octets(s)
    if not a then return nil end
    return a * 16777216 + b * 65536 + c * 256 + d
end

-- 比较两个等长字节串的前 bits 位是否相同。bits 非 8 倍数时只需比较最后那个
-- 不完整字节的高位 —— 按 2^(8-rem) 取整即可,不需要位运算(LuaJIT 无原生 bit)。
local POW2 = {}
for i = 0, 8 do POW2[i] = 2 ^ i end

local function bits_equal(a, b, bits)
    local full = math.floor(bits / 8)
    if a:sub(1, full) ~= b:sub(1, full) then return false end
    local rem = bits - full * 8
    if rem == 0 then return true end
    local ca, cb = a:byte(full + 1), b:byte(full + 1)
    if not ca or not cb then return false end
    local unit = POW2[8 - rem]
    return math.floor(ca / unit) == math.floor(cb / unit)
end

-- 把 8 组十六进制展开为 16 字节字符串;支持 "::" 压缩与尾部内嵌 IPv4。
local function v6_to_bytes(s)
    s = s:lower()
    local head, tail = s, nil
    local dz = s:find("::", 1, true)
    if dz then
        head = s:sub(1, dz - 1)
        tail = s:sub(dz + 2)
    end

    -- groups:把 "x:y:z" 形式的片段转为每组 2 字节的列表;返回写入组数,非法返回 nil。
    local function groups(str, out)
        if str == "" then return 0 end
        local count = 0
        for part in (str .. ":"):gmatch("([^:]+):") do
            if part:find(".", 1, true) then
                -- 尾部内嵌 IPv4:占两组
                local a, b, c, d = v4_octets(part)
                if not a then return nil end
                out[#out + 1] = string.char(a, b)
                out[#out + 1] = string.char(c, d)
                count = count + 2
            else
                if #part > 4 then return nil end
                local n = tonumber(part, 16)
                if not n then return nil end
                out[#out + 1] = string.char(math.floor(n / 256), n % 256)
                count = count + 1
            end
        end
        return count
    end

    local hs, ts = {}, {}
    local hn = groups(head, hs)
    if not hn then return nil end
    if tail and tail ~= "" then
        local tn = groups(tail, ts)
        if not tn then return nil end
    end

    local total = hn + #ts
    if dz then
        if total > 7 then return nil end -- "::" 至少代表一组全零
        local bytes = {}
        for _, g in ipairs(hs) do bytes[#bytes + 1] = g end
        for _ = 1, 8 - total do bytes[#bytes + 1] = "\0\0" end
        for _, g in ipairs(ts) do bytes[#bytes + 1] = g end
        return table.concat(bytes)
    end
    if total ~= 8 then return nil end
    return table.concat(hs)
end

local function ip_to_int(s)
    return s and v4_to_int(s) or nil
end

local function ip_to_bytes(s)
    return s and v6_to_bytes(s) or nil
end

-- ip_in_cidr:client 是否落在 spec(IP 或 CIDR,IPv4/IPv6 均可)内。
-- 解析失败一律返回 false(宁可多发一次挑战,也不要误放行)。
local function ip_in_cidr(client, spec)
    spec = spec and spec:match("^%s*(.-)%s*$")
    if not spec or spec == "" then return false end
    client = client and client:match("^%s*(.-)%s*$") or ""
    -- 去掉 IPv6  zone 标记与方括号,便于比对
    client = (client:gsub("%%.*$", "")):gsub("^%[(.-)%]$", "%1")

    local base, bits = spec:match("^(.-)/(%d+)$")
    if not base then
        return client:lower() == spec:lower()
    end
    bits = tonumber(bits)
    if not bits then return false end

    local cv4, bv4 = ip_to_int(client), ip_to_int(base)
    if cv4 and bv4 then
        if bits < 0 or bits > 32 then return false end
        if bits == 0 then return true end
        local unit = 2 ^ (32 - bits)
        return math.floor(cv4 / unit) == math.floor(bv4 / unit)
    end

    local cv6, bv6 = ip_to_bytes(client), ip_to_bytes(base)
    if cv6 and bv6 then
        if bits < 0 or bits > 128 then return false end
        return bits_equal(cv6, bv6, bits)
    end
    return false
end

_M.ip_in_cidr = ip_in_cidr -- 导出仅供单测使用

-- ============================================================================
-- 匹配类辅助
-- ============================================================================

-- host 命中:精确域相等;前导点(".d")只命中 d 的子域(与 policy.yaml 的 CEL 完全一致)。
local function host_matched(host, list)
    for _, d in ipairs(list or {}) do
        if d:sub(1, 1) == "." then
            local bare = d:sub(2)
            if #host > #bare and host:sub(-#d) == d then return true end
        elseif host == d then
            return true
        end
    end
    return false
end

-- 路径豁免:末尾 * 当通配去掉后按前缀比;无 * 时要求 URI 路径精确等于或以其为前缀。
-- 统一取 ctx.uri(不含 query),避免 "?x=*" 这类误命中。
local function path_exempt(uri, list)
    for _, p in ipairs(list or {}) do
        local pat = p
        if pat:sub(-1) == "*" then
            pat = pat:sub(1, -2)
        end
        if pat == "" then
            return true
        end
        if uri:sub(1, #pat) == pat then return true end
    end
    return false
end

-- UA 豁免:每行一条正则,忽略大小写。非法正则只告警一次(避免每请求刷日志),
-- 且视为不命中 —— 绝不能因为一条写错的豁免把防护整个打开。
local __bad_pat = {}
local function ua_exempt(ua, list)
    if not ua or ua == "" then return false end
    for _, pat in ipairs(list or {}) do
        if not __bad_pat[pat] then
            -- pcall 在这里是**硬要求**,不是保险: waf.run() 有意不包 pcall(否则 ctx.block
            -- 的 ngx.exit 无法终止请求), 所以本函数一旦 raise 就是整站 500。一条写错的
            -- 豁免正则绝不该把站点干掉。
            -- 注意 ngx.re.find 的第 4 参 ctx 必须是 table(内部取 ctx.pos), 传数字会让
            -- resty.core.regex 直接 raise; 第 5 参 nth 是捕获组序号(number), 不是布尔。
            local ok, from, _, err = pcall(ngx.re.find, ua, pat, "io")
            if not ok then
                -- 此时 from 是 Lua 错误信息
                __bad_pat[pat] = true
                ngx_log(ngx_WARN, "[anubis] exempt_ua pattern unusable: ", pat, ": ", tostring(from))
            elseif err then
                __bad_pat[pat] = true
                ngx_log(ngx_WARN, "[anubis] invalid exempt_ua pattern ", pat, ": ", err)
            elseif from then
                return true
            end
        end
    end
    return false
end

local function ip_exempt(ip, list)
    for _, spec in ipairs(list or {}) do
        if ip_in_cidr(ip, spec) then return true end
    end
    return false
end

-- 事件 detail:拼上站点 ID 与 Anubis 的富化头,便于在态势页一眼看出哪个站点
-- 命中了哪条策略规则。source 不拼这里 —— waf.lua 已经拿 ctx._current_source 作为
-- 事件的 rule 字段入库,重复拼只会把 512 字节额度占满。
local function detail_of(res, kind, site_id)
    -- res.header 的键是**小写**的(与 ngx.resp.get_headers() 同源)。写成 "X-Anubis-Rule"
    -- 会静默取到 nil,事件 detail 就退化成 "observe#1://" —— 富化信息全丢但不报错,
    -- 是最难发现的一类 bug。故两个大小写形式都试。
    local h = res and res.header or {}
    local function hdr(name)
        return h[name] or h[name:lower()] or ""
    end
    local d = kind .. "#" .. tostring(site_id or 0) .. ":"
        .. hdr("X-Anubis-Rule") .. "/"
        .. hdr("X-Anubis-Action") .. "/" .. hdr("X-Anubis-Status")
    if #d > 512 then d = d:sub(1, 512) end
    return d
end

-- ============================================================================
-- 主入口
-- ============================================================================

-- check 返回 false(放行/继续下一条规则)或 waf.RULE_BLOCK, detail。
-- 短路原因都写进事件 detail,排障时能看到「为什么这个请求没被挑战」。
function _M.check(opts)
    opts = opts or {}
    local mode = opts.mode or "off"
    if mode ~= "observe" and mode ~= "enforce" then return false end

    -- 1) 限域:多站点共用一个引擎时互不干扰。
    local host = ctx and ctx.host or ngx_var.host or ""
    host = ctx and ctx.toLower(host) or string.lower(host or "")
    if not host_matched(host, opts.domains) then return false end

    -- 2) HTTPS 前提:Anubis 的 http.SetCookie 无条件带 Secure(默认 true),
    --    纯 HTTP 站点下发挑战会让浏览器丢 Cookie → 无限挑战循环。
    if opts.require_https and ngx_var.scheme ~= "https" then
        waf_mod.log_event("skip_insecure_scheme#" .. tostring(opts.site_id or 0), "challenge")
        return false
    end

    -- 3) 协议类豁免(内置、不可配):这些客户端根本没法解 PoW。
    if ngx_var.http_upgrade and ngx_var.http_upgrade ~= "" then return false end
    if ngx_var.request_method == "OPTIONS" then return false end

    -- 4) 用户豁免表。
    local uri = (ctx and ctx.uri) or ngx_var.uri or ""
    if path_exempt(uri, opts.exempt_paths) then return false end
    if ua_exempt(ngx_var.http_user_agent, opts.exempt_ua) then return false end
    if ip_exempt(ngx_var.remote_addr, opts.exempt_ip) then return false end

    -- 5) 认证子请求。vars 依赖 anubis_locations.conf 里的 server 级 set 声明。
    local res = ngx.location.capture(CHECK_URI, {
        method = ngx.HTTP_GET,
        vars = { anubis_orig_uri = ngx_var.request_uri or ngx_var.uri },
    })
    local st = res and tonumber(res.status) or 0

    if res == nil or st == 0 then
        -- Anubis 不可达:默认 fail-open,否则退化为「引擎挂 = 站点不可用」不可接受。
        if opts.fail_open ~= false then
            waf_mod.log_event("anubis_unavailable:capture_failed#" .. tostring(opts.site_id or 0), "challenge")
            return false
        end
        return waf_mod.RULE_BLOCK, "anubis_unavailable:capture_failed#" .. tostring(opts.site_id or 0)
    end

    if st >= 200 and st < 300 then return false end

    if st == 401 then
        -- 需要挑战。观察模式只记录不拦截,用于上线前评估误伤面。
        if mode == "observe" then
            waf_mod.log_event(detail_of(res, "observe", opts.site_id), "challenge")
            return false
        end
        waf_mod.log_event(detail_of(res, "challenge", opts.site_id), "challenge")
        -- 307 保留方法与请求体:表单 POST 解完挑战能原样重放。
        local redir = ngx_var.scheme .. "://" .. (ngx_var.http_host or ngx_var.host or "")
            .. (ngx_var.request_uri or ngx_var.uri or "")
        return ngx.redirect((opts.challenge_uri or DEFAULT_CHALLENGE_URI)
            .. "?redir=" .. ngx.escape_uri(redir), 307)
    end

    if st == 403 then
        return waf_mod.RULE_BLOCK, detail_of(res, "deny", opts.site_id)
    end

    -- 其它 5xx / 未知:按不可达处理,同样受 fail_open 约束(不拿引擎故障去惩罚正常用户)。
    if opts.fail_open ~= false then
        waf_mod.log_event("anubis_unavailable:" .. tostring(st) .. "#" .. tostring(opts.site_id or 0), "challenge")
        return false
    end
    return waf_mod.RULE_BLOCK, "anubis_unavailable:" .. tostring(st) .. "#" .. tostring(opts.site_id or 0)
end

return _M
