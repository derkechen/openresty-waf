local ngx = ngx
local ngx_log = ngx.log
local ngx_err = ngx.ERR
local ngx_var = ngx.var
local echo = ngx.print
local str_find = string.find
local str_format = string.format
local str_sub = string.sub
local util = require("util")
local cjson = require("cjson.safe")

local _M = {}

local config, geo_ip

local function init_mmdb()
    local err
    local mmdb = require("mmdb")
    geo_ip, err = mmdb.load_database("/opt/om/nginx/geoip.mmdb")
    if not geo_ip then
        ngx_log(ngx_err, err)
    end
end

function _M.set_config(new_config)
    config = new_config
end

-- ip_info 为 WAF 事件日志提供一个安全的 geoip 查询入口,
-- 避免把 geo_ip 向上暴露为全局。mmdb 未加载时返回空。
-- 需求 1:额外返回 province、city(旧调用方取前两个返回值不受影响)。
function _M.ip_info(ip)
    if not geo_ip or not ip or ip == "" then
        return "", "", "", ""
    end
    local ok, iso, country, province, city = pcall(util.ip2loc, geo_ip, ip, "zh-CN")
    if not ok then
        return "", "", "", ""
    end
    return iso or "", country or "", province or "", city or ""
end

function _M.init_worker()
    init_mmdb()
end

function _M.stats()
    local db = ngx.shared.kvdb
    local t = ngx_var.arg_t

    if t and t == "s" then
        -- 传入 0 代表不限个数;默认 LuaJIT 实现会回返前 1024 个 key,面对
        -- 小时/分钟/地域/uniq 多类键时会遗漏。小量部署下 OK,大流量时建议提高 shdict 容量。
        local keys = db:get_keys(0)
        local req = {}
        local geo = {}
        for _, key in ipairs(keys) do
            if str_find(key, "req:", 1, true) == 1 then
                req[str_sub(key, 5)] = db:get(key)
            elseif str_find(key, "geo:", 1, true) == 1 then
                geo[str_sub(key, 5)] = db:get(key)
            end
        end
        local day = ngx.today():gsub("%-", "")
        local reqm = {}
        for _, key in ipairs(keys) do
            if str_find(key, "reqm:", 1, true) == 1 then
                reqm[str_sub(key, 6)] = db:get(key)
            end
        end
        -- 需求 4:系统封禁快照。
        --   banned ← kvdb 中 om-cc-<site>-<ip> 且 flags==2(CC 已封禁),expire 为绝对到期秒;
        --   risk   ← ipblock 中裸 IP 拦截计数达阈值(高频风险,尚未硬封禁)。
        local banned = {}
        local nb = 0
        for _, key in ipairs(keys) do
            if str_find(key, "om-cc-", 1, true) == 1 then
                local c, f, exp = db:get(key)
                if f == 2 and c ~= nil then
                    local ip = key:match("^om%-cc%-%d+%-((.+))$")
                    if ip and ip ~= "" then
                        nb = nb + 1
                        banned[nb] = { ip = ip, reason = "cc", expire = exp or 0, count = c }
                        if nb >= 500 then break end
                    end
                end
            end
        end

        local RISK_THRESHOLD = 20
        local ipb = ngx.shared.ipblock or db
        local risk = {}
        local rk = ipb:get_keys(0)
        -- 裸 IP 键=waf.run 拦截计数;IPv4 为数字+点,IPv6 为十六进制+冒号。
        -- 带前缀的键("e-<ip>" 等)含 '-'/字母,不会落入下面两个模式。
        for _, key in ipairs(rk) do
            local is_ip = key:match("^[%d%.]+$") ~= nil or key:match("^[%x:]+$") ~= nil
            if is_ip then
                local c, _, exp = ipb:get(key)
                if type(c) == "number" and c >= RISK_THRESHOLD then
                    risk[#risk + 1] = { ip = key, count = c, expire = exp or 0 }
                end
            end
        end
        table.sort(risk, function(a, b) return (a.count or 0) > (b.count or 0) end)
        if #risk > 500 then
            local trimmed = {}
            for i = 1, 500 do trimmed[i] = risk[i] end
            risk = trimmed
        end

        -- req 是小时粒度 map({["HH"]=cnt}),不是累计总数;累计总数存在纯 "req" 键
        -- (见 _M.log 里的 db:incr("req", 1, 0),无 TTL)。纯键不以 "req:" 开头,
        -- 不会落入上面的小时 map 收集,这里单独取出来以 req_total 透传给态势页。
        local data = cjson.encode({
            req = req, reqm = reqm, geo = geo, uniq = db:get("uq:" .. day) or 0,
            req_total = db:get("req") or 0,
            banned = banned, risk = risk,
        })
        echo(data)
    else
        local c = db:get("req")
        c = c or 0
        echo(tostring(c))
    end
end

function _M.log()
    -- 子请求(如 WAF 人机验证的 /__anubis_check)不是独立访问,
    -- 计入会让 req/reqm/geo/独立访客重复统计。
    if ngx_var.is_subrequest == "1" then return end
    if ngx_var.remote_addr == "127.0.0.1" then
        return
    end
    
    local db = ngx.shared.kvdb
    db:incr("req", 1, 0)
    -- 需求 3:小时计数键统一用 UTC 时钟(与分钟键 reqm、Go 侧拼桶一致),消除小时粒度错位。
    local m, err = ngx.re.match(ngx.utctime(), [[^\d{4}-\d{2}-\d{2}\s+(\d{2}):\d{2}:\d{2}$]], "jo")
    if err then
        ngx_log(ngx_err, str_format("could not match utctime: %s", err))
    end
    db:incr("req:" .. m[1], 1, 0, 43200)

    -- 分钟粒度请求计数,给态势页 timeseries 用。日+时+分为键,1 天多 TTL。
    local minute = ngx.utctime():sub(1, 16)  -- "YYYY-MM-DD HH:MM"
    db:incr("reqm:" .. minute, 1, 0, 90000)

    -- 当日独立访客计数：以“日+IP”为键的 setnx 成功时才 incr,保证一个 IP 一天只计一次。
    -- 24h 的 TTL 够自然日滑动;计数键本身给 48h,避免跨天读不到。仅供 dashboard 使用。
    local day = ngx.today():gsub("%-", "")
    local added = db:add("uq:" .. day .. ":" .. ngx_var.remote_addr, 1, 86400)
    if added then
        db:incr("uq:" .. day, 1, 0, 172800)
    end

    local iso_code = util.ip2loc(geo_ip, ngx_var.remote_addr)
    if iso_code and iso_code ~= "" then
        db:incr("geo:" .. iso_code, 1, 0)
    end
end

return _M
