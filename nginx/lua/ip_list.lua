-- ip_list.lua —— IP 黑白名单热加载(需求 4)。
--
-- 数据来源:Go 控制面 SyncIpList 渲染的 ip_list.json(写在引擎 lua/ 根目录,不在
-- om_waf/ 子树内,避免被规则下发的 pruneDir 误删)。结构:
--   {"version","updated","white":["1.2.3.4","10.0.0.0/8"],"black":[...]}
--
-- 生效方式:每个 worker 在 init_worker 起一个 3 秒定时器 reload(),按内容变化重建
-- 本 worker 缓存;命中判定在 waf.run 顶部前置执行 —— 全程不 reload nginx。
--
-- 失败即 fail-open:文件缺失/损坏/解析失败一律视为空名单(不拦截),绝不因名单层
-- 出问题而阻断正常流量。缓存为 worker 本地,增删改最长 3 秒内全面生效。

local ngx = ngx
local ngx_log = ngx.log
local ngx_WARN = ngx.WARN

local cjson_ok, cjson = pcall(require, "cjson.safe")
-- 复用 anubis 的 ip_in_cidr(IPv4/IPv6/CIDR 匹配)。缺失时退化为仅精确匹配。
-- 关键:必须"惰性"require,绝不能在模块顶层 require("anubis")。因为 waf.lua 在自身
-- 顶层 require("ip_list"),而 anubis.lua 顶层又 require("waf");若在 ip_list 顶层就
-- require anubis,会在 waf 尚未加载完时形成 waf→ip_list→anubis→waf 的 require 环。
-- 即便用 pcall 吞掉错误,LuaJIT 仍会把 package.loaded["anubis"] 永久留在"加载失败"
-- 哨兵态,导致人机验证规则 human-<site>.lua 后续 require("anubis") 全部报
-- "loop or previous error" → 正常请求 500。放到 match 首次执行时(请求阶段,waf
-- 已加载完)再解析,即可彻底避开该环,且仍能复用 anubis.ip_in_cidr。
local ip_in_cidr_cache -- nil=未解析,false=本环境不可用,函数=可用
local function get_ip_in_cidr()
    if ip_in_cidr_cache ~= nil then
        return ip_in_cidr_cache or nil
    end
    local ok, anubis = pcall(require, "anubis")
    if ok and anubis and anubis.ip_in_cidr then
        ip_in_cidr_cache = anubis.ip_in_cidr
    else
        ip_in_cidr_cache = false
    end
    return ip_in_cidr_cache or nil
end

local IP_LIST_PATH = "/opt/om/nginx/lua/ip_list.json"

local _M = {}

-- 每 worker 一份缓存:精确集用哈希表 O(1),CIDR 用线性数组(量小,逐条过)。
local cache = {
    white_exact = {}, white_cidr = {},
    black_exact = {}, black_cidr = {},
    has_white = false, has_black = false,
}
local last_raw = nil -- 上次成功解析的原始内容,用于判断是否需要重建(内容比对)

-- build:把已解码的 white/black 数组拆成精确集 + CIDR 数组,整体替换 cache(避免半更新)。
local function build(raw)
    local obj
    if cjson_ok and cjson then
        obj = cjson.decode(raw)
    end
    local white_exact, white_cidr = {}, {}
    local black_exact, black_cidr = {}, {}
    local has_white, has_black = false, false

    local function absorb(list, exact, cidrs)
        if type(list) ~= "table" then return end
        for _, v in ipairs(list) do
            if type(v) == "string" and v ~= "" then
                if v:find("/", 1, true) then
                    cidrs[#cidrs + 1] = v
                else
                    exact[v:lower()] = true
                end
            end
        end
    end

    if type(obj) == "table" then
        absorb(obj.white, white_exact, white_cidr)
        absorb(obj.black, black_exact, black_cidr)
        has_white = next(white_exact) ~= nil or #white_cidr > 0
        has_black = next(black_exact) ~= nil or #black_cidr > 0
    end

    cache = {
        white_exact = white_exact, white_cidr = white_cidr,
        black_exact = black_exact, black_cidr = black_cidr,
        has_white = has_white, has_black = has_black,
    }
end

-- read_file:整份读入小 JSON;不存在返回 nil(交由 fail-open 清空名单)。
local function read_file(path)
    local f = io.open(path, "r")
    if not f then return nil end
    local data = f:read("*a")
    f:close()
    return data
end

-- reload:读文件,内容变了才重建缓存。定时器回调与手动调用共用。
function _M.reload()
    local ok, err = pcall(function()
        local raw = read_file(IP_LIST_PATH)
        if raw == nil then
            -- 文件缺失:若此前有内容则清空,否则保持,避免无谓重建。
            if last_raw ~= nil then
                last_raw = nil
                build("")
            end
            return
        end
        if raw == last_raw then return end -- 内容未变:零解析
        last_raw = raw
        build(raw)
    end)
    if not ok then
        ngx_log(ngx_WARN, "ip_list.reload failed: ", tostring(err))
    end
end

local function match_set(ip, exact, cidrs)
    if exact[ip] then return true end
    if #cidrs > 0 then
        local ip_in_cidr = get_ip_in_cidr()
        if ip_in_cidr then
            for i = 1, #cidrs do
                if ip_in_cidr(ip, cidrs[i]) then return true end
            end
        end
    end
    return false
end

-- match(ip):返回 "white" | "black" | nil。白名单优先(放行语义更强,且要求跳过全部规则)。
function _M.match(ip)
    if not ip or ip == "" then return nil end
    if not cache.has_white and not cache.has_black then return nil end
    local low = ip:lower()
    if cache.has_white and match_set(low, cache.white_exact, cache.white_cidr) then
        return "white"
    end
    if cache.has_black and match_set(low, cache.black_exact, cache.black_cidr) then
        return "black"
    end
    return nil
end

-- start:worker 内起 3 秒热加载定时器。首次先同步加载一次,避免刚启动 3 秒空窗。
function _M.start()
    _M.reload()
    if not ngx.timer or not ngx.timer.every then return end
    local ok, err = ngx.timer.every(3, _M.reload)
    if not ok then
        ngx_log(ngx_WARN, "ip_list timer start failed: ", tostring(err))
    end
end

-- 暴露给单测:强制重建缓存并返回当前缓存摘要。
function _M._inspect()
    return cache
end

-- 暴露给单测:直接用给定 JSON 内容重建缓存,绕过磁盘。供 resty 命令行下
-- 对 match 的白/黑/CIDR/IPv6 语义做纯逻辑断言(test/scripts/ip_list_selftest.lua),
-- 不触碰生产 ip_list.json,也不依赖 nginx 运行时。生产调用路径永远走 reload()。
function _M._reset(raw)
    last_raw = raw
    build(raw)
end

_M.IP_LIST_PATH = IP_LIST_PATH

return _M
