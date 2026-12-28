-- waf.lua —— 将 uuWAF 开源规则引擎并入 openresty-manager 自身 OpenResty 的适配层。
--
-- 背景:官方 uusec/waf 镜像绑定 MySQL 且管理后台闭源。为满足"SQLite、去 MySQL、
-- Actions 单镜像部署"的融合目标,这里用一个精简引擎直接执行 OM 同步器渲染出的
-- uuWAF 风格规则文件(见 docs/api 的 waf.* DSL),状态复用 OM 已有的
-- ngx.shared.kvdb(SQLite 侧的真实来源在 Go 控制面,这里只做数据面拦截)。
--
-- 能力边界(务必知悉):此路径覆盖 uuWAF 的开源 Lua 规则 DSL(含 anti-cc 样例写法),
-- 不含闭源镜像里的语义/AI/RASP 引擎。若需完整 uuWAF 产品能力,须保留其 MySQL 后台。

local ngx = ngx
local ngx_var = ngx.var
local ngx_log = ngx.log
local ngx_WARN = ngx.WARN

local _M = {
    RULE_BLOCK = 1,
    RULE_REDIRECT = 2,
}

local kv = ngx.shared.kvdb
local ipblock = ngx.shared.ipblock or kv

-- 请求上下文与工具函数,暴露给规则脚本(全局 waf)。
local ctx = {
    RULE_BLOCK = _M.RULE_BLOCK,
    RULE_REDIRECT = _M.RULE_REDIRECT,
    ipCache = kv,
    -- ipBlock:独立的 IP 计数容器,用于「高频攻击/高频错误」这类基于历史命中数的规则。
    -- 由本文件的 _M.run()(命中拦截)与 _M.on_log()(4xx/5xx 响应)共同维护。
    ipBlock = ipblock,
    toLower = function(s)
        return s and string.lower(s) or ""
    end,
    startWith = function(s, prefix)
        if not s or not prefix then return false end
        return string.sub(s, 1, #prefix) == prefix
    end,
    endWith = function(s, suffix)
        if not s or not suffix then return false end
        local rev = #s - #suffix + 1
        return rev >= 1 and string.sub(s, rev) == suffix
    end,
    -- pmMatch:subject 包含 patterns 中任意一项即返回 true(uuWAF 常见用法)。
    pmMatch = function(subject, patterns)
        if not subject or type(patterns) ~= "table" then return false end
        for _, p in ipairs(patterns) do
            if p and #p > 0 and string.find(subject, p, 1, true) then
                return true
            end
        end
        return false
    end,
    -- inArray:线性查找,uuWAF 高频错误规则中判断 status 是否在允许集合内。
    inArray = function(needle, arr)
        if type(arr) ~= "table" then return false end
        for _, v in ipairs(arr) do
            if v == needle then return true end
        end
        return false
    end,
    getVar = function(name)
        return ngx_var[name]
    end,
    block = function(silent)
        -- silent 为 true 时不记录日志、直接切断;否则返回 403。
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
                rules[#rules + 1] = chunk
            else
                ngx_log(ngx_WARN, "waf: load rule failed: ", file, " ", err)
            end
        end
    end
    f:close()
    return #rules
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
    _G.waf = ctx

    for i = 1, #rules do
        local res = rules[i]()
        if res == _M.RULE_BLOCK then
            -- 累计「本 IP 被规则拦截的次数」,供「高频攻击防护」等跨请求规则使用。
            -- 键名与 uuWAF 保持直觉一致:直接使用 IP,窗口 1 小时。
            if ctx.ip ~= "" then
                pcall(function() ipblock:incr(ctx.ip, 1, 0, 3600) end)
            end
            return ctx.block(false)
        end
    end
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
