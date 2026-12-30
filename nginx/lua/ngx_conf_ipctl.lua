-- ngx_conf_ipctl.lua —— 受控解封入口(需求 4)。仅 127.0.0.0/8 可达(location 已 allow/deny)。
--
-- 请求:POST JSON {"action":"unban","ip":"1.2.3.4"}
-- 效果:清掉该 IP 在 kvdb 里的所有 om-cc-*-<ip> 封禁键(解除 CC 封禁),
--       并删除 ipblock 里的裸 IP 拦截计数(消除高频风险),两者同时生效。
-- 说明:这里只动引擎内存态,与永久黑名单(ip_list.json)无关 —— 若要把某 IP
--       转永久黑名单,应走后台「IP 名单」新增 black 条目,由 SyncIpList 落文件。

local cjson = require("cjson.safe")

local function reply(code, obj)
    ngx.status = code
    ngx.header["Content-Type"] = "application/json"
    ngx.print(cjson.encode(obj or {}))
    return ngx.exit(code)
end

ngx.req.read_body()
local body = ngx.req.get_body_data()
if not body or body == "" then
    return reply(ngx.HTTP_BAD_REQUEST, { ok = false, error = "empty body" })
end

local data = cjson.decode(body)
if type(data) ~= "table" then
    return reply(ngx.HTTP_BAD_REQUEST, { ok = false, error = "invalid json" })
end

local action = data.action
local ip = data.ip
if type(ip) ~= "string" or ip == "" then
    return reply(ngx.HTTP_BAD_REQUEST, { ok = false, error = "missing ip" })
end

if action ~= "unban" then
    return reply(ngx.HTTP_BAD_REQUEST, { ok = false, error = "unknown action" })
end

local kv = ngx.shared.kvdb
local ipblock = ngx.shared.ipblock or kv

local removed = 0
-- CC 封禁键形如 om-cc-<siteId>-<ip>;IP 可能含 '.',用普通字符串比对而非模式匹配。
for _, key in ipairs(kv:get_keys(0)) do
    local tail = key:match("^om%-cc%-%d+%-(.+)$")
    if tail == ip then
        kv:delete(key)
        removed = removed + 1
    end
end

-- 清高频风险计数(裸 IP 键)。
ipblock:delete(ip)

return reply(ngx.HTTP_OK, { ok = true, ip = ip, removed = removed })
