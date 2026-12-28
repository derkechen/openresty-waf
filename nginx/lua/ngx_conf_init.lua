local cjson = require("cjson.safe")

collectgarbage("collect")

-- cfg.json 由控制面在需要时生成;单镜像首启可能不存在,这里容错为空配置,
-- 避免 init_by_lua 在文件缺失时抛错导致 openresty 无法启动/热载。
local cfg = {}
local f = io.open("/opt/om/nginx/lua/cfg.json", "r")
if f then
    local content = f:read("*a")
    f:close()
    cfg = cjson.decode(content) or {}
end

-- init modules
local ok, res
ok, res = pcall(require, "om")
if not ok then
  error("require failed: " .. tostring(res))
else
  res.set_config(cfg)
end
