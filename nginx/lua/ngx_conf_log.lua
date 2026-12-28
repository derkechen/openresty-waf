require("om").log()

-- uuWAF 融合:统计 4xx/5xx 响应,供「高频错误防护」等规则在后续请求里前置封禁。
-- 单独 pcall,避免个别环境缺少 waf 模块时影响主日志逻辑。
local wok, werr = pcall(function() require("waf").on_log() end)
if not wok then
    ngx.log(ngx.WARN, "waf.on_log skipped: ", tostring(werr))
end

