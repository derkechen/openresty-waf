-- om.init_worker 会加载 GeoIP(libmaxminddb)。单镜像环境可能未装该库或无 geoip.mmdb,
-- 这里用 pcall 兜底:地理统计属可选能力,其失败绝不能阻断 worker 启动(否则反代/WAF 全挂)。
local om_ok, om_err = pcall(function() require("om").init_worker() end)
if not om_ok then
    ngx.log(ngx.WARN, "om.init_worker skipped: ", tostring(om_err))
end

-- 加载 OM 同步器渲染到 lua/om_waf/ 下的 uuWAF 风格规则(reload 时热更新)。
pcall(require, "waf")
if package.loaded["waf"] then
    require("waf").load()
end

