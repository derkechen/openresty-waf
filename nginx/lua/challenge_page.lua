-- nginx/lua/challenge_page.lua —— /.om-challenge/ 的入口(content_by_lua_file)。
--
-- 真正的实现放在同目录的 om_challenge_page.lua 模块里,这里刻意只做一次转发:
-- *_by_lua_file 的 chunk 每个请求都会重新执行一遍,若把 worker 级缓存放进来就会
-- 每请求归零,"1 秒 TTL 缓存" 名存实亡。模块的 local 才是 worker 级持久态。
require("om_challenge_page").main()
