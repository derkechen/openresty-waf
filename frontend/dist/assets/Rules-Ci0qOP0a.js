import{C as i}from"./Crud-REulqWXX.js";import{_ as s,m as f,q as c,h as d,p as u,o as p,a as w}from"./index-CDB1Z4Y3.js";const h=[{label:"拦截 /admin 路径",replace:!1,content:`-- 拦截所有访问 /admin 前缀的请求(演示 waf.startWith + RULE_BLOCK)
if waf.startWith(waf.uri, "/admin/") then
    return waf.RULE_BLOCK, "禁止访问后台"
end
return false`},{label:"限制 User-Agent",replace:!1,content:`-- 拉黑指定 UA(演示 waf.getVar + waf.pmMatch)
local ua = waf.toLower((waf.getVar and waf.getVar("http_user_agent")) or "")
local bad = { "sqlmap", "nikto", "masscan", "zgrab" }
if waf.pmMatch(ua, bad) then
    return waf.RULE_BLOCK, "恶意 UA:" .. ua
end
return false`},{label:"IP 频率封禁",replace:!1,content:`-- 60 秒窗口内同一 IP 请求超 300 次即封禁 5 分钟
local sh = waf.ipCache
local key = "custom-cc-" .. waf.ip
local c, f = sh:get(key)
if not c then
    sh:set(key, 1, 60, 1)
else
    if f == 2 then return waf.block(true) end
    sh:incr(key, 1)
    if c + 1 >= 300 then
        sh:set(key, c + 1, 300, 2)
        return waf.RULE_BLOCK, "自定义频率封禁"
    end
end
return false`},{label:"空白模板",replace:!0,content:`-- 自定义规则最小骨架(未命中请显式 return false,否则会阻断所有请求)
-- 可用:waf.uri / waf.ip / waf.host / waf.method / waf.args /
--       waf.ipCache / waf.ipBlock / waf.pmMatch / waf.inArray /
--       waf.toLower / waf.startWith / waf.endWith / waf.block / waf.RULE_BLOCK
return false`}],m={components:{Crud:i},emits:["flash"],data(){return{api:d,columns:[{key:"id",label:"#"},{key:"name",label:"名称"},{key:"policy_id",label:"策略 #"},{key:"threat_level",label:"威胁级"},{key:"enabled",label:"启用",type:"bool"},{key:"content",label:"内容",type:"code"}],fields:[{key:"policy_id",label:"所属策略",type:"select",options:[],required:!0,section:"基本信息",help:"规则必须挂在一个策略下,策略再通过「站点防护绑定」应用到站点。若下拉为空,请先去「防护策略」新建。"},{key:"name",label:"规则名称",required:!0,section:"基本信息",placeholder:"如:拦截 /admin 后台"},{key:"threat_level",label:"威胁等级",type:"select",section:"基本信息",options:[{label:"低",value:"low"},{label:"中",value:"medium"},{label:"高",value:"high"}]},{key:"enabled",label:"启用",type:"bool",section:"基本信息",help:"关闭时不会渲染到引擎,便于保存草稿。"},{key:"content",label:"Lua 规则内容",type:"textarea",required:!0,section:"规则脚本",templates:h,placeholder:`if waf.startWith(waf.uri, "/admin/") then
    return waf.RULE_BLOCK, "禁止访问后台"
end
return false`,help:"引擎仅在 access 阶段执行。命中拦截请 <code>return waf.RULE_BLOCK</code>,放行请 <code>return false</code>。 需要直接切断连接可用 <code>return waf.block(true)</code>。规则会自动被限定在所属策略绑定的站点域名上。"}]}},methods:{onLoaded(e){const t=this.fields.find(n=>n.key==="policy_id");t&&(t.options=e&&e.policy_options||[])},validator(e){return e.policy_id?!e.name||!String(e.name).trim()?"请填写规则名称":!e.content||!String(e.content).trim()?"请填写 Lua 规则内容":"":"请选择所属策略"}}},b=["onClick"];function y(e,t,n,L,a,r){const o=u("Crud");return p(),f(o,{ref:"crud",title:"自定义规则","add-label":"新增规则",hint:"规则遵循 uuWAF Lua DSL,在请求(access)阶段执行并自动限域到所属策略绑定的站点域名;命中 return waf.RULE_BLOCK 或调用 waf.block() 即拦截。可用:waf.uri / waf.ip / waf.host / waf.method / waf.args / waf.ipCache / waf.ipBlock / waf.pmMatch / waf.inArray / waf.toLower / waf.startWith / waf.endWith / waf.getVar / waf.RULE_BLOCK。首启动已自动播种 30+ 条参考规则([uuWAF 移植] / [注入] / [扫描器] / [敏感文件] / [Webshell] / [协议] / [框架] / [访问控制]),默认全部关闭,可在列表中直接开关。","empty-hint":"当前列表为空。如果从未启动过服务,首启动会自动播种 30+ 条参考规则到「默认策略」下;若已有其它策略但未看到它们,请确认「默认策略」是否存在,或直接从右上「新增规则」创建。","data-key":"rules",columns:a.columns,fields:a.fields,defaults:{enabled:!1,stage:"request",threat_level:"medium"},"api-list":a.api.getWafRules,"api-add":a.api.addWafRule,"api-update":a.api.setWafRule,"api-del":a.api.delWafRules,validator:r.validator,onFlash:t[0]||(t[0]=l=>e.$emit("flash",l)),onLoaded:r.onLoaded},{toolbar:c(({refresh:l})=>[w("button",{class:"btn ghost sm",style:{"margin-right":"8px"},onClick:l},"刷新策略选项",8,b)]),_:1},8,["columns","fields","api-list","api-add","api-update","api-del","validator","onLoaded"])}const C=s(m,[["render",y]]);export{C as default};
