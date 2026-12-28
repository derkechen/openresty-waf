<template>
  <Crud
    ref="crud"
    title="自定义规则"
    add-label="新增规则"
    hint="规则遵循 uuWAF Lua DSL,在请求(access)阶段执行并自动限域到所属策略绑定的站点域名;命中 return waf.RULE_BLOCK 或调用 waf.block() 即拦截。可用:waf.uri / waf.ip / waf.host / waf.method / waf.args / waf.ipCache / waf.ipBlock / waf.pmMatch / waf.inArray / waf.toLower / waf.startWith / waf.endWith / waf.getVar / waf.RULE_BLOCK。首启动已自动播种 30+ 条参考规则([uuWAF 移植] / [注入] / [扫描器] / [敏感文件] / [Webshell] / [协议] / [框架] / [访问控制]),默认全部关闭,可在列表中直接开关。"
    empty-hint="当前列表为空。如果从未启动过服务,首启动会自动播种 30+ 条参考规则到「默认策略」下;若已有其它策略但未看到它们,请确认「默认策略」是否存在,或直接从右上「新增规则」创建。"
    data-key="rules"
    :columns="columns"
    :fields="fields"
    :defaults="{ enabled: false, stage: 'request', threat_level: 'medium' }"
    :api-list="api.getWafRules"
    :api-add="api.addWafRule"
    :api-update="api.setWafRule"
    :api-del="api.delWafRules"
    :validator="validator"
    @flash="$emit('flash', $event)"
    @loaded="onLoaded"
  >
    <template #toolbar="{ refresh }">
      <button class="btn ghost sm" style="margin-right: 8px" @click="refresh">刷新策略选项</button>
    </template>
  </Crud>
</template>

<script>
import Crud from '../../components/Crud.vue'
import { api } from '../../api'

// 快速插入模板:按钮点击后把 Lua 片段填到"Lua 规则内容"textarea。
// replace=false 表示若已有内容则追加,replace=true 直接覆盖。
const TEMPLATES = [
  {
    label: '拦截 /admin 路径',
    replace: false,
    content: `-- 拦截所有访问 /admin 前缀的请求(演示 waf.startWith + RULE_BLOCK)
if waf.startWith(waf.uri, "/admin/") then
    return waf.RULE_BLOCK, "禁止访问后台"
end
return false`,
  },
  {
    label: '限制 User-Agent',
    replace: false,
    content: `-- 拉黑指定 UA(演示 waf.getVar + waf.pmMatch)
local ua = waf.toLower((waf.getVar and waf.getVar("http_user_agent")) or "")
local bad = { "sqlmap", "nikto", "masscan", "zgrab" }
if waf.pmMatch(ua, bad) then
    return waf.RULE_BLOCK, "恶意 UA:" .. ua
end
return false`,
  },
  {
    label: 'IP 频率封禁',
    replace: false,
    content: `-- 60 秒窗口内同一 IP 请求超 300 次即封禁 5 分钟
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
return false`,
  },
  {
    label: '空白模板',
    replace: true,
    content: `-- 自定义规则最小骨架(未命中请显式 return false,否则会阻断所有请求)
-- 可用:waf.uri / waf.ip / waf.host / waf.method / waf.args /
--       waf.ipCache / waf.ipBlock / waf.pmMatch / waf.inArray /
--       waf.toLower / waf.startWith / waf.endWith / waf.block / waf.RULE_BLOCK
return false`,
  },
]

export default {
  components: { Crud },
  emits: ['flash'],
  data() {
    return {
      api,
      columns: [
        { key: 'id', label: '#' },
        { key: 'name', label: '名称' },
        { key: 'policy_id', label: '策略 #' },
        { key: 'threat_level', label: '威胁级' },
        { key: 'enabled', label: '启用', type: 'bool' },
        { key: 'content', label: '内容', type: 'code' },
      ],
      fields: [
        {
          key: 'policy_id',
          label: '所属策略',
          type: 'select',
          options: [],
          required: true,
          section: '基本信息',
          help: '规则必须挂在一个策略下,策略再通过「站点防护绑定」应用到站点。若下拉为空,请先去「防护策略」新建。',
        },
        { key: 'name', label: '规则名称', required: true, section: '基本信息', placeholder: '如:拦截 /admin 后台' },
        {
          key: 'threat_level',
          label: '威胁等级',
          type: 'select',
          section: '基本信息',
          options: [
            { label: '低', value: 'low' },
            { label: '中', value: 'medium' },
            { label: '高', value: 'high' },
          ],
        },
        { key: 'enabled', label: '启用', type: 'bool', section: '基本信息', help: '关闭时不会渲染到引擎,便于保存草稿。' },
        {
          key: 'content',
          label: 'Lua 规则内容',
          type: 'textarea',
          required: true,
          section: '规则脚本',
          templates: TEMPLATES,
          placeholder:
            'if waf.startWith(waf.uri, "/admin/") then\n    return waf.RULE_BLOCK, "禁止访问后台"\nend\nreturn false',
          help:
            '引擎仅在 access 阶段执行。命中拦截请 <code>return waf.RULE_BLOCK</code>,放行请 <code>return false</code>。' +
            ' 需要直接切断连接可用 <code>return waf.block(true)</code>。规则会自动被限定在所属策略绑定的站点域名上。',
        },
      ],
    }
  },
  methods: {
    onLoaded(r) {
      const p = this.fields.find((f) => f.key === 'policy_id')
      if (p) p.options = (r && r.policy_options) || []
    },
    // 业务级校验:与后端保持一致(policy_id 必须存在且不为 0)。
    validator(form) {
      if (!form.policy_id) return '请选择所属策略'
      if (!form.name || !String(form.name).trim()) return '请填写规则名称'
      if (!form.content || !String(form.content).trim()) return '请填写 Lua 规则内容'
      return ''
    },
  },
}
</script>
