<template>
  <Crud
    ref="crud"
    title="自定义规则"
    add-label="新增规则"
    hint="支持两种规则类型:Lua(uuWAF 风格脚本,高级用户)和 DSL(声明式 matcher/action JSON,推荐运维使用)。首启动会自动播种 30+ 条 Lua 参考规则 + 6 条 DSL 示例,默认全部关闭,按需启用。"
    empty-hint="当前列表为空。如果从未启动过服务,首启动会自动播种参考规则到「默认策略」下;若已有其它策略但未看到它们,请确认「默认策略」是否存在,或直接从右上「新增规则」创建。"
    data-key="rules"
    :columns="columns"
    :fields="fields"
    :defaults="{ enabled: false, stage: 'request', threat_level: 'medium', kind: 'lua' }"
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

// Lua 快速插入模板。
const LUA_TEMPLATES = [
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
    content: `-- 拉黑指定 UA(演示 waf.toLower + waf.pmMatch)
local ua = waf.toLower(waf.userAgent or "")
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
    content: `-- 自定义 Lua 规则最小骨架(未命中请显式 return false,否则会阻断所有请求)
-- 可用:waf.uri / waf.ip / waf.host / waf.method / waf.args / waf.userAgent /
--       waf.queryString / waf.form / waf.reqHeaders /
--       waf.ipCache / waf.ipBlock / waf.rgxMatch / waf.pmMatch / waf.inArray /
--       waf.urlDecode / waf.htmlEntityDecode / waf.kvFilter / waf.jsonFilter /
--       waf.toLower / waf.startWith / waf.endWith / waf.block / waf.RULE_BLOCK
return false`,
  },
]

// DSL 快速插入模板。
const DSL_TEMPLATES = [
  {
    label: '拦截 URI 含 ../',
    replace: true,
    content: `{
  "version": 1,
  "action": "block",
  "logic": "any",
  "conditions": [
    { "field": "uri", "op": "rgx", "value": "\\\\.\\\\./\\\\.\\\\./", "transform": ["urlDecode"] }
  ]
}`,
  },
  {
    label: 'SQLi 关键字',
    replace: true,
    content: `{
  "version": 1,
  "action": "block",
  "logic": "any",
  "conditions": [
    { "field": "queryString", "op": "rgx", "value": "(?i)union\\\\s+(all\\\\s+)?select", "transform": ["urlDecode"] },
    { "field": "queryString", "op": "rgx", "value": "(?i)(sleep\\\\s*\\\\(|benchmark\\\\s*\\\\()", "transform": ["urlDecode"] },
    { "field": "bodyRaw",       "op": "rgx", "value": "(?i)union\\\\s+(all\\\\s+)?select", "transform": ["urlDecode"] }
  ]
}`,
  },
  {
    label: 'HTTP 方法白名单',
    replace: true,
    content: `{
  "version": 1,
  "action": "block",
  "logic": "all",
  "conditions": [
    { "field": "method", "op": "in", "value": ["GET", "POST", "HEAD"], "not": true }
  ]
}`,
  },
  {
    label: '扫描器 UA 拉黑',
    replace: true,
    content: `{
  "version": 1,
  "action": "block",
  "logic": "all",
  "conditions": [
    { "field": "userAgent", "op": "pm", "transform": ["lower"], "value": ["sqlmap", "nikto", "masscan", "zgrab", "nmap", "wpscan"] }
  ]
}`,
  },
  {
    label: '空白模板',
    replace: true,
    content: `{
  "version": 1,
  "action": "block",
  "logic": "all",
  "conditions": [
    { "field": "uri", "op": "contains", "value": "/admin", "transform": ["lower"] }
  ]
}`,
  },
]

// DSL 允许的操作对象/操作符/转换器列表(与 pkg/rules/dsl.go 保持一致)。
const DSL_FIELD_HINT =
  'field 支持:uri / method / scheme / host / queryString / uriArgs / userAgent / referer / cookie / ' +
  'contentType / contentLength / bodyRaw / formArgs / bodyJson / reqHeaders.<name> / ip / country / iso / xff'
const DSL_OP_HINT =
  'op 支持:equals / notEquals / contains / notContains / startsWith / endsWith / rgx / notRgx / ' +
  'pm / in / gt / gte / lt / lte / exists / notExists'
const DSL_TRANSFORM_HINT =
  'transform 支持:lower / upper / trim / urlDecode / doubleUrlDecode / htmlEntityDecode / base64Decode / removeWhitespace / removeNull'

// 威胁等级中文映射(列表与表单共用)。
const THREAT_CN = { low: '低', medium: '中', high: '高' }
const DSL_ACTION_CN = { block: '拦截', allow: '放行', log: '仅记录' }

// 当规则没有手写说明时,从内容自动生成一句简短摘要,保证列表每行都有可读说明。
function summarizeRule(r) {
  if (!r) return '—'
  if (r.kind === 'dsl') {
    try {
      const d = JSON.parse(r.content)
      const logic = d.logic === 'any' ? '任一条件' : '全部条件'
      const action = DSL_ACTION_CN[d.action] || '拦截'
      const n = Array.isArray(d.conditions) ? d.conditions.length : 0
      return `声明式规则:${logic}(${n} 项)命中即${action}`
    } catch {
      return '声明式 DSL 规则'
    }
  }
  // Lua:取第一行注释作为说明。
  const line = String(r.content || '')
    .split('\n')
    .map((s) => s.trim())
    .find((s) => s.startsWith('--'))
  if (line) return line.replace(/^--+\s*/, '')
  return 'Lua 脚本规则'
}

export default {
  components: Crud,
  emits: ['flash'],
  data() {
    return {
      api,
      columns: [
        { key: 'id', label: '#' },
        { key: 'name', label: '名称' },
        { key: 'kind', label: '类型' },
        { key: 'policy_id', label: '策略 #' },
        { key: 'threat_level', label: '威胁等级', format: (v) => THREAT_CN[v] || v || '—' },
        { key: 'enabled', label: '启用', type: 'bool' },
        {
          key: 'description',
          label: '说明',
          // 列表不再展示原始 content(太噪声),用说明替代;无说明时按内容生成摘要。
          format: (v, r) => (v && String(v).trim()) || summarizeRule(r),
        },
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
        { key: 'name', label: '规则名称', required: true, section: '基本信息', placeholder: '如:拦截 SQLi 关键字' },
        {
          key: 'kind',
          label: '规则类型',
          type: 'select',
          section: '基本信息',
          required: true,
          options: [
            { label: 'Lua 脚本', value: 'lua' },
            { label: 'DSL 声明式', value: 'dsl' },
          ],
          help: 'Lua 面向熟悉引擎 API 的高级用户,DSL 用 JSON 描述"字段 + 操作符 + 值",适合运维快速配置。',
        },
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
        {
          key: 'description',
          label: '说明',
          type: 'textarea',
          section: '基本信息',
          placeholder: '一句话说明这条规则拦截什么、为何启用',
          help: '列表默认展示该说明(替代原始规则内容)。留空时列表会自动从规则内容生成一句摘要。',
        },
        { key: 'enabled', label: '启用', type: 'bool', section: '基本信息', help: '关闭时不会渲染到引擎,便于保存草稿。' },
        {
          key: 'content',
          label: '规则内容',
          type: 'textarea',
          required: true,
          section: '规则脚本',
          templatesFn: (form) => (form && form.kind === 'dsl' ? DSL_TEMPLATES : LUA_TEMPLATES),
          placeholderFn: (form) => {
            if (form && form.kind === 'dsl') {
              return '{\n  "version": 1,\n  "action": "block",\n  "logic": "any",\n  "conditions": [\n    { "field": "uri", "op": "rgx", "value": "^/admin" }\n  ]\n}'
            }
            return 'if waf.startWith(waf.uri, "/admin/") then\n    return waf.RULE_BLOCK, "禁止访问后台"\nend\nreturn false'
          },
          help:
            '<b>Lua</b>: 命中请 <code>return waf.RULE_BLOCK, "原因"</code>,放行 <code>return false</code>。<br>' +
            '<b>DSL</b>: 声明式 JSON。' + DSL_FIELD_HINT + '<br>' + DSL_OP_HINT + '<br>' + DSL_TRANSFORM_HINT,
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
      if (!form.kind) return '请选择规则类型'
      if (!form.content || !String(form.content).trim()) return '请填写规则内容'
      if (form.kind === 'dsl') {
        // 前端做一次 JSON.parse + 轻量 schema 检查,给出具体错误路径。
        // 后端还会再跑 rules.ValidateDSL 做完整白名单校验。
        let doc
        try {
          doc = JSON.parse(form.content)
        } catch (e) {
          return 'DSL JSON 解析失败:' + e.message
        }
        if (!doc || typeof doc !== 'object') return 'DSL 顶层必须是对象'
        if (doc.version !== 1) return 'DSL version 必须为 1'
        if (!Array.isArray(doc.conditions) || doc.conditions.length === 0) {
          return 'DSL conditions 不能为空'
        }
      }
      return ''
    },
  },
}
</script>
