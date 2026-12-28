<template>
  <Crud
    ref="crud"
    title="自定义规则"
    add-label="新增规则"
    hint="规则遵循 uuWAF Lua DSL,在请求(access)阶段执行并自动限域到所属策略绑定的站点域名;命中 return waf.RULE_BLOCK 或调用 waf.block() 即拦截。可用:waf.uri / waf.ip / waf.host / waf.method / waf.args / waf.ipCache / waf.RULE_BLOCK。"
    data-key="rules"
    :columns="columns"
    :fields="fields"
    :defaults="{ enabled: true, stage: 'request', threat_level: 'medium' }"
    :api-list="api.getWafRules"
    :api-add="api.addWafRule"
    :api-update="api.setWafRule"
    :api-del="api.delWafRules"
    @flash="$emit('flash', $event)"
    @loaded="onLoaded"
  />
</template>

<script>
import Crud from '../../components/Crud.vue'
import { api } from '../../api'

export default {
  components: { Crud },
  emits: ['flash'],
  data() {
    return {
      api,
      columns: [
        { key: 'id', label: '#' },
        { key: 'name', label: '名称' },
        { key: 'policy_id', label: '策略' },
        { key: 'threat_level', label: '威胁级' },
        { key: 'enabled', label: '启用', type: 'bool' },
        { key: 'content', label: '内容', type: 'code' },
      ],
      fields: [
        { key: 'policy_id', label: '所属策略', type: 'select', options: [], section: '基本信息' },
        { key: 'name', label: '规则名称', section: '基本信息' },
        { key: 'threat_level', label: '威胁等级', type: 'select', section: '基本信息', options: [{ label: '低', value: 'low' }, { label: '中', value: 'medium' }, { label: '高', value: 'high' }] },
        { key: 'enabled', label: '启用', type: 'bool', section: '基本信息' },
        { key: 'content', label: 'Lua 规则内容', type: 'textarea', section: '规则脚本', placeholder: 'if waf.startWith(waf.uri, "/admin/") then return waf.block() end\nreturn false' },
      ],
    }
  },
  methods: {
    onLoaded(r) {
      const p = this.fields.find((f) => f.key === 'policy_id')
      if (p) p.options = (r && r.policy_options) || []
    },
  },
}
</script>
