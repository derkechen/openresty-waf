<template>
  <Crud
    title="站点防护绑定"
    add-label="新增绑定"
    hint="把 OM 站点(域名唯一来源)绑定到某节点启用的防护策略。此处不重复录入域名 —— 站点即下拉选项。"
    data-key="bindings"
    :columns="columns"
    :fields="fields"
    :defaults="{ enabled: true }"
    :api-list="api.getWafBindings"
    :api-add="api.addWafBinding"
    :api-update="api.setWafBinding"
    :api-del="api.delWafBindings"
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
        { key: 'site_id', label: '站点 #' },
        { key: 'node_id', label: '节点 #' },
        { key: 'policy_id', label: '策略 #' },
        { key: 'enabled', label: '启用', type: 'bool' },
      ],
      fields: [
        { key: 'site_id', label: '站点', type: 'select', options: [], section: '绑定关系', help: '站点来自 OM 站点管理(域名唯一来源),此处不重复录入域名,直接从下拉选择即可。' },
        { key: 'node_id', label: '防护节点', type: 'select', options: [], section: '绑定关系' },
        { key: 'policy_id', label: '防护策略', type: 'select', options: [], section: '绑定关系' },
        { key: 'enabled', label: '启用', type: 'bool', section: '绑定关系' },
      ],
    }
  },
  methods: {
    onLoaded(r) {
      const set = (key, opts) => {
        const f = this.fields.find((x) => x.key === key)
        if (f) f.options = (r && r[opts]) || []
      }
      set('site_id', 'site_options')
      set('node_id', 'node_options')
      set('policy_id', 'policy_options')
    },
  },
}
</script>
