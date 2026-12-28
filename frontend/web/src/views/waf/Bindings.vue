<template>
  <Crud
    title="站点防护绑定"
    add-label="新增绑定"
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
      // nameMaps: 把 site_id / node_id / policy_id 映射为可读名称,列表只显名称不显 id。
      nameMaps: { site: {}, node: {}, policy: {} },
      columns: [
        { key: 'site_id', label: '站点', format: (v) => this.nameMaps.site[v] || (v ? '#' + v : '—') },
        { key: 'node_id', label: '防护节点', format: (v) => this.nameMaps.node[v] || (v ? '#' + v : '—') },
        { key: 'policy_id', label: '防护策略', format: (v) => this.nameMaps.policy[v] || (v ? '#' + v : '—') },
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
      const toMap = (opts) => {
        const m = {}
        ;(opts || []).forEach((o) => { m[o.value] = o.label })
        return m
      }
      this.nameMaps = {
        site: toMap(r && r.site_options),
        node: toMap(r && r.node_options),
        policy: toMap(r && r.policy_options),
      }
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
