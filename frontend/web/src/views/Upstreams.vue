<template>
  <Crud
    title="上游"
    add-label="新增上游"
    hint="upstream 定义(server/负载均衡/健康检查),供站点转发规则引用。"
    :columns="columns"
    :fields="fields"
    :api-list="api.getUpstreams"
    :api-add="api.addUpstream"
    :api-update="api.setUpstream"
    :api-del="api.delUpstreams"
    @flash="$emit('flash', $event)"
  />
</template>

<script>
import Crud from '../components/Crud.vue'
import { api } from '../api'

export default {
  components: { Crud },
  emits: ['flash'],
  data() {
    return {
      api,
      columns: [
        { key: 'id', label: '#' },
        { key: 'name', label: '名称' },
        { key: 'config', label: '配置', type: 'code' },
      ],
      fields: [
        { key: 'name', label: '上游名称' },
        { key: 'config', label: 'upstream 指令', type: 'textarea', placeholder: 'server 127.0.0.1:8080 weight=1;\nserver 127.0.0.1:8081;' },
      ],
    }
  },
}
</script>
