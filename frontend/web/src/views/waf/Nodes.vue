<template>
  <Crud
    title="防护引擎"
    add-label="新增引擎"
    hint="默认使用本地引擎(OM 自身 OpenResty):配置目录 /opt/om/nginx/lua,证书目录与 reload 命令留空即走内置热加载,无需 MySQL。"
    data-key="nodes"
    :columns="columns"
    :fields="fields"
    :defaults="{ enabled: true }"
    :api-list="api.getWafNodes"
    :api-add="api.addWafNode"
    :api-update="api.setWafNode"
    :api-del="api.delWafNodes"
    @flash="$emit('flash', $event)"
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
        { key: 'name', label: '名称' },
        { key: 'enabled', label: '启用', type: 'bool' },
        { key: 'config_dir', label: '配置目录' },
        { key: 'reload_cmd', label: 'Reload 命令 (空=内置)' },
        { key: 'synced_at', label: '最近下发' },
      ],
      fields: [
        { key: 'name', label: '节点名称', section: '基本信息' },
        { key: 'enabled', label: '启用', type: 'bool', section: '基本信息' },
        { key: 'config_dir', label: '配置目录 (ConfigDir)', section: '引擎对接', placeholder: '/opt/om/nginx/lua' },
        { key: 'acme_dir', label: '证书目录 (留空=用 OM 自身证书)', section: '引擎对接', placeholder: '本地引擎可留空' },
        { key: 'reload_cmd', label: '热加载命令 (留空=内置 reload)', section: '引擎对接', placeholder: '本地引擎留空即可' },
        { key: 'remark', label: '备注', section: '引擎对接', full: true },
      ],
    }
  },
}
</script>
