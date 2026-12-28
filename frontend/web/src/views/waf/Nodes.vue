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
        { key: 'reload_cmd', label: 'Reload 命令' },
        { key: 'synced_at', label: '最近下发' },
      ],
      fields: [
        { key: 'name', label: '节点名称', section: '基本信息' },
        { key: 'enabled', label: '启用', type: 'bool', section: '基本信息' },
        { key: 'config_dir', label: '配置目录', section: '引擎对接', placeholder: '/opt/om/nginx/lua', help: '规则下发根目录;本地引擎默认 /opt/om/nginx/lua(规则落在其下 om_waf/)。' },
        { key: 'acme_dir', label: '证书目录', section: '引擎对接', placeholder: '本地引擎可留空', help: '留空表示使用 OM 自身已落盘的证书;纳管独立引擎时才需填写其证书目录。' },
        { key: 'reload_cmd', label: '热加载命令', section: '引擎对接', placeholder: '本地引擎留空即可', help: '留空即调用 OM 内置的 openresty reload(本地引擎推荐留空);纳管外部引擎时填其 reload 命令。' },
        { key: 'remark', label: '备注', section: '引擎对接', full: true },
      ],
    }
  },
}
</script>
