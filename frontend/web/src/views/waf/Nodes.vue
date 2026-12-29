<template>
  <Crud
    title="防护引擎"
    add-label="新增引擎"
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
        { key: 'reload_cmd', label: '热加载命令', section: '引擎对接', placeholder: '本地引擎留空即可', help: '留空即调用 OM 内置的 openresty reload(本地引擎推荐留空);纳管外部引擎时填其 reload 命令。<br><b>填了命令 = 远端引擎,人机验证对它不生效</b>。原因不是漏配而是设计:PoW 引擎的进程、policy.yaml 与签名密钥只跑在 OM 本机(默认监听回环),把挑战规则下发给远端只会让它连不上引擎而<b>静默全量放行</b> —— 看着像启用了,实际什么都没防。因此远端节点不会收到 <code>human-*.lua</code>,它的挑战入口保持关闭。<br>确实需要给远端引擎加人机验证,要么把它的 nginx upstream 指向一个实际可达的 Anubis 实例,要么在系统设置里把运行形态改成 <code>external</code> 并自行保证可达。' },
        { key: 'remark', label: '备注', section: '引擎对接', full: true },
      ],
    }
  },
}
</script>
