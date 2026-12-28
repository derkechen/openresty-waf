<template>
  <Crud
    title="站点"
    add-label="新增站点"
    hint="站点是域名/监听/反代规则的唯一来源;新增或修改会自动把防护规则重新下发到已绑定的引擎。"
    data-key="sites"
    :columns="columns"
    :fields="fields"
    :defaults="{ force_ssl: true }"
    :api-list="api.getSites"
    :api-add="api.addSite"
    :api-update="api.setSite"
    :api-del="api.delSites"
    @flash="$emit('flash', $event)"
    @loaded="onLoaded"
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
        { key: 'name', label: '名称' },
        { key: 'domains', label: '域名', type: 'code' },
        { key: 'cert_id', label: '证书 #' },
        { key: 'force_ssl', label: '强制HTTPS', type: 'bool' },
        { key: 'hsts', label: 'HSTS', type: 'bool' },
      ],
      fields: [
        { key: 'name', label: '站点名称' },
        { key: 'domains', label: '域名 (JSON 数组)', type: 'textarea', placeholder: '["example.com","*.example.com"]' },
        { key: 'listeners', label: '监听端口 (JSON 数组)', type: 'textarea', placeholder: '[{"port":80,"ssl":false},{"port":443,"ssl":true}]' },
        { key: 'cert_id', label: '证书', type: 'select', options: [] },
        { key: 'locations', label: '转发规则 (JSON)', type: 'textarea', placeholder: '[{"path":"/","protocol":"http","upstream_id":1,"upstream_path":"/"}]' },
        { key: 'force_ssl', label: '强制 HTTPS', type: 'bool' },
        { key: 'hsts', label: 'HSTS', type: 'bool' },
        { key: 'http2', label: 'HTTP/2', type: 'bool' },
        { key: 'ipv6', label: 'IPv6', type: 'bool' },
        { key: 'cache', label: '缓存', type: 'bool' },
        { key: 'gzip', label: 'Gzip', type: 'bool' },
      ],
    }
  },
  methods: {
    onLoaded(r) {
      const c = this.fields.find((f) => f.key === 'cert_id')
      if (c) c.options = (r && r.cert_options) || []
    },
  },
}
</script>
