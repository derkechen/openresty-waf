<template>
  <Crud
    title="证书"
    add-label="申请/上传证书"
    hint="证书的唯一来源。DNS-01 校验在此维护服务商凭据;签发后 OM 直接用于本地引擎站点,纳管独立引擎时才会把 PEM 同步到其证书目录。"
    :columns="columns"
    :fields="fields"
    :defaults="{ type: 0, dns_challenge: false }"
    :api-list="api.getCerts"
    :api-add="api.addCert"
    :api-update="api.setCert"
    :api-del="api.delCerts"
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
        { key: 'name', label: '名称' },
        { key: 'type', label: '类型', format: (v) => (v === 1 ? '上传' : 'ACME') },
        { key: 'dns_challenge', label: 'DNS校验', type: 'bool' },
        { key: 'domains', label: '域名', type: 'code' },
        { key: 'expires', label: '到期' },
      ],
      fields: [
        { key: 'name', label: '证书名称' },
        { key: 'type', label: '类型', type: 'select', options: [{ label: 'ACME 申请', value: 0 }, { label: '上传已有', value: 1 }] },
        { key: 'domains', label: '域名 (JSON 数组)', type: 'textarea', placeholder: '["example.com"]' },
        { key: 'dns_challenge', label: '使用 DNS-01 校验', type: 'bool' },
        { key: 'dns_provider', label: 'DNS 服务商', placeholder: '如 cloudflare / alidns / dnsPod' },
        { key: 'dns_credential', label: 'DNS 凭据 (JSON)', type: 'textarea' },
        { key: 'email', label: '邮箱 (ACME)' },
        { key: 'crt', label: '证书 PEM (上传时填写)', type: 'textarea' },
        { key: 'key', label: '私钥 PEM (上传时填写)', type: 'textarea' },
      ],
    }
  },
}
</script>
