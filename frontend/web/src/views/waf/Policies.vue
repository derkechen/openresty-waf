<template>
  <Crud
    title="防护策略"
    add-label="新增策略"
    data-key="policies"
    :columns="columns"
    :fields="fields"
    :defaults="{ enabled: true, cc_window: 60, cc_threshold: 360, cc_block_time: 300 }"
    :api-list="api.getWafPolicies"
    :api-add="api.addWafPolicy"
    :api-update="api.setWafPolicy"
    :api-del="api.delWafPolicies"
    @flash="$emit('flash', $event)"
  >
    <template #row-actions="{ row }">
      <button class="btn ghost sm" @click="gotoRules(row)">管理规则</button>
    </template>
  </Crud>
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
        { key: 'cc_threshold', label: 'CC 阈值', format: (v, r) => `${v}/ ${r.cc_window}s` },
        { key: 'cc_block_time', label: '封禁(秒)' },
      ],
      fields: [
        { key: 'name', label: '策略名称', section: '基本信息' },
        { key: 'enabled', label: '启用', type: 'bool', section: '基本信息' },
        {
          key: 'cc_window',
          label: 'CC 统计窗口(秒)',
          type: 'number',
          section: 'CC 防护',
          help:
            '<b>什么是 CC 防护?</b> CC(HTTP Flood)是用大量看似正常的请求恶意刷接口、拖垮后端的攻击。CC 防护就是限制<b>同一 IP 在统计窗口内的请求频率</b>。<br>' +
            '<b>统计窗口</b>:多长时间内累计同一 IP 的请求次数。窗口越短反应越即时,越长越能识别慢速持续刷量。常用 60 秒。',
        },
        {
          key: 'cc_threshold',
          label: 'CC 阈值(窗口内请求数)',
          type: 'number',
          section: 'CC 防护',
          help:
            '在上方的统计窗口内,同一 IP 请求数达到此值即触发封禁。<br>' +
            '数值越<b>低</b>越严格(易误伤正常高频用户),越<b>高</b>越宽松。普通内容站点建议 100~300;登录、短信验证码、下单等敏感接口建议更低(如 20~60)。设为 0 会回退到默认 360。',
        },
        {
          key: 'cc_block_time',
          label: '超限封禁时长(秒)',
          type: 'number',
          section: 'CC 防护',
          help: 'IP 触发阈值后被封禁(直接切断后续请求)的时长,到期自动解除。建议 60~300;攻击持续可调更长。设为 0 会回退到默认 300。',
        },
        { key: 'remark', label: '备注', section: '其他', full: true },
      ],
    }
  },
  methods: {
    gotoRules(row) {
      this.$router.push({ name: 'waf-policy-rules', params: { id: String(row.id) } })
    },
  },
}
</script>
