<template>
  <Crud
    title="防护策略"
    add-label="新增策略"
    hint="策略是防护参数的模板:抗 CC 阈值/窗口/封禁时长生效,配合「规则」里的自定义 Lua 规则使用。域名不在此处维护,统一在「站点防护绑定」里选择 OM 站点。语义/AI/RASP 等高级引擎属闭源部分,本地引擎不执行。"
    data-key="policies"
    :columns="columns"
    :fields="fields"
    :defaults="{ enabled: true, cc_window: 60, cc_threshold: 360, cc_block_time: 300 }"
    :api-list="api.getWafPolicies"
    :api-add="api.addWafPolicy"
    :api-update="api.setWafPolicy"
    :api-del="api.delWafPolicies"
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
        { key: 'cc_threshold', label: 'CC 阈值', format: (v, r) => `${v}/ ${r.cc_window}s` },
        { key: 'cc_block_time', label: '封禁(秒)' },
      ],
      fields: [
        { key: 'name', label: '策略名称', section: '基本信息' },
        { key: 'enabled', label: '启用', type: 'bool', section: '基本信息' },
        { key: 'cc_window', label: 'CC 统计窗口(秒)', type: 'number', section: 'CC 防护' },
        { key: 'cc_threshold', label: 'CC 阈值(窗口内请求数)', type: 'number', section: 'CC 防护' },
        { key: 'cc_block_time', label: '超限封禁时长(秒)', type: 'number', section: 'CC 防护' },
        { key: 'remark', label: '备注', section: '其他', full: true },
      ],
    }
  },
}
</script>
