<template>
  <Crud
    title="用户"
    add-label="新增用户"
    hint="后台账号。role: 0=管理员,1=普通用户。启用 OTP 后登录需动态口令。"
    :columns="columns"
    :fields="fields"
    :defaults="{ role: 1 }"
    :api-list="api.getUsers"
    :api-add="api.addUser"
    :api-update="api.setUser"
    :api-del="api.delUsers"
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
        { key: 'username', label: '用户名' },
        { key: 'email', label: '邮箱' },
        { key: 'role', label: '角色', format: (v) => (v === 0 ? '管理员' : '普通') },
        { key: 'enable_otp', label: 'OTP', type: 'bool' },
      ],
      fields: [
        { key: 'username', label: '用户名', section: '账号信息' },
        { key: 'password', label: '密码', type: 'password', section: '账号信息', placeholder: '编辑用户时需重新输入密码' },
        { key: 'email', label: '邮箱', section: '账号信息' },
        { key: 'role', label: '角色', type: 'select', section: '权限与安全', options: [{ label: '管理员', value: 0 }, { label: '普通用户', value: 1 }] },
        { key: 'enable_otp', label: '启用 OTP', type: 'bool', section: '权限与安全' },
      ],
    }
  },
}
</script>
