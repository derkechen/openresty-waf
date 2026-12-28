<template>
  <div class="login-wrap">
    <div class="login-box">
      <h2>OpenResty WAF 统一后台</h2>
      <p class="sub">openresty-manager 主控 · uuWAF 防护引擎</p>
      <div v-if="err" class="msg err">{{ err }}</div>
      <div class="field">
        <label>用户名</label>
        <input v-model="username" @keyup.enter="submit" placeholder="admin" />
      </div>
      <div class="field">
        <label>密码</label>
        <input v-model="password" type="password" @keyup.enter="submit" />
      </div>
      <div class="field">
        <label>动态口令 (OTP,如已启用)</label>
        <input v-model="otp" @keyup.enter="submit" placeholder="可留空" />
      </div>
      <button class="btn" style="width: 100%" :disabled="loading" @click="submit">
        {{ loading ? '登录中…' : '登录' }}
      </button>
    </div>
  </div>
</template>

<script>
import { api, auth } from '../api'

export default {
  data() {
    return { username: '', password: '', otp: '', err: '', loading: false }
  },
  methods: {
    async submit() {
      this.err = ''
      this.loading = true
      try {
        const r = await api.login(this.username, this.password, this.otp || undefined)
        if (!r || !r.token) throw new Error('登录响应缺少 token')
        auth.token = r.token
        this.$router.push({ name: 'dashboard' })
      } catch (e) {
        this.err = e.message || String(e)
      } finally {
        this.loading = false
      }
    },
  },
}
</script>
