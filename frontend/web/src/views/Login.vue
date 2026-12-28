<template>
  <div class="login-wrap">
    <div class="login-box">
      <div class="login-brand">
        <span class="login-logo">
          <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          </svg>
        </span>
        <div class="login-titles">
          <h2>OpenResty WAF 统一后台</h2>
          <p class="sub">openresty-manager 主控 · uuWAF 防护引擎</p>
        </div>
      </div>

      <div v-if="err" class="msg err">{{ err }}</div>

      <div class="field">
        <label>用户名</label>
        <input v-model="username" autocomplete="username" @keyup.enter="submit" />
      </div>
      <div class="field">
        <label class="pwd-label">
          <span>密码</span>
          <button class="link-btn" style="padding: 0; font-size: 12px" @click="showPwd = !showPwd">{{ showPwd ? '隐藏' : '显示' }}</button>
        </label>
        <input v-model="password" :type="showPwd ? 'text' : 'password'" autocomplete="current-password" @keyup.enter="submit" />
      </div>
      <div class="field">
        <label>动态口令 (OTP,如已启用)</label>
        <input v-model="otp" @keyup.enter="submit" placeholder="未启用可留空" />
      </div>

      <button class="btn login-submit" :disabled="loading || !username || !password" @click="submit">
        {{ loading ? '登录中…' : '登录' }}
      </button>

      <p class="login-tip">首次部署默认账号 <code>admin</code> / <code>Passw0rd!</code>,登录后请尽快修改。</p>
    </div>
  </div>
</template>

<script>
import { api, auth } from '../api'

export default {
  data() {
    return { username: '', password: '', otp: '', err: '', loading: false, showPwd: false }
  },
  methods: {
    async submit() {
      if (!this.username || !this.password) {
        this.err = '请输入用户名和密码'
        return
      }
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

<style scoped>
.login-wrap {
  background: radial-gradient(1200px 600px at 50% -10%, #eef2ff 0%, var(--bg) 60%);
}
.login-box {
  box-shadow: 0 12px 40px rgba(15, 23, 42, 0.1);
}
.login-brand {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 22px;
}
.login-logo {
  width: 44px;
  height: 44px;
  border-radius: 12px;
  background: var(--primary);
  color: #fff;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.login-titles h2 {
  margin: 0;
  font-size: 18px;
}
.login-titles .sub {
  margin: 2px 0 0;
}
.pwd-label {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.login-submit {
  width: 100%;
  margin-top: 4px;
  padding: 10px;
  font-size: 14px;
}
.login-submit:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}
.login-tip {
  margin: 16px 0 0;
  font-size: 12px;
  color: var(--muted);
  text-align: center;
}
.login-tip code {
  background: #f1f5f9;
  padding: 1px 5px;
  border-radius: 4px;
  font-family: ui-monospace, Menlo, Consolas, monospace;
}
</style>
