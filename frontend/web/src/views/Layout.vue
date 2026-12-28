<template>
  <div class="layout">
    <aside class="sidebar">
      <div class="brand">
        OpenResty WAF
        <small>统一后台 · OM 主控 + uuWAF 引擎</small>
      </div>
      <nav class="nav">
        <div class="nav-group">概览</div>
        <router-link to="/">仪表盘</router-link>
        <router-link to="/security-posture">安全态势</router-link>

        <div class="nav-group">站点管理</div>
        <router-link to="/sites">站点</router-link>
        <router-link to="/upstreams">上游</router-link>
        <router-link to="/certs">证书 / DNS</router-link>

        <div class="nav-group">安全防护 (uuWAF)</div>
        <router-link to="/waf/nodes">防护节点</router-link>
        <router-link to="/waf/policies">防护策略</router-link>
        <router-link to="/waf/rules">自定义规则</router-link>
        <router-link to="/waf/bindings">站点防护绑定</router-link>

        <div class="nav-group">系统</div>
        <router-link to="/users">用户</router-link>
        <router-link to="/settings">设置</router-link>
      </nav>
    </aside>

    <div class="main">
      <div class="topbar">
        <h1>{{ title }}</h1>
        <div class="row">
          <button class="btn ghost sm" @click="doSync">全量下发 uuWAF</button>
          <button class="btn ghost sm" @click="logout">退出</button>
        </div>
      </div>
      <div class="content">
        <div v-if="flash" class="msg" :class="flashType">{{ flash }}</div>
        <router-view @flash="onFlash" />
      </div>
    </div>
  </div>
</template>

<script>
import { api } from '../api'
import { auth } from '../api'

const titles = {
  dashboard: '仪表盘',
  'security-posture': '安全态势大盘',
  sites: '站点管理',
  upstreams: '上游管理',
  certs: 'SSL 证书 / DNS 校验',
  users: '用户管理',
  settings: '系统设置',
  'waf-nodes': 'uuWAF 防护节点',
  'waf-policies': '防护策略',
  'waf-rules': '自定义防护规则',
  'waf-bindings': '站点防护绑定',
}

export default {
  data() {
    return { flash: '', flashType: 'ok', timer: null }
  },
  computed: {
    title() {
      return titles[this.$route.name] || 'OpenResty WAF'
    },
  },
  methods: {
    onFlash({ text, type }) {
      this.flash = text
      this.flashType = type || 'ok'
      clearTimeout(this.timer)
      this.timer = setTimeout(() => (this.flash = ''), 4000)
    },
    async doSync() {
      try {
        const r = await api.wafSync()
        this.onFlash({ text: '已触发全量下发:' + JSON.stringify(r.states || r.state || r), type: 'ok' })
      } catch (e) {
        this.onFlash({ text: '下发失败:' + e.message, type: 'err' })
      }
    },
    logout() {
      auth.clear()
      this.$router.push({ name: 'login' })
    },
  },
}
</script>
