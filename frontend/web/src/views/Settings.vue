<template>
  <div>
    <div class="card">
      <div class="toolbar">
        <div class="muted">OM 全局 OpenResty 配置片段(ssl/gzip/proxy/log 等)。保存后自动 reload。</div>
        <button class="btn" :disabled="saving" @click="save">{{ saving ? '保存中…' : '保存全部' }}</button>
      </div>
      <div class="grid" style="grid-template-columns: 1fr 1fr">
        <div v-for="k in keys" :key="k.key" class="field">
          <label>{{ k.label }}</label>
          <textarea v-model="form[k.key]"></textarea>
        </div>
      </div>
    </div>
  </div>
</template>

<script>
import { api } from '../api'

export default {
  data() {
    return {
      saving: false,
      form: {},
      keys: [
        { key: 'resolver', label: 'resolver.conf' },
        { key: 'real_ip', label: 'real_ip.conf' },
        { key: 'ssl', label: 'ssl.conf' },
        { key: 'gzip', label: 'gzip.conf' },
        { key: 'cache', label: 'cache.conf' },
        { key: 'hsts', label: 'hsts.conf' },
        { key: 'force_ssl', label: 'force_ssl.conf' },
        { key: 'proxy', label: 'proxy.conf' },
        { key: 'proxy_ip', label: 'proxy_ip.conf' },
        { key: 'websocket', label: 'websocket.conf' },
        { key: 'error_page', label: 'error_page.conf' },
        { key: 'log', label: 'log.conf' },
      ],
    }
  },
  async mounted() {
    try {
      this.form = (await api.getOmConfig()) || {}
    } catch (e) {
      this.$emit('flash', { text: '加载配置失败:' + e.message, type: 'err' })
    }
  },
  methods: {
    async save() {
      this.saving = true
      try {
        const r = await api.setOmConfig(this.form)
        if (r && r.error) throw new Error(r.error)
        this.$emit('flash', { text: '配置已保存并生效', type: 'ok' })
      } catch (e) {
        this.$emit('flash', { text: '保存失败:' + e.message, type: 'err' })
      } finally {
        this.saving = false
      }
    },
  },
}
</script>
