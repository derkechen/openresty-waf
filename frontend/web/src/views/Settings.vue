<template>
  <div class="settings-page">
    <div class="toolbar">
      <div class="toolbar-hint">
        <InfoTip
          html="OM 全局 OpenResty 配置片段(ssl / gzip / proxy / log 等),保存后自动 reload 生效。"
          label="页面说明"
        />
      </div>
      <button class="btn" :disabled="saving" @click="save">{{ saving ? '保存中…' : '保存全部' }}</button>
    </div>

    <div class="card">
      <section v-for="g in groups" :key="g.title" class="sec">
        <div class="sec-t">{{ g.title }}</div>
        <div class="conf-grid">
          <div v-for="k in g.items" :key="k.key" class="field">
            <label>{{ k.label }}</label>
            <textarea v-model="form[k.key]" spellcheck="false" :placeholder="k.placeholder || ''"></textarea>
          </div>
        </div>
      </section>

      <div class="row modal-actions">
        <div class="spacer"></div>
        <button class="btn" :disabled="saving" @click="save">{{ saving ? '保存中…' : '保存全部' }}</button>
      </div>
    </div>
  </div>
</template>

<script>
import { api } from '../api'
import InfoTip from '../components/InfoTip.vue'

export default {
  components: { InfoTip },
  data() {
    return {
      saving: false,
      form: {},
      groups: [
        {
          title: '基础',
          items: [
            { key: 'resolver', label: 'resolver.conf', placeholder: 'resolver 8.8.8.8 valid=30s;' },
            { key: 'real_ip', label: 'real_ip.conf', placeholder: 'set_real_ip_from ...; real_ip_header ...;' },
            { key: 'log', label: 'log.conf' },
          ],
        },
        {
          title: 'SSL 与强制跳转',
          items: [
            { key: 'ssl', label: 'ssl.conf' },
            { key: 'hsts', label: 'hsts.conf' },
            { key: 'force_ssl', label: 'force_ssl.conf' },
          ],
        },
        {
          title: '压缩与缓存',
          items: [
            { key: 'gzip', label: 'gzip.conf' },
            { key: 'cache', label: 'cache.conf' },
          ],
        },
        {
          title: '代理与转发',
          items: [
            { key: 'proxy', label: 'proxy.conf' },
            { key: 'proxy_ip', label: 'proxy_ip.conf' },
            { key: 'websocket', label: 'websocket.conf' },
          ],
        },
        {
          title: '其他',
          items: [{ key: 'error_page', label: 'error_page.conf' }],
        },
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

<style scoped>
.conf-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px 16px;
}
.conf-grid textarea {
  min-height: 110px;
}
@media (max-width: 760px) {
  .conf-grid {
    grid-template-columns: 1fr;
  }
}
</style>
