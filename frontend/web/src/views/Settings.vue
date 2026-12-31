<template>
  <div class="settings-page">
    <div class="toolbar">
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

    <!-- 日志设置:访问日志与拦截(事件)日志的保留窗口。与上面的 conf 文本编辑器不同,
         这里是结构化字段,保存后由后台改写 logrotate 与每日剪枝任务落地。 -->
    <div class="card">
      <section class="sec">
        <div class="sec-t">日志设置<InfoTip :html="logHint" label="怎么生效" /></div>
        <div class="conf-grid">
          <div class="field">
            <label>拦截(事件)日志保留天数 <InfoTip :html="hintEventRetention" label="?" /></label>
            <input type="number" min="1" max="3650" v-model.number="logCfg.event_retention_days" />
            <p class="sub muted">超过该天数的拦截/放行事件会在每天凌晨 3 点自动清理,态势页与拦截日志页仅保留窗口内的数据。</p>
          </div>
          <div class="field">
            <label>访问日志保留天数 <InfoTip :html="hintAccessRetention" label="?" /></label>
            <input type="number" min="1" max="3650" v-model.number="logCfg.access_log_retention_days" />
            <p class="sub muted">对应 logrotate 的 <code>rotate N</code>(每天轮转,保留 N 份≈N 天)。保存后会立即强制轮转一次收敛旧归档。</p>
          </div>
        </div>
        <div class="row">
          <router-link class="btn ghost sm" to="/logs/access">查看访问日志 →</router-link>
          <router-link class="btn ghost sm" to="/waf/events">查看拦截日志 →</router-link>
        </div>
        <div class="row modal-actions">
          <div class="spacer"></div>
          <button class="btn" :disabled="savingLog" @click="saveLog">{{ savingLog ? '保存中…' : '保存日志设置' }}</button>
        </div>
      </section>
    </div>
  </div>
</template>

<script>
import { api } from '../api'
import InfoTip from '../components/InfoTip.vue'

// logDefaults 与后端 db.LogConfig 默认值对齐(事件 90 天、访问 30 天)。
function logDefaults() {
  return { event_retention_days: 90, access_log_retention_days: 30 }
}

export default {
  components: { InfoTip },
  data() {
    return {
      saving: false,
      form: {},
      savingLog: false,
      logCfg: logDefaults(),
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
    await this.loadLog()
  },
  computed: {
    logHint() {
      return (
        '两条独立链路:<b>拦截(事件)日志</b>存在 SQLite,由每天凌晨 3 点的剪枝任务按保留天数清理;' +
        '<b>访问日志</b>是 nginx 的 <code>logs/access.log</code>,由 logrotate 每天轮转,保留天数即 <code>rotate</code> 份数。' +
        '两者互相独立,调一个不影响另一个。取值范围 1-3650 天。'
      )
    },
    hintEventRetention() {
      return '安全态势页与「拦截日志」页背后的 <code>waf_logs</code> 表数据保留窗口。默认 90 天。设得过大会让 SQLite 体积膨胀;调小后超期事件在下次剪枝任务(每天凌晨 3 点)被永久删除,不可恢复。'
    },
    hintAccessRetention() {
      return 'nginx 访问日志的保留天数。默认 30 天。保存后后台会改写 logrotate 配置里的 <code>rotate N</code> 并立即强制运行一次轮转,超出份数的旧归档(含压缩包)会被删除。'
    },
  },
  methods: {
    async loadLog() {
      try {
        const r = await api.getLogConfig()
        this.logCfg = Object.assign(logDefaults(), (r && r.config) || {})
      } catch (e) {
        this.$emit('flash', { text: '加载日志设置失败:' + e.message, type: 'err' })
      }
    },
    async saveLog() {
      this.savingLog = true
      try {
        const r = await api.setLogConfig(this.logCfg)
        if (r && r.error) throw new Error(r.error)
        this.logCfg = Object.assign(logDefaults(), (r && r.config) || {})
        this.$emit('flash', { text: (r && r.note) || '日志设置已保存', type: 'ok' })
      } catch (e) {
        this.$emit('flash', { text: '保存失败:' + e.message, type: 'err' })
      } finally {
        this.savingLog = false
      }
    },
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
.card + .card {
  margin-top: 16px;
}
.sub {
  margin: 4px 0 0;
  font-size: 12px;
  line-height: 1.5;
}
@media (max-width: 760px) {
  .conf-grid {
    grid-template-columns: 1fr;
  }
}
</style>
