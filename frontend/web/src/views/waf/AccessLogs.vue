<template>
  <div class="access-logs">
    <div class="card filters">
      <div class="f-row">
        <label class="fld">
          行数
          <select v-model.number="lines">
            <option :value="100">最近 100 行</option>
            <option :value="200">最近 200 行</option>
            <option :value="500">最近 500 行</option>
            <option :value="1000">最近 1000 行</option>
            <option :value="2000">最近 2000 行</option>
          </select>
        </label>
        <label class="fld grow">
          关键字(IP / 路径 / 状态 / UA 模糊)
          <input v-model="keyword" placeholder="如 404、/admin、1.2.3.4" @keyup.enter="load" />
        </label>
        <div class="f-actions">
          <button class="btn sm" @click="load">查询</button>
          <button class="btn ghost sm" @click="resetFilters">重置</button>
          <label class="ck"><input type="checkbox" v-model="autoRefresh" style="width:auto" /> 自动刷新(5s)</label>
        </div>
      </div>
      <div class="f-row meta">
        <span class="muted">日志文件:{{ path || '—' }}</span>
        <span class="muted">共 {{ rows.length }} 条(展示尾部最新记录)</span>
        <router-link class="link-btn" to="/settings">调整访问日志保留天数 →</router-link>
      </div>
    </div>

    <div v-if="error" class="msg err">{{ error }}</div>
    <div v-if="note" class="msg">{{ note }}</div>

    <div class="card table-card">
      <table v-if="rows.length">
        <thead>
          <tr>
            <th>时间</th><th>客户端 IP</th><th>方法</th><th>路径</th>
            <th>状态</th><th>字节</th><th>上游</th><th>耗时</th><th>User-Agent</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(r, i) in rows" :key="i" :title="r.raw">
            <td class="nowrap">{{ r.time || '—' }}</td>
            <td>{{ r.ip || '—' }}</td>
            <td>{{ r.method || '—' }}</td>
            <td class="uri" :title="r.path">{{ r.path || '—' }}</td>
            <td><span class="tag" :class="statusClass(r.status)">{{ r.status || '—' }}</span></td>
            <td class="muted">{{ r.bytes || '—' }}</td>
            <td class="muted uri2" :title="r.upstream">{{ r.upstream || '—' }}</td>
            <td class="muted">{{ r.request_time || '—' }}<span v-if="r.upstream_time"> / {{ r.upstream_time }}</span></td>
            <td class="ua" :title="r.user_agent">{{ r.user_agent || '—' }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else-if="loading" class="empty">加载中…</p>
      <p v-else class="empty">没有符合条件的访问日志。</p>
    </div>
  </div>
</template>

<script>
import { api } from '../../api'

export default {
  name: 'AccessLogs',
  data() {
    return {
      lines: 200,
      keyword: '',
      rows: [],
      path: '',
      note: '',
      loading: false,
      error: '',
      autoRefresh: false,
      _timer: null,
    }
  },
  watch: {
    autoRefresh(on) {
      if (this._timer) { clearInterval(this._timer); this._timer = null }
      if (on) this._timer = setInterval(() => this.load({ silent: true }), 5000)
    },
  },
  async mounted() {
    await this.load()
  },
  beforeUnmount() {
    if (this._timer) clearInterval(this._timer)
  },
  methods: {
    statusClass(s) {
      const n = Number(s)
      if (!n) return ''
      if (n >= 500) return 'lv-high'
      if (n >= 400) return 'lv-medium'
      if (n >= 300) return 'lv-low'
      return 'cat-cc'
    },
    async load(opts = {}) {
      this.loading = true
      if (!opts.silent) this.error = ''
      try {
        const r = await api.getAccessLogs({ lines: this.lines, keyword: this.keyword })
        this.rows = (r && r.data) || []
        this.path = (r && r.path) || ''
        this.note = (r && r.note) || ''
      } catch (e) {
        if (opts.silent) return
        this.error = '访问日志加载失败:' + e.message
      } finally {
        this.loading = false
      }
    },
    resetFilters() {
      this.lines = 200
      this.keyword = ''
      this.load()
    },
  },
}
</script>

<style scoped>
.access-logs { display: flex; flex-direction: column; gap: 12px; }
.filters { display: flex; flex-direction: column; gap: 10px; }
.f-row { display: flex; gap: 12px; align-items: flex-end; flex-wrap: wrap; }
.f-row.meta { align-items: center; font-size: 12px; }
.fld { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--muted); min-width: 140px; }
.fld.grow { flex: 1; min-width: 220px; }
.f-actions { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-left: auto; }
.table-card { padding: 0; overflow: hidden; }
.nowrap { white-space: nowrap; }
.uri { max-width: 260px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.uri2 { max-width: 160px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.ua { max-width: 220px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: var(--muted); }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { padding: 6px 10px; border-bottom: 1px solid #f1f3f7; text-align: left; vertical-align: top; }
th { color: #6c757d; font-weight: 500; background: #fafbfd; position: sticky; top: 0; }
tr:hover td { background: #f8fafc; }
.empty { text-align: center; color: #98a1ac; padding: 24px 0; }
.link-btn { background: none; border: none; color: #3d7dff; cursor: pointer; font-size: 13px; text-decoration: none; }
.tag { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 11px; background: #eef1f5; color: #4c5461; }
.tag.lv-high { background: #fde4de; color: #b43b28; }
.tag.lv-medium { background: #fff2d9; color: #96651c; }
.tag.lv-low { background: #e7f2ff; color: #2c5aa0; }
.tag.cat-cc { background: #e5f2ec; color: #2e6a4b; }
</style>
