<template>
  <div class="events">
    <!-- 筛选条 -->
    <div class="card filters">
      <div class="f-row">
        <div class="ranges">
          <button
            v-for="r in ranges"
            :key="r.key"
            class="chip"
            :class="{ active: range === r.key }"
            @click="setRange(r.key)"
          >{{ r.label }}</button>
        </div>
        <div class="custom-time">
          <input type="datetime-local" v-model="startLocal" :max="endLocal || undefined" />
          <span class="muted">→</span>
          <input type="datetime-local" v-model="endLocal" :min="startLocal || undefined" />
          <button v-if="startLocal || endLocal" class="btn ghost sm" @click="clearCustom">清除</button>
        </div>
      </div>

      <div class="f-row">
        <label class="fld">攻击类型
          <select v-model="category">
            <option value="">全部</option>
            <option v-for="c in filterOptions.categories" :key="c" :value="c">{{ c }}</option>
          </select>
        </label>
        <label class="fld">地域
          <select v-model="country">
            <option value="">全部</option>
            <option v-for="c in filterOptions.countries" :key="c" :value="c">{{ c }}</option>
          </select>
        </label>
        <label class="fld">处置动作
          <select v-model="action">
            <option value="">全部</option>
            <option value="block">拦截</option>
            <option value="challenge">人机验证</option>
            <option value="observe">观察</option>
            <option value="allow">放行(白名单)</option>
          </select>
        </label>
        <label class="fld">等级
          <select v-model="level">
            <option value="">全部</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
          </select>
        </label>
      </div>

      <div class="f-row">
        <label class="fld grow">攻击 IP
          <input v-model="ip" placeholder="精确匹配" @keyup.enter="reload" />
        </label>
        <label class="fld grow">目标站点
          <input v-model="host" placeholder="如 waf.example.com" @keyup.enter="reload" />
        </label>
        <label class="fld grow">关键字
          <input v-model="keyword" placeholder="URI / 规则 模糊" @keyup.enter="reload" />
        </label>
        <div class="f-actions">
          <button class="btn sm" @click="reload">查询</button>
          <button class="btn ghost sm" @click="resetFilters">重置</button>
          <label class="ck"><input type="checkbox" v-model="autoRefresh" style="width:auto" /> 自动刷新(5s)</label>
        </div>
      </div>
    </div>

    <div v-if="error" class="msg err">{{ error }}</div>

    <!-- 结果表 -->
    <div class="card table-card">
      <table v-if="rows.length">
        <thead>
          <tr>
            <th>时间</th><th>攻击 IP / 归属地</th><th>目标站点</th>
            <th>攻击类型</th><th>处置动作</th><th>命中规则</th><th>URI</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="e in rows" :key="e.id" class="clickable" @click="openDetail(e)">
            <td class="nowrap">{{ fmtTs(e.ts) }}</td>
            <td>
              <div>{{ e.ip || '—' }}</div>
              <div class="muted small">{{ e.region || '—' }}</div>
            </td>
            <td>{{ e.host || '—' }}</td>
            <td><span class="tag" :class="'cat-' + (e.category || 'unknown')">{{ e.category || '—' }}</span></td>
            <td><span class="tag" :class="actionClass(e.action)">{{ actionLabel(e.action) }}</span></td>
            <td>{{ e.rule || '—' }}</td>
            <td class="uri" :title="e.uri">{{ e.uri || '—' }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else-if="loading" class="empty">加载中…</p>
      <p v-else class="empty">没有符合条件的事件。</p>
    </div>

    <!-- 分页 -->
    <div v-if="pages > 1" class="pager">
      <button class="btn ghost sm" :disabled="page <= 1" @click="goPage(page - 1)">上一页</button>
      <span class="muted">第 {{ page }} / {{ pages }} 页 · 共 {{ total }} 条</span>
      <button class="btn ghost sm" :disabled="page >= pages" @click="goPage(page + 1)">下一页</button>
      <select v-model.number="size" class="size" @change="goPage(1)">
        <option :value="20">20/页</option>
        <option :value="50">50/页</option>
        <option :value="100">100/页</option>
      </select>
    </div>

    <!-- 详情抽屉 -->
    <div v-if="detail" class="modal-mask" @click.self="detail = null">
      <div class="modal">
        <h3>事件详情 #{{ detail.id }}</h3>
        <div class="detail-grid">
          <div class="dk">时间</div><div>{{ fmtTs(detail.ts) }}</div>
          <div class="dk">攻击 IP</div><div>{{ detail.ip || '—' }}</div>
          <div class="dk">归属地</div><div>{{ detail.region || '—' }}<span v-if="detail.iso" class="muted small"> ({{ detail.iso }}{{ detail.province ? ' / ' + detail.province : '' }}{{ detail.city ? ' / ' + detail.city : '' }})</span></div>
          <div class="dk">目标站点</div><div>{{ detail.host || '—' }}</div>
          <div class="dk">方法 / URI</div><div class="break">{{ detail.method }} {{ detail.uri }}</div>
          <div class="dk">攻击类型</div><div>{{ detail.category || '—' }}</div>
          <div class="dk">等级</div><div>{{ detail.level || '—' }}</div>
          <div class="dk">处置动作</div><div>{{ actionLabel(detail.action) }}</div>
          <div class="dk">命中规则</div><div>{{ detail.rule || '—' }}</div>
          <div class="dk">来源标识</div><div class="break muted">{{ detail.source_key || '—' }}</div>
          <div class="dk">详情</div><div class="break">{{ detail.detail || '—' }}</div>
        </div>
        <div class="row modal-actions">
          <div class="spacer"></div>
          <button class="btn ghost" @click="detail = null">关闭</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script>
import { api } from '../../api'
import { fmtTs } from '../../utils/time'

const RANGES = [
  { key: '1h', label: '1 小时' },
  { key: '24h', label: '24 小时' },
  { key: '7d', label: '7 天' },
  { key: '30d', label: '30 天' },
]

export default {
  name: 'WafEvents',
  data() {
    return {
      ranges: RANGES,
      range: '24h',
      startLocal: '',
      endLocal: '',
      category: '',
      country: '',
      action: '',
      level: '',
      ip: '',
      host: '',
      keyword: '',
      rows: [],
      total: 0,
      pages: 0,
      page: 1,
      size: 20,
      loading: false,
      error: '',
      autoRefresh: false,
      detail: null,
      filterOptions: { categories: [], countries: [] },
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
    await Promise.all([this.loadFilters(), this.load()])
  },
  beforeUnmount() {
    if (this._timer) clearInterval(this._timer)
  },
  methods: {
    fmtTs,
    actionLabel(a) {
      return ({ block: '拦截', challenge: '人机验证', observe: '观察', allow: '放行' })[a] || (a || '—')
    },
    actionClass(a) {
      return ({ block: 'lv-high', challenge: 'cat-human', observe: 'lv-low', allow: 'cat-cc' })[a] || ''
    },
    buildParams() {
      const p = { page: this.page, size: this.size }
      if (this.startLocal || this.endLocal) {
        // datetime-local 是浏览器本地时间,转成 RFC3339 交给后端(后端按 UTC 存)。
        if (this.startLocal) p.start = new Date(this.startLocal).toISOString()
        if (this.endLocal) p.end = new Date(this.endLocal).toISOString()
      } else {
        p.range = this.range
      }
      if (this.category) p.category = this.category
      if (this.country) p.country = this.country
      if (this.action) p.action = this.action
      if (this.level) p.level = this.level
      if (this.ip) p.ip = this.ip
      if (this.host) p.host = this.host
      if (this.keyword) p.keyword = this.keyword
      return p
    },
    async load(opts = {}) {
      this.loading = true
      if (!opts.silent) this.error = ''
      try {
        const r = await api.wafEvents(this.buildParams())
        this.rows = (r && r.data) || []
        this.total = (r && r.total) || 0
        this.pages = (r && r.pages) || 0
        if (r && r.page) this.page = r.page
      } catch (e) {
        if (opts.silent) return
        this.error = '事件加载失败:' + e.message
      } finally {
        this.loading = false
      }
    },
    async loadFilters() {
      try {
        const f = await api.wafEventFilters()
        this.filterOptions = {
          categories: (f && f.categories) || [],
          countries: (f && f.countries) || [],
        }
      } catch {
        // 候选值失败不阻断主表,下拉留空即可。
      }
    },
    reload() {
      this.page = 1
      this.load()
    },
    goPage(n) {
      if (n < 1) n = 1
      if (this.pages && n > this.pages) n = this.pages
      this.page = n
      this.load()
    },
    setRange(k) {
      if (this.range === k && !this.startLocal && !this.endLocal) return
      this.range = k
      this.startLocal = ''
      this.endLocal = ''
      this.reload()
    },
    clearCustom() {
      this.startLocal = ''
      this.endLocal = ''
      this.reload()
    },
    resetFilters() {
      this.range = '24h'
      this.startLocal = ''
      this.endLocal = ''
      this.category = ''
      this.country = ''
      this.action = ''
      this.level = ''
      this.ip = ''
      this.host = ''
      this.keyword = ''
      this.reload()
    },
    openDetail(e) {
      this.detail = e
    },
  },
}
</script>

<style scoped>
.events { display: flex; flex-direction: column; gap: 12px; }
.filters { display: flex; flex-direction: column; gap: 12px; }
.f-row { display: flex; gap: 12px; align-items: flex-end; flex-wrap: wrap; }
.ranges { display: flex; gap: 6px; }
.chip { padding: 4px 12px; border-radius: 999px; border: 1px solid #d9dee6; background: #fff; cursor: pointer; font-size: 13px; }
.chip.active { background: #3d7dff; color: #fff; border-color: #3d7dff; }
.custom-time { display: flex; gap: 6px; align-items: center; }
.custom-time input { width: auto; }
.fld { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--muted); min-width: 140px; }
.fld.grow { flex: 1; min-width: 180px; }
.f-actions { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-left: auto; }
.table-card { padding: 0; overflow: hidden; }
.nowrap { white-space: nowrap; }
.small { font-size: 12px; }
.uri { max-width: 280px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.clickable { cursor: pointer; }
.clickable:hover { background: #f8fafc; }
.tag.lv-high { background: #fde4de; color: #b43b28; }
.tag.lv-medium { background: #fff2d9; color: #96651c; }
.tag.lv-low { background: #e7f2ff; color: #2c5aa0; }
.tag.cat-cc { background: #e5f2ec; color: #2e6a4b; }
.tag.cat-injection { background: #fde4de; color: #b43b28; }
.tag.cat-blacklist { background: #fde4de; color: #b43b28; }
.tag.cat-whitelist { background: #e5f2ec; color: #2e6a4b; }
.tag.cat-human { background: #ece7fb; color: #5a3fa0; }
.pager { display: flex; gap: 12px; align-items: center; justify-content: center; }
.pager .size { width: auto; }
.detail-grid { display: grid; grid-template-columns: 96px 1fr; gap: 8px 12px; font-size: 13px; }
.detail-grid .dk { color: var(--muted); }
.detail-grid .break { word-break: break-all; }
</style>
