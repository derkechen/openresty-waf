<template>
  <div class="posture">
    <div class="toolbar">
      <div class="ranges">
        <button
          v-for="r in ranges"
          :key="r.key"
          class="chip"
          :class="{ active: range === r.key }"
          @click="setRange(r.key)"
        >{{ r.label }}</button>
      </div>
      <div class="actions">
        <label class="site-pick">
          站点
          <select v-model.number="siteId" @change="onSiteChange">
            <option :value="0">全部站点</option>
            <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }}</option>
          </select>
          <InfoTip html="按站点查看:选中后拦截趋势、类型/地域/IP/规则 Top、拦截总数与攻击者数都只统计该站点域名命中的事件。访问总数、独立访客来自引擎的全局计数,不区分站点,始终为全站口径。" />
        </label>
        <button class="btn ghost sm" @click="refreshAll">刷新</button>
        <span class="stamp">数据更新:{{ lastUpdate || '—' }}</span>
      </div>
    </div>

    <div v-if="error" class="msg err">{{ error }}</div>
    <div v-if="scoped" class="msg scoped-tip">
      当前正在查看「{{ currentSiteName }}」的安全态势;访问总数、独立访客、请求趋势为全局口径,不随站点筛选变化。
    </div>

    <div class="kpis">
      <div class="kpi">
        <div class="lbl">访问总数<InfoTip html="服务启动以来累计处理的请求总数(全局口径,含放行与拦截),不区分站点。" /></div>
        <div class="val">{{ fmt(summary.access_total) }}</div>
      </div>
      <div class="kpi warn">
        <div class="lbl">拦截总数<InfoTip :html="'当前所选区间(' + rangeLabel + ')内被防护规则命中的请求数。'" /></div>
        <div class="val">{{ fmt(summary.block_total) }}</div>
      </div>
      <div class="kpi">
        <div class="lbl">独立访客<InfoTip html="今日(按服务器本地自然日切)去重后的访问 IP 数量。" /></div>
        <div class="val">{{ fmt(summary.unique_visitors) }}</div>
      </div>
      <div class="kpi danger">
        <div class="lbl">攻击者数<InfoTip html="当前区间内至少触发过一次拦截的去重 IP 数。" /></div>
        <div class="val">{{ fmt(summary.attacker_count) }}</div>
      </div>
    </div>

    <!-- 拦截趋势与请求趋势拆成两张独立卡,不再共用 dual-axis。 -->
    <div class="grid-2">
      <div class="card">
        <div class="card-hd">
          拦截趋势
          <span class="hint">{{ trendUnitLabel }} · 共 {{ fmt(summary.block_total) }} 次</span>
        </div>
        <div class="chart-wrap">
          <div v-show="hasAttacks" ref="trendBlock" class="chart trend"></div>
          <div v-if="!hasAttacks" class="empty-block">当前区间无拦截记录</div>
        </div>
      </div>
      <div class="card">
        <div class="card-hd">
          请求趋势
          <span class="hint">{{ trendUnitLabel }}</span>
        </div>
        <div class="chart-wrap">
          <div v-show="hasRequests" ref="trendReq" class="chart trend"></div>
          <div v-if="!hasRequests" class="empty-block">当前区间无请求数据</div>
        </div>
      </div>
    </div>

    <!-- 两张饼图:攻击类型分布 + 地域分布(top_regions 现返回中文国家名,需求 1)。 -->
    <div class="grid-2">
      <div class="card">
        <div class="card-hd">攻击类型分布</div>
        <div class="chart-wrap">
          <div v-show="hasCats" ref="cat" class="chart bar"></div>
          <div v-if="!hasCats" class="empty-block">尚无类型命中</div>
        </div>
      </div>
      <div class="card">
        <div class="card-hd">地域分布</div>
        <div class="chart-wrap">
          <div v-show="nonEmpty(top.top_regions)" ref="topRegions" class="chart bar"></div>
          <div v-if="!nonEmpty(top.top_regions)" class="empty-block">暂无拦截记录</div>
        </div>
      </div>
    </div>

    <div class="grid-3">
      <div class="card">
        <div class="card-hd">攻击者 IP Top</div>
        <div class="chart-wrap">
          <div v-show="nonEmpty(top.top_ips)" ref="topIps" class="chart bar"></div>
          <div v-if="!nonEmpty(top.top_ips)" class="empty-block">暂无拦截记录</div>
        </div>
      </div>
      <div class="card">
        <div class="card-hd">被攻击站点 Top</div>
        <div class="chart-wrap">
          <div v-show="nonEmpty(top.top_hosts)" ref="topHosts" class="chart bar"></div>
          <div v-if="!nonEmpty(top.top_hosts)" class="empty-block">暂无拦截记录</div>
        </div>
      </div>
      <div class="card">
        <div class="card-hd">规则命中 Top</div>
        <div class="chart-wrap">
          <div v-show="nonEmpty(top.top_rules)" ref="topRules" class="chart bar"></div>
          <div v-if="!nonEmpty(top.top_rules)" class="empty-block">暂无拦截记录</div>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-hd">
        拦截事件
        <span class="hint">明细已迁移至独立页,支持按类型 / 地域 / 时间查询</span>
      </div>
      <div class="events-entry">
        <router-link class="btn ghost sm" :to="{ name: 'waf-events' }">查看全部拦截事件 →</router-link>
      </div>
    </div>
  </div>
</template>

<script>
import { api } from '../api'
import { fmtTs, fmtBucket } from '../utils/time'
import InfoTip from '../components/InfoTip.vue'

// 图表库只在真正进入本页时才拉,避免拖慢首屏。
let echartsPromise = null
function loadEcharts() {
  if (!echartsPromise) echartsPromise = import('echarts')
  return echartsPromise
}

const RANGES = [
  { key: '1h', label: '1 小时' },
  { key: '24h', label: '24 小时' },
  { key: '7d', label: '7 天' },
  { key: '30d', label: '30 天' },
]

const CHART_DEFAULTS = {
  grid: { left: 40, right: 16, top: 24, bottom: 30, containLabel: true },
  tooltip: { trigger: 'axis' },
  textStyle: { fontSize: 12 },
}

export default {
  name: 'SecurityPosture',
  components: { InfoTip },
  data() {
    return {
      ranges: RANGES,
      range: '24h',
      sites: [],
      siteId: 0,
      summary: {},
      trend: { buckets: [], attacks: [], requests: [], unit: 'minute' },
      top: { top_ips: [], top_hosts: [], top_cats: [], top_rules: [], top_regions: [] },
      lastUpdate: '',
      error: '',
      charts: {},
      _timers: [],
    }
  },
  computed: {
    rangeLabel() {
      const r = RANGES.find((x) => x.key === this.range)
      return r ? r.label : this.range
    },
    scoped() {
      return Number(this.siteId) > 0
    },
    currentSiteName() {
      const s = this.sites.find((x) => Number(x.id) === Number(this.siteId))
      return s ? s.name : '#' + this.siteId
    },
    trendUnitLabel() {
      return (this.trend.unit === 'hour' ? '小时' : '分钟') + '粒度'
    },
    hasAttacks() {
      const a = this.trend.attacks || []
      return a.some((x) => Number(x) > 0)
    },
    hasRequests() {
      const r = this.trend.requests || []
      return r.some((x) => Number(x) > 0)
    },
    hasCats() {
      return this.nonEmpty(this.top.top_cats)
    },
  },
  async mounted() {
    this.loadSites()
    await this.refreshAll()
    // summary/timeseries/top 15 秒轮询,避免频繁打 DB。事件明细已迁至独立页,本页不再轮询 live。
    this._timers.push(setInterval(() => this.refreshAggregates(), 15000))
    window.addEventListener('resize', this.onResize)
  },
  beforeUnmount() {
    this._timers.forEach((t) => clearInterval(t))
    window.removeEventListener('resize', this.onResize)
    Object.values(this.charts).forEach((c) => c && c.dispose && c.dispose())
    this.charts = {}
  },
  methods: {
    fmtTs,
    fmtBucket,
    fmt(n) {
      if (n === undefined || n === null) return '0'
      return Number(n).toLocaleString()
    },
    nonEmpty(arr) {
      return Array.isArray(arr) && arr.length > 0
    },
    async setRange(k) {
      if (this.range === k) return
      this.range = k
      await this.refreshAggregates()
    },
    async loadSites() {
      try {
        const r = await api.getSites()
        this.sites = (r && r.sites) || []
      } catch {
        // 站点列表拉取失败不阻断态势页,下拉留"全部站点"即可。
        this.sites = []
      }
    },
    async onSiteChange() {
      await this.refreshAggregates()
    },
    async refreshAll() {
      await this.refreshAggregates()
    },
    async refreshAggregates() {
      this.error = ''
      try {
        const sid = this.siteId
        const [s, t, p] = await Promise.all([
          api.postureSummary(this.range, sid),
          api.postureTimeseries(this.range, sid),
          api.postureTop(this.range, 10, sid),
        ])
        this.summary = s || {}
        this.trend = this.normalizeTrend(t)
        this.top = this.normalizeTop(p)
        this.lastUpdate = new Date().toLocaleTimeString()
        await this.$nextTick()
        await this.renderCharts()
      } catch (e) {
        this.error = '聚合数据拉取失败:' + e.message
      }
    },
    normalizeTrend(t) {
      const base = { buckets: [], attacks: [], requests: [], unit: 'minute' }
      if (!t || typeof t !== 'object') return base
      return {
        buckets: Array.isArray(t.buckets) ? t.buckets : [],
        attacks: Array.isArray(t.attacks) ? t.attacks : [],
        requests: Array.isArray(t.requests) ? t.requests : [],
        unit: t.unit || 'minute',
      }
    },
    normalizeTop(p) {
      const arr = (v) => Array.isArray(v) ? v : []
      const base = { top_ips: [], top_hosts: [], top_cats: [], top_rules: [], top_regions: [] }
      if (!p || typeof p !== 'object') return base
      return {
        top_ips: arr(p.top_ips),
        top_hosts: arr(p.top_hosts),
        top_cats: arr(p.top_cats),
        top_rules: arr(p.top_rules),
        top_regions: arr(p.top_regions),
      }
    },
    async renderCharts() {
      const echarts = await loadEcharts()
      // 数据缺失时不 init echarts,避免运行时 option.series/axis 为 undefined 触发
      // "Cannot read properties of undefined (reading 'type')" 类报错。
      this.renderOne(echarts, 'trendBlock', this.hasAttacks, () => this.blockTrendOption())
      this.renderOne(echarts, 'trendReq', this.hasRequests, () => this.reqTrendOption())
      this.renderOne(echarts, 'cat', this.hasCats, () => this.catOption())
      this.renderOne(echarts, 'topRegions', this.nonEmpty(this.top.top_regions), () => this.regionOption())
      this.renderOne(echarts, 'topIps', this.nonEmpty(this.top.top_ips), () => this.barOption(this.top.top_ips, 'IP', '#e0654f'))
      this.renderOne(echarts, 'topHosts', this.nonEmpty(this.top.top_hosts), () => this.barOption(this.top.top_hosts, '站点', '#3d7dff'))
      this.renderOne(echarts, 'topRules', this.nonEmpty(this.top.top_rules), () => this.barOption(this.top.top_rules, '规则', '#f2a44b'))
    },
    renderOne(echarts, key, show, optFn) {
      const el = this.$refs[key]
      if (!show || !el) {
        if (this.charts[key]) {
          this.charts[key].dispose()
          delete this.charts[key]
        }
        return
      }
      if (!this.charts[key]) {
        this.charts[key] = echarts.init(el)
      }
      this.charts[key].setOption(optFn(), true)
    },
    onResize() {
      Object.values(this.charts).forEach((c) => c && c.resize && c.resize())
    },
    blockTrendOption() {
      // buckets 现在是 RFC3339 UTC,按浏览器本地时区渲染为轴标签(需求 3)。
      const b = (this.trend.buckets || []).map((x) => this.fmtBucket(x, this.trend.unit))
      return {
        ...CHART_DEFAULTS,
        tooltip: { trigger: 'axis', axisPointer: { type: 'cross' } },
        xAxis: { type: 'category', data: b, axisLabel: { hideOverlap: true } },
        yAxis: { type: 'value', name: '拦截', minInterval: 1 },
        series: [
          {
            name: '拦截', type: 'line', smooth: true, symbolSize: 6,
            data: this.trend.attacks || [],
            itemStyle: { color: '#e0654f' },
            areaStyle: { color: 'rgba(224,101,79,0.18)' },
          },
        ],
      }
    },
    reqTrendOption() {
      const b = (this.trend.buckets || []).map((x) => this.fmtBucket(x, this.trend.unit))
      return {
        ...CHART_DEFAULTS,
        tooltip: { trigger: 'axis', axisPointer: { type: 'cross' } },
        xAxis: { type: 'category', data: b, axisLabel: { hideOverlap: true } },
        yAxis: { type: 'value', name: '请求', minInterval: 1 },
        series: [
          {
            name: '请求', type: 'line', smooth: true, symbolSize: 6,
            data: this.trend.requests || [],
            itemStyle: { color: '#3d7dff' },
            areaStyle: { color: 'rgba(61,125,255,0.12)' },
          },
        ],
      }
    },
    catOption() {
      const data = (this.top.top_cats || [])
        .filter((x) => x && (x.count > 0))
        .map((x) => ({ name: x.key || 'unknown', value: x.count }))
      return {
        tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
        legend: { bottom: 0, type: 'scroll', textStyle: { fontSize: 11 } },
        series: [
          {
            type: 'pie',
            radius: ['45%', '70%'],
            center: ['50%', '42%'],
            data,
            label: { formatter: '{b}\n{d}%', fontSize: 11 },
            emphasis: { scale: true, scaleSize: 6 },
          },
        ],
      }
    },
    regionOption() {
      // top_regions 后端返回的是 country(中文国家名),这里直接以 key 作标签(需求 1)。
      const data = (this.top.top_regions || [])
        .filter((x) => x && (x.count > 0))
        .map((x) => ({ name: x.key || '未知', value: x.count }))
      return {
        tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
        legend: { bottom: 0, type: 'scroll', textStyle: { fontSize: 11 } },
        series: [
          {
            type: 'pie',
            radius: ['45%', '70%'],
            center: ['50%', '42%'],
            data,
            label: { formatter: '{b}\n{d}%', fontSize: 11 },
            emphasis: { scale: true, scaleSize: 6 },
          },
        ],
      }
    },
    barOption(items, nameField, color) {
      const arr = Array.isArray(items) ? items : []
      const cats = arr.map((x) => (x && x.key) || '—').reverse()
      const vals = arr.map((x) => (x && Number(x.count)) || 0).reverse()
      return {
        ...CHART_DEFAULTS,
        grid: { left: 8, right: 24, top: 8, bottom: 8, containLabel: true },
        tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
        xAxis: { type: 'value', minInterval: 1 },
        yAxis: { type: 'category', data: cats, axisTick: { show: false } },
        series: [
          {
            type: 'bar',
            name: nameField,
            data: vals,
            itemStyle: { color: color || '#3d7dff', borderRadius: [0, 4, 4, 0] },
            label: { show: true, position: 'right', fontSize: 11 },
          },
        ],
      }
    },
  },
}
</script>

<style scoped>
.posture {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.ranges {
  display: flex;
  gap: 6px;
}
.chip {
  padding: 4px 12px;
  border-radius: 999px;
  border: 1px solid #d9dee6;
  background: #fff;
  cursor: pointer;
  font-size: 13px;
}
.chip.active {
  background: #3d7dff;
  color: #fff;
  border-color: #3d7dff;
}
.actions {
  display: flex;
  gap: 10px;
  align-items: center;
  color: #6c757d;
  font-size: 12px;
}
.site-pick {
  display: flex;
  align-items: center;
  gap: 6px;
  color: #6c757d;
  font-size: 13px;
}
.site-pick select {
  width: auto;
  min-width: 120px;
  padding: 3px 8px;
  font-size: 13px;
}
.scoped-tip {
  background: #eef4ff;
  color: #2c5aa0;
  border: 1px solid #d5e4ff;
}
.kpis {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
}
.kpi {
  padding: 14px 16px;
  background: #fff;
  border-radius: 10px;
  border: 1px solid #eef1f5;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.03);
}
.kpi.warn { border-left: 4px solid #f2a44b; }
.kpi.danger { border-left: 4px solid #e0654f; }
.kpi .lbl { color: #6c757d; font-size: 12px; }
.kpi .val { font-size: 26px; font-weight: 600; margin-top: 4px; }
.kpi .sub { color: #98a1ac; font-size: 11px; margin-top: 4px; }
.grid-2 {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}
.grid-4 {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
}
.grid-3 {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 12px;
}
@media (max-width: 1100px) {
  .grid-4 { grid-template-columns: repeat(2, 1fr); }
}
@media (max-width: 720px) {
  .grid-2, .grid-4, .grid-3 { grid-template-columns: 1fr; }
  .kpis { grid-template-columns: repeat(2, 1fr); }
}
.card {
  background: #fff;
  border: 1px solid #eef1f5;
  border-radius: 10px;
  padding: 12px;
}
.card-hd {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-weight: 600;
  margin-bottom: 6px;
}
.hint { color: #98a1ac; font-weight: 400; font-size: 12px; }
.chart-wrap { position: relative; width: 100%; }
.chart {
  width: 100%;
  height: 240px;
}
.chart.trend { height: 260px; }
.empty-block {
  height: 240px;
  display: flex;
  align-items: center;
  justify-content: center;
  color: #98a1ac;
  font-size: 13px;
  background: repeating-linear-gradient(45deg, #fafbfd, #fafbfd 10px, #f5f7fa 10px, #f5f7fa 20px);
  border-radius: 8px;
}
.tbl {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
.tbl th, .tbl td {
  padding: 6px 8px;
  border-bottom: 1px solid #f1f3f7;
  text-align: left;
}
.tbl th { color: #6c757d; font-weight: 500; background: #fafbfd; }
.tbl td.uri {
  max-width: 320px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.tbl .empty { text-align: center; color: #98a1ac; padding: 20px 0; }
.events-entry { padding: 4px 0; }
.tag {
  display: inline-block;
  padding: 1px 8px;
  border-radius: 999px;
  font-size: 11px;
  background: #eef1f5;
  color: #4c5461;
}
.tag.lv-high { background: #fde4de; color: #b43b28; }
.tag.lv-medium { background: #fff2d9; color: #96651c; }
.tag.lv-low { background: #e7f2ff; color: #2c5aa0; }
.tag.cat-cc { background: #e5f2ec; color: #2e6a4b; }
.tag.cat-injection { background: #fde4de; color: #b43b28; }
/* 人机验证(Anubis)维度:category 由后端事件归类直接透传,这里只补配色。 */
.tag.cat-human { background: #ece7fb; color: #5a3fa0; }
</style>
