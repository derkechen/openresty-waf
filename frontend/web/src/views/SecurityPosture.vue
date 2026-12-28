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
        <button class="btn ghost sm" @click="refreshAll">刷新</button>
        <span class="stamp">数据更新:{{ lastUpdate || '—' }}</span>
      </div>
    </div>

    <div v-if="error" class="msg err">{{ error }}</div>

    <div class="kpis">
      <div class="kpi">
        <div class="lbl">访问总数</div>
        <div class="val">{{ fmt(summary.access_total) }}</div>
        <div class="sub">自启动累计(含放行)</div>
      </div>
      <div class="kpi warn">
        <div class="lbl">拦截总数</div>
        <div class="val">{{ fmt(summary.block_total) }}</div>
        <div class="sub">当前区间 {{ rangeLabel }}</div>
      </div>
      <div class="kpi">
        <div class="lbl">独立访客</div>
        <div class="val">{{ fmt(summary.unique_visitors) }}</div>
        <div class="sub">今日 UTC 去重 IP</div>
      </div>
      <div class="kpi danger">
        <div class="lbl">攻击者数</div>
        <div class="val">{{ fmt(summary.attacker_count) }}</div>
        <div class="sub">区间内触发拦截的 IP</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-hd">拦截 / 请求趋势<span class="hint">{{ trendUnit === 'minute' ? '分钟' : '小时' }}粒度</span></div>
        <div ref="trend" class="chart trend"></div>
      </div>
      <div class="card">
        <div class="card-hd">攻击类型分布</div>
        <div ref="cat" class="chart cat"></div>
      </div>
    </div>

    <div class="grid-3">
      <div class="card">
        <div class="card-hd">攻击者 IP Top</div>
        <div ref="topIps" class="chart bar"></div>
      </div>
      <div class="card">
        <div class="card-hd">被攻击站点 Top</div>
        <div ref="topHosts" class="chart bar"></div>
      </div>
      <div class="card">
        <div class="card-hd">规则命中 Top</div>
        <div ref="topRules" class="chart bar"></div>
      </div>
    </div>

    <div class="card">
      <div class="card-hd">
        最近拦截事件
        <span class="hint">每 {{ liveInterval }} 秒自动刷新</span>
      </div>
      <table class="tbl">
        <thead>
          <tr>
            <th>时间</th><th>IP</th><th>地域</th><th>站点</th><th>URI</th>
            <th>规则</th><th>类型</th><th>等级</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(e, i) in recent" :key="i">
            <td>{{ fmtTs(e.ts) }}</td>
            <td>{{ e.ip || '—' }}</td>
            <td>{{ e.country || e.iso || '—' }}</td>
            <td>{{ e.host || '—' }}</td>
            <td class="uri" :title="e.uri">{{ e.uri || '—' }}</td>
            <td>{{ e.rule || '—' }}</td>
            <td><span class="tag" :class="'cat-' + (e.category || 'unknown')">{{ e.category || '—' }}</span></td>
            <td><span class="tag" :class="'lv-' + (e.level || 'medium')">{{ e.level || '—' }}</span></td>
          </tr>
          <tr v-if="recent.length === 0">
            <td colspan="8" class="empty">暂无拦截事件</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<script>
import { api } from '../api'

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
  data() {
    return {
      ranges: RANGES,
      range: '24h',
      summary: {},
      trend: { buckets: [], attacks: [], requests: [], unit: 'minute' },
      top: { top_ips: [], top_hosts: [], top_cats: [], top_rules: [], top_regions: [] },
      recent: [],
      liveInterval: 5,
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
    trendUnit() {
      return this.trend.unit || 'minute'
    },
  },
  async mounted() {
    await this.refreshAll()
    // 事件表 5 秒轮询;summary/timeseries/top 15 秒轮询,避免频繁打 DB。
    this._timers.push(setInterval(() => this.refreshLive(), this.liveInterval * 1000))
    this._timers.push(setInterval(() => this.refreshAggregates(), 15000))
    window.addEventListener('resize', this.onResize)
  },
  beforeUnmount() {
    this._timers.forEach((t) => clearInterval(t))
    window.removeEventListener('resize', this.onResize)
    Object.values(this.charts).forEach((c) => c && c.dispose && c.dispose())
  },
  methods: {
    fmt(n) {
      if (n === undefined || n === null) return '0'
      return Number(n).toLocaleString()
    },
    fmtTs(ts) {
      if (!ts) return '—'
      const d = new Date(ts)
      if (Number.isNaN(d.getTime())) return String(ts)
      return d.toLocaleString()
    },
    async setRange(k) {
      if (this.range === k) return
      this.range = k
      await this.refreshAggregates()
    },
    async refreshAll() {
      await Promise.all([this.refreshAggregates(), this.refreshLive()])
    },
    async refreshAggregates() {
      this.error = ''
      try {
        const [s, t, p] = await Promise.all([
          api.postureSummary(this.range),
          api.postureTimeseries(this.range),
          api.postureTop(this.range, 10),
        ])
        this.summary = s || {}
        this.trend = t || this.trend
        this.top = p || this.top
        this.lastUpdate = new Date().toLocaleTimeString()
        await this.renderCharts()
      } catch (e) {
        this.error = '聚合数据拉取失败:' + e.message
      }
    },
    async refreshLive() {
      try {
        const r = await api.postureLive()
        if (r && Array.isArray(r.recent_blocked)) this.recent = r.recent_blocked
      } catch (e) {
        // live 失败静默:拦截事件表属信息展示,不打断主流程。
        this.error = this.error || ('实时数据拉取失败:' + e.message)
      }
    },
    async renderCharts() {
      const echarts = await loadEcharts()
      this.ensureChart('trend', this.$refs.trend, echarts)
      this.ensureChart('cat', this.$refs.cat, echarts)
      this.ensureChart('topIps', this.$refs.topIps, echarts)
      this.ensureChart('topHosts', this.$refs.topHosts, echarts)
      this.ensureChart('topRules', this.$refs.topRules, echarts)
      this.charts.trend.setOption(this.trendOption(), true)
      this.charts.cat.setOption(this.catOption(), true)
      this.charts.topIps.setOption(this.barOption(this.top.top_ips, 'IP'), true)
      this.charts.topHosts.setOption(this.barOption(this.top.top_hosts, '站点'), true)
      this.charts.topRules.setOption(this.barOption(this.top.top_rules, '规则'), true)
    },
    ensureChart(key, el, echarts) {
      if (!el) return
      if (this.charts[key]) {
        this.charts[key].dispose()
      }
      this.charts[key] = echarts.init(el)
    },
    onResize() {
      Object.values(this.charts).forEach((c) => c && c.resize && c.resize())
    },
    trendOption() {
      const b = this.trend.buckets || []
      return {
        ...CHART_DEFAULTS,
        tooltip: { trigger: 'axis', axisPointer: { type: 'cross' } },
        legend: { data: ['拦截', '请求'], right: 12, top: 4 },
        xAxis: { type: 'category', data: b, axisLabel: { hideOverlap: true } },
        yAxis: [
          { type: 'value', name: '拦截', position: 'left' },
          { type: 'value', name: '请求', position: 'right' },
        ],
        series: [
          {
            name: '拦截', type: 'line', smooth: true, yAxisIndex: 0,
            data: this.trend.attacks || [],
            itemStyle: { color: '#e0654f' },
            areaStyle: { color: 'rgba(224,101,79,0.15)' },
          },
          {
            name: '请求', type: 'line', smooth: true, yAxisIndex: 1,
            data: this.trend.requests || [],
            itemStyle: { color: '#3d7dff' },
          },
        ],
      }
    },
    catOption() {
      const data = (this.top.top_cats || []).map((x) => ({ name: x.key || 'unknown', value: x.count }))
      return {
        grid: undefined,
        tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
        legend: { bottom: 0, type: 'scroll' },
        series: [
          {
            type: 'pie',
            radius: ['45%', '70%'],
            center: ['50%', '45%'],
            data,
            label: { formatter: '{b}\n{d}%', fontSize: 11 },
            emphasis: { scale: true, scaleSize: 6 },
          },
        ],
      }
    },
    barOption(items, nameField) {
      const arr = items || []
      const cats = arr.map((x) => x.key || '—').reverse()
      const vals = arr.map((x) => x.count).reverse()
      return {
        ...CHART_DEFAULTS,
        grid: { left: 8, right: 20, top: 8, bottom: 8, containLabel: true },
        tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
        xAxis: { type: 'value' },
        yAxis: { type: 'category', data: cats, axisTick: { show: false } },
        series: [
          {
            type: 'bar',
            name: nameField,
            data: vals,
            itemStyle: { color: '#3d7dff', borderRadius: [0, 4, 4, 0] },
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
  grid-template-columns: 2fr 1fr;
  gap: 12px;
}
.grid-3 {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 12px;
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
.chart {
  width: 100%;
  height: 260px;
}
.chart.trend { height: 280px; }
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
</style>
