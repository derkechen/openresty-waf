<template>
  <div class="sp">
    <!-- ===== 工具条:口径说明 + 站点/区间筛选 + 刷新状态 ===== -->
    <div class="sp-bar">
      <div class="sp-bar-l">
        <span class="sp-pulse" :class="{ busy: loading }"><i></i>{{ loading ? '正在取数' : '每 15 秒自动刷新' }}</span>
        <span class="sp-stamp">更新于 {{ lastUpdate || '—' }}</span>
        <span v-if="scoped" class="sp-scope">
          仅看「{{ currentSiteName }}」
          <InfoTip html="选中站点后,<b>拦截类</b>指标(拦截次数 / 攻击者 IP / 拦截来源地域 / 攻击类型 / 规则 Top)只统计该站点域名命中的事件;<b>访问类</b>指标(请求总数 / 区间请求 / 独立访客 / QPS / 访问来源地域)来自引擎的全局计数,本身不区分站点,已用<i>全局</i>角标标出。" />
        </span>
      </div>
      <div class="sp-bar-r">
        <select v-model.number="siteId" class="sp-sel" title="按站点查看" @change="onSiteChange">
          <option :value="0">全部站点</option>
          <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }}</option>
        </select>
        <select v-model="range" class="sp-sel" title="统计区间" @change="refreshAggregates">
          <option v-for="r in ranges" :key="r.key" :value="r.key">{{ r.drop }}</option>
        </select>
        <button class="sp-icon-btn" :class="{ spin: loading }" title="立即刷新" @click="refreshAggregates">⟳</button>
      </div>
    </div>

    <div v-if="error" class="msg err">{{ error }}</div>

    <!-- ===== 指标带:访问 / 拦截 / 实时 QPS(对应视觉参考顶部的分组指标卡) ===== -->
    <div class="sp-metrics">
      <section v-for="g in metricGroups" :key="g.key" class="sp-card sp-mgroup">
        <header class="sp-gh">
          {{ g.title }}<InfoTip :html="g.tip" />
          <span class="spacer"></span>
          <router-link v-if="g.link" class="sp-glink" :to="{ name: g.link }">{{ g.linkText }} →</router-link>
        </header>
        <div v-for="(row, ri) in g.rows" :key="ri" class="sp-cells" :class="{ sub: ri > 0 }">
          <div v-for="c in row" :key="c.k" class="sp-cell">
            <div class="sp-cell-l">
              <i :style="{ background: c.tone }"></i>{{ c.label }}
              <span v-if="c.global && scoped" class="sp-g">全局</span>
              <InfoTip v-if="c.tip" :html="c.tip" />
            </div>
            <div class="sp-cell-v" :title="c.full || ''" :class="{ dim: c.value === '—' }">{{ c.value }}</div>
            <div class="sp-cell-s">{{ c.sub }}</div>
          </div>
        </div>
      </section>

      <section class="sp-card sp-qps">
        <header class="sp-gh">
          实时 QPS<InfoTip :html="hintQps" />
          <span class="spacer"></span>
          <b class="sp-qps-now">{{ qpsNowText }}</b>
          <button class="sp-icon-btn sm" :class="{ spin: loading }" title="立即刷新" @click="refreshAggregates">⟳</button>
        </header>
        <div v-if="hasQps" class="sp-qps-bars">
          <i
            v-for="(p, i) in qpsBars"
            :key="i"
            :style="{ height: p.h + '%' }"
            :title="p.label + ' · ' + p.rate + ' req/s'"
          ></i>
        </div>
        <div v-else class="sp-empty short">{{ qpsEmptyText }}</div>
        <footer class="sp-qps-foot">
          <span>峰值 <b>{{ qpsPeakText }}</b></span>
          <span>均值 <b>{{ qpsAvgText }}</b></span>
          <span class="spacer"></span>
          <span class="sp-qps-note">{{ qpsWindowNote }}</span>
        </footer>
      </section>
    </div>

    <!-- ===== 主区:来源地域排行 + 访问/拦截双趋势 ===== -->
    <div class="sp-main">
      <section class="sp-card sp-geo">
        <header class="sp-gh">
          来源地域<InfoTip :html="hintGeo" />
          <span class="spacer"></span>
          <div class="sp-seg">
            <button :class="{ on: geoMode === 'visit' }" @click="geoMode = 'visit'">访问来源</button>
            <button :class="{ on: geoMode === 'block' }" @click="geoMode = 'block'">仅拦截</button>
          </div>
        </header>
        <div class="sp-geo-sum">
          <div class="sp-geo-kpi"><span>覆盖国家 / 地区</span><b>{{ geoStat.regions }}</b></div>
          <div class="sp-geo-kpi"><span>{{ geoMode === 'visit' ? '累计访问' : '区间拦截' }}</span><b>{{ fmtCompact(geoStat.total) }}</b></div>
          <div class="sp-geo-kpi"><span>Top1 占比</span><b>{{ geoStat.topShare }}</b></div>
          <div class="sp-geo-kpi"><span>口径</span><b class="cap">{{ geoMode === 'visit' ? '引擎累计 · 全局' : rangeLabel + ' · 可按站点' }}</b></div>
        </div>
        <div v-if="geoRows.length" class="sp-share">
          <i
            v-for="(g, i) in geoRows"
            :key="g.key + '#' + i"
            :style="{ width: g.sharePct + '%', background: geoColor(i) }"
            :title="g.key + ' ' + fmtInt(g.count) + ' · ' + g.sharePct.toFixed(1) + '%'"
          ></i>
        </div>
        <ul v-if="geoRows.length" class="sp-geo-list">
          <li v-for="(g, i) in geoRows" :key="g.key + '@' + i" :title="g.key + ': ' + fmtInt(g.count)">
            <span class="sp-geo-no" :class="'no-' + (i < 3 ? i + 1 : 'n')">{{ i + 1 }}</span>
            <span class="sp-geo-name">{{ g.key }}</span>
            <span class="sp-geo-track"><i :style="{ width: g.pct + '%', background: geoColor(i) }"></i></span>
            <span class="sp-geo-val">{{ fmtCompact(g.count) }}</span>
          </li>
        </ul>
        <div v-else class="sp-empty">
          {{ geoMode === 'visit' ? '暂无访问地域数据(引擎统计不可用,或全部来源无法归属)' : '当前区间无拦截记录' }}
        </div>
      </section>

      <div class="sp-trends">
        <section class="sp-card">
          <header class="sp-gh">
            访问情况<InfoTip :html="hintReq" />
            <span class="spacer"></span>
            <span class="sp-peak" :title="'峰值时刻 ' + reqPeakLabel">峰值 <b>{{ fmtCompact(reqPeak) }}</b></span>
          </header>
          <div v-show="hasRequests" ref="trendReq" class="sp-line"></div>
          <div v-if="!hasRequests" class="sp-empty short">当前区间无请求数据</div>
        </section>
        <section class="sp-card">
          <header class="sp-gh">
            拦截情况<InfoTip :html="hintBlock" />
            <span class="spacer"></span>
            <span class="sp-peak" :title="'峰值时刻 ' + blockPeakLabel">峰值 <b>{{ fmtCompact(blockPeak) }}</b></span>
          </header>
          <div v-show="hasAttacks" ref="trendBlock" class="sp-line"></div>
          <div v-if="!hasAttacks" class="sp-empty short">当前区间无拦截记录</div>
        </section>
      </div>
    </div>

    <!-- ===== 排行区:攻击类型 / 攻击者 IP / 被攻击站点 / 命中规则 ===== -->
    <div class="sp-ranks">
      <section v-for="p in rankPanels" :key="p.key" class="sp-card">
        <header class="sp-gh">{{ p.title }}<InfoTip :html="p.tip" /></header>
        <RankList :items="p.items" :accent="p.accent" :empty="p.empty" :top="8" />
      </section>
    </div>

    <section class="sp-card sp-foot">
      <router-link class="btn ghost sm" :to="{ name: 'waf-events' }">查看全部拦截事件 →</router-link>
      <router-link class="btn ghost sm" :to="{ name: 'access-logs' }">访问日志 →</router-link>
      <span class="spacer"></span>
      <span class="sp-foot-n">事件由引擎写入后每分钟批量入库,本页聚合相比明细最多晚 1 分钟。</span>
    </section>
  </div>
</template>

<script>
import { markRaw } from 'vue'
import { api } from '../api'
import { fmtBucket } from '../utils/time'
import { fmtCompact, fmtInt, fmtPct, fmtRate } from '../utils/num'
import { geoName } from '../utils/geo'
import InfoTip from '../components/InfoTip.vue'
import RankList from '../components/RankList.vue'

// 图表库只在真正进入本页时才拉,避免拖慢首屏。
let echartsPromise = null
function loadEcharts() {
  if (!echartsPromise) echartsPromise = import('echarts')
  return echartsPromise
}

const RANGES = [
  { key: '1h', label: '1 小时', drop: '近 1 小时' },
  { key: '24h', label: '24 小时', drop: '近 24 小时' },
  { key: '7d', label: '7 天', drop: '近 7 天' },
  { key: '30d', label: '30 天', drop: '近 30 天' },
]
// summary 未返回 window_seconds 时的兜底窗口(与后端 rangeToWindow 保持一致)。
const RANGE_SECONDS = { '1h': 3600, '24h': 86400, '7d': 604800, '30d': 2592000 }

// 图表配色:访问=蓝、拦截=珊瑚红、QPS=青绿,与视觉参考的语义一致;
// 排行榜各自的点缀色只用于条带,主控件仍走全站设计令牌。
const C = {
  visit: '#3d7dff',
  block: '#e0654f',
  qps: '#12b8b0',
  cat: '#7c5cff',
  ip: '#e0654f',
  host: '#3d7dff',
  rule: '#f2a44b',
}
// 地域条带由深到浅的青绿梯度,替代参考图里的地图热力色。
const GEO_COLORS = ['#0e9f97', '#17b3aa', '#3ac4bb', '#63d2ca', '#8adfd9', '#b0eae6', '#c9f1ee', '#ddf7f5']

const sum = (arr) => (arr || []).reduce((s, x) => s + (Number(x) || 0), 0)

// peakOf:返回序列最大值及其下标,用于「峰值」标注与峰值时刻。
function peakOf(arr) {
  let v = 0
  let i = -1
  ;(arr || []).forEach((x, idx) => {
    const n = Number(x) || 0
    if (n > v) { v = n; i = idx }
  })
  return { v, i }
}

// parseGeo:把 /admin/stats 返回的 geo 原始 JSON({ "US": 12, ... })转成排行数据。
// 该字段来自 gjson 的 Raw,可能是空串或 "null",一律降级为空数组。
function parseGeo(raw) {
  if (!raw) return []
  let obj = raw
  if (typeof raw === 'string') {
    try { obj = JSON.parse(raw) } catch { return [] }
  }
  if (!obj || typeof obj !== 'object') return []
  return Object.keys(obj)
    .map((k) => ({ key: geoName(k), count: Number(obj[k]) || 0 }))
    .filter((x) => x.count > 0)
}

export default {
  name: 'SecurityPosture',
  components: { InfoTip, RankList },
  data() {
    return {
      ranges: RANGES,
      range: '24h',
      sites: [],
      siteId: 0,
      summary: {},
      trend: { buckets: [], attacks: [], requests: [], unit: 'minute' },
      top: { top_ips: [], top_hosts: [], top_cats: [], top_rules: [], top_regions: [] },
      // 访问口径的地域计数与封禁快照来自另两个只读接口,拿不到就留空。
      geoVisit: [],
      bans: [],
      geoMode: 'block',
      lastUpdate: '',
      error: '',
      loading: false,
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
    windowSeconds() {
      const w = Number(this.summary.window_seconds)
      return w > 0 ? w : RANGE_SECONDS[this.range] || 86400
    },
    isMinuteUnit() {
      return this.trend.unit !== 'hour'
    },
    // 请求趋势来自引擎共享内存:分钟键保留约 25 小时、小时键约 12 小时,
    // 因此只有分钟粒度(1h/24h)的区间求和才等于"区间请求数",长区间会漏计。
    reqWindowKnown() {
      return this.isMinuteUnit && sum(this.trend.requests) > 0
    },
    reqSum() { return sum(this.trend.requests) },
    reqPeak() { return peakOf(this.trend.requests).v },
    reqPeakLabel() { return this.bucketLabels[peakOf(this.trend.requests).i] || '—' },
    blockPeak() { return peakOf(this.trend.attacks).v },
    blockPeakLabel() { return this.bucketLabels[peakOf(this.trend.attacks).i] || '—' },
    bucketLabels() {
      return (this.trend.buckets || []).map((x) => fmtBucket(x, this.trend.unit))
    },
    hasRequests() { return (this.trend.requests || []).some((x) => Number(x) > 0) },
    hasAttacks() { return (this.trend.attacks || []).some((x) => Number(x) > 0) },
    bucketSeconds() { return this.isMinuteUnit ? 60 : 3600 },
    qpsPoints() {
      const labels = this.bucketLabels
      const secs = this.bucketSeconds
      return (this.trend.requests || [])
        .map((v, i) => ({ label: labels[i] || '', rate: (Number(v) || 0) / secs }))
        .slice(-30)
    },
    hasQps() { return this.qpsPoints.some((p) => p.rate > 0) },
    // qpsBars:迷你柱条用纯 CSS 高度表达(按峰值归一化)。
    // 这里不挂 echarts —— QPS 卡只有 30 根条、每 15 秒刷新,CSS 既不用管实例
    // 生命周期和 resize,也不会给窄屏重排再添一个图表实例。
    qpsBars() {
      const rates = this.qpsPoints.map((p) => p.rate)
      const max = rates.length ? Math.max.apply(null, rates) : 0
      return this.qpsPoints.map((p) => ({
        label: p.label,
        rate: Number(p.rate.toFixed(2)),
        h: max > 0 ? Math.max(2, (p.rate / max) * 100) : 2,
      }))
    },
    qpsNowText() {
      const pts = this.qpsPoints
      return pts.length ? fmtRate(pts[pts.length - 1].rate) : '—'
    },
    qpsPeakText() {
      const rates = this.qpsPoints.map((p) => p.rate)
      return rates.length ? fmtRate(Math.max.apply(null, rates)) : '—'
    },
    qpsAvgText() {
      const rates = this.qpsPoints.filter((p) => p.rate > 0).map((p) => p.rate)
      if (!rates.length) return '—'
      return fmtRate(rates.reduce((s, x) => s + x, 0) / rates.length)
    },
    qpsWindowNote() {
      return this.qpsPoints.length + ' 个' + (this.isMinuteUnit ? '分钟' : '小时') + '桶'
    },
    qpsEmptyText() {
      return this.scoped ? '请求计数是全局口径,按站点筛选下不单独出速率' : '引擎请求计数暂不可用'
    },
    banCc() { return this.bans.filter((b) => b.source === 'cc').length },
    banFreq() { return this.bans.filter((b) => b.source === 'freq').length },
    // ---- 指标卡:每个 group 两行格子,格子由 computed 生成,模板只负责渲染 ----
    metricGroups() {
      const scoped = this.scoped
      const visit = {
        key: 'visit',
        title: '访问概览',
        tip: '请求计数来自引擎共享内存的<b>全局</b>统计(<code>om_stats</code>),不区分站点,也不随区间筛选重算——区间内的量靠趋势桶求和。',
        rows: [
          [
            {
              k: 'total', label: '请求总数', tone: C.visit, global: true,
              value: fmtCompact(this.summary.access_total), full: fmtInt(this.summary.access_total),
              sub: '自引擎启动累计',
              tip: '引擎启动以来处理的请求总数(含放行与拦截),<b>全局口径</b>,不区分站点、不按区间裁剪。',
            },
            {
              k: 'win', label: '区间请求', tone: C.visit, global: true,
              value: this.reqWindowKnown ? fmtCompact(this.reqSum) : '—', full: fmtInt(this.reqSum),
              sub: this.reqWindowKnown ? this.rangeLabel + '窗口内求和' : '长区间仅有小时计数',
              tip: '把趋势曲线的各桶请求数求和得到。<b>分钟计数约保留 25 小时、小时计数约 12 小时</b>,所以 7 天 / 30 天区间只能拿到部分桶,此时显示为「—」而不是错的小值。',
            },
            {
              k: 'uv', label: '独立访客', tone: C.qps, global: true,
              value: fmtCompact(this.summary.unique_visitors), full: fmtInt(this.summary.unique_visitors),
              sub: '今日去重访问 IP',
              tip: '按「自然日 + 客户端 IP」去重,一个 IP 一天只计一次。切到具体站点时它仍是全站口径。',
            },
          ],
          [
            {
              k: 'peak', label: '请求峰值', tone: C.visit, global: true,
              value: this.hasRequests ? fmtCompact(this.reqPeak) : '—',
              sub: '最高单桶 · ' + this.reqPeakLabel,
              tip: '趋势里单个时间桶(1 小时/24 小时为分钟,更长为小时)的最大请求数。',
            },
            {
              k: 'qps', label: '平均 QPS', tone: C.rule, global: true,
              value: this.reqWindowKnown ? fmtRate(this.reqSum / this.windowSeconds) : '—',
              sub: '区间请求 / 窗口秒',
              tip: '区间请求数除以窗口秒数,用于判断整体流量水位;突发峰值看上方「实时 QPS」。',
            },
          ],
        ],
      }
      const block = {
        key: 'block',
        title: '拦截概览',
        link: 'waf-iplists',
        linkText: 'IP 名单',
        tip: '拦截数据来自引擎写入、每分钟入库的<b>拦截事件表</b>,可按站点筛选。白名单放行只留审计记录,<b>不计入拦截</b>。',
        rows: [
          [
            {
              k: 'block', label: '拦截次数', tone: C.block,
              value: fmtCompact(this.summary.block_total), full: fmtInt(this.summary.block_total),
              sub: this.rangeLabel + '内命中规则',
              tip: '当前区间内被防护规则命中并执行拦截动作的请求数(已排除白名单放行)。',
            },
            {
              k: 'rate', label: '拦截率', tone: C.block,
              value: this.blockRate, sub: '拦截 / 区间请求',
              tip: scoped
                ? '按站点查看时分子按站点统计、分母(请求计数)是全局口径,两者不同源会失真,故此模式<b>不计算</b>拦截率。'
                : '区间拦截次数 ÷ 区间请求数。请求计数不可用(引擎未上报)时显示「—」。',
            },
            {
              k: 'ip', label: '攻击者 IP', tone: '#b4382a',
              value: fmtCompact(this.summary.attacker_count), full: fmtInt(this.summary.attacker_count),
              sub: '区间去重来源 IP',
              tip: '当前区间内至少触发过一次拦截的去重客户端 IP 数。',
            },
          ],
          [
            {
              k: 'banned', label: '封禁中 IP', tone: C.qps, global: true,
              value: fmtInt(this.banCc), sub: '引擎 CC 自动封禁',
              tip: '引擎共享内存里<b>当前仍在封禁期</b>的 CC 超限 IP(带 TTL,到期自动解除)。这是全局实时快照,不随区间/站点变化。',
            },
            {
              k: 'risk', label: '高频风险 IP', tone: C.rule, global: true,
              value: fmtInt(this.banFreq), sub: '拦截计数达阈值',
              tip: '拦截累计计数达到阈值但还没触发硬封禁的 IP,可在「IP 名单 → 系统封禁」里转为永久黑名单。',
            },
          ],
        ],
      }
      return [visit, block]
    },
    blockRate() {
      if (this.scoped) return '—'
      return fmtPct(this.summary.block_total, this.reqWindowKnown ? this.reqSum : 0)
    },
    // ---- 地域排行 ----
    geoSource() {
      const list = this.geoMode === 'visit'
        ? this.geoVisit
        : (this.top.top_regions || []).map((x) => ({ key: (x && x.key) || '未知地区', count: Number((x && x.count) || 0) }))
      return list.filter((x) => x.count > 0).sort((a, b) => b.count - a.count)
    },
    geoRows() {
      const list = this.geoSource
      const cut = list.slice(0, 8)
      const max = cut.length ? cut[0].count : 0
      const total = list.reduce((s, x) => s + x.count, 0)
      return cut.map((x) => ({
        key: x.key,
        count: x.count,
        pct: max > 0 ? Math.max(3, (x.count / max) * 100) : 0,
        sharePct: total > 0 ? (x.count / total) * 100 : 0,
      }))
    },
    geoStat() {
      const list = this.geoSource
      const total = list.reduce((s, x) => s + x.count, 0)
      return {
        regions: list.length,
        total,
        topShare: total > 0 && list.length ? ((list[0].count / total) * 100).toFixed(1) + '%' : '—',
      }
    },
    // ---- 四个排行榜 ----
    rankPanels() {
      const scopedTip = this.scoped ? '已按所选站点过滤。' : ''
      return [
        {
          key: 'cats', title: '攻击类型', items: this.top.top_cats, accent: C.cat, empty: '尚无类型命中',
          tip: scopedTip + '按拦截事件的攻击类型(注入 / 扫描器 / 敏感文件 / CC / 人机验证等)分组计数,取前 8。',
        },
        {
          key: 'ips', title: '攻击者 IP', items: this.top.top_ips, accent: C.ip, empty: '暂无拦截记录',
          tip: scopedTip + '触发拦截次数最多的客户端 IP。想拉黑可到「IP 名单」新建黑名单条目。',
        },
        {
          key: 'hosts', title: '被攻击站点', items: this.top.top_hosts, accent: C.host, empty: '暂无拦截记录',
          tip: scopedTip + '按请求 Host 统计的受攻击域名,可据此判断哪个站点正在被打。',
        },
        {
          key: 'rules', title: '命中规则', items: this.top.top_rules, accent: C.rule, empty: '暂无拦截记录',
          tip: scopedTip + '命中次数最高的规则标识。某条规则频繁命中又确属正常业务时,到「规则库 / 防护策略」里调整或关闭它。',
        },
      ]
    },
    hintQps() {
      return '柱高是各时间桶的<b>平均请求速率</b>(桶内请求数 ÷ 桶长秒数):1 小时/24 小时区间按分钟折算,更长区间按小时折算,因此长区间的柱高会被抹平。右上角数值取最近一个桶。'
    },
    hintGeo() {
      return '<b>仅拦截</b>:来自拦截事件表的来源国家统计,跟随上方区间与站点筛选。<br><b>访问来源</b>:来自引擎共享内存的累计计数(<code>geo:&lt;ISO&gt;</code>),是<b>全局累计</b>口径,不随区间与站点变化,只用于看整体访客结构。'
    },
    hintReq() {
      return '请求趋势来自引擎共享内存的分钟/小时计数,<b>全局口径</b>(引擎不按域名拆分),按站点筛选时这条线不会变。计数键约保留 25 小时,更早的区间会是空线。'
    },
    hintBlock() {
      return '拦截趋势来自拦截事件表,按分钟(1 小时/24 小时区间)或小时(7 天/30 天区间)聚合,' + (this.scoped ? '当前已按所选站点过滤。' : '跟随区间筛选。')
    },
  },
  async mounted() {
    this.loadSites()
    await this.refreshAggregates()
    // summary/timeseries/top 15 秒轮询,避免频繁打 DB。事件明细在独立页,本页不轮询。
    this._timers.push(setInterval(() => this.refreshAggregates(), 15000))
    window.addEventListener('resize', this.onResize)
  },
  beforeUnmount() {
    this._timers.forEach((t) => clearInterval(t))
    clearTimeout(this._resizeTimer)
    window.removeEventListener('resize', this.onResize)
    Object.keys(this.charts).forEach((key) => this.disposeOne(key))
    this.charts = {}
  },
  methods: {
    fmtCompact,
    fmtInt,
    geoColor(i) { return GEO_COLORS[Math.min(i, GEO_COLORS.length - 1)] },
    async loadSites() {
      try {
        const r = await api.getSites()
        this.sites = (r && r.sites) || []
      } catch {
        // 站点列表拉取失败不阻断态势页,下拉留「全部站点」即可。
        this.sites = []
      }
    },
    async onSiteChange() {
      await this.refreshAggregates()
    },
    async refreshAggregates() {
      if (this.loading) return
      this.loading = true
      this.error = ''
      const sid = this.siteId
      try {
        const [s, t, p] = await Promise.all([
          api.postureSummary(this.range, sid),
          api.postureTimeseries(this.range, sid),
          api.postureTop(this.range, 10, sid),
        ])
        this.summary = s || {}
        this.trend = this.normalizeTrend(t)
        this.top = this.normalizeTop(p)
        this.lastUpdate = new Date().toLocaleTimeString()
      } catch (e) {
        this.error = '聚合数据拉取失败:' + e.message
      }
      // 访问地域与封禁快照是附加模块:任一失败只影响对应卡片,不整页报错。
      try {
        const st = await api.stats()
        this.geoVisit = parseGeo(st && st.geo)
      } catch {
        this.geoVisit = []
      }
      try {
        const b = await api.getIpBans()
        this.bans = (b && b.bans) || []
      } catch {
        this.bans = []
      }
      this.loading = false
      await this.$nextTick()
      this.renderCharts()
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
      const arr = (v) => (Array.isArray(v) ? v : [])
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
      // 数据缺失时不 init echarts,避免 option.series/axis 为 undefined 触发
      // "Cannot read properties of undefined (reading 'type')" 类报错。
      // QPS 柱条是纯 CSS,不在此列。
      this.renderOne(echarts, 'trendReq', this.hasRequests, () => this.lineOption('访问', this.trend.requests, C.visit, '61,125,255'))
      this.renderOne(echarts, 'trendBlock', this.hasAttacks, () => this.lineOption('拦截', this.trend.attacks, C.block, '224,101,79'))
    },
    renderOne(echarts, key, show, optFn) {
      const el = this.$refs[key]
      // 容器不可见或尺寸为 0(折叠、窄屏重排的瞬间)时不 init,echarts 在零尺寸下
      // 会中断渲染管线并留下坏掉的模型状态。
      if (!show || !el || el.clientWidth < 20 || el.clientHeight < 20) {
        this.disposeOne(key)
        return
      }
      if (!this.charts[key]) {
        // dispose 后 echarts 会把内联 width/height 留在容器上,下次 init 会量到旧尺寸,
        // 所以先清掉,让容器回到 CSS 的 width:100%。
        el.style.width = ''
        el.style.height = ''
        // markRaw:图表实例是大型类实例,不需要也不应该被 Vue 深度代理。
        this.charts[key] = markRaw(echarts.init(el))
      }
      this.charts[key].setOption(optFn(), true)
    },
    disposeOne(key) {
      const c = this.charts[key]
      if (c && !c.isDisposed()) c.dispose()
      delete this.charts[key]
    },
    // onResize:尺寸真正变化时销毁重建,不调 chart.resize()。
    // echarts 5.6 的 resize 会先解绑 series.coordinateSystem 再跑数据处理器,
    // 而 processor/dataSample.js 的判定是 `count > 10 && coordSys.type === ...`,
    // 解引用排在 sampling 判空之前,所以折线点数 >10 时必定抛
    // "Cannot read properties of undefined (reading 'type')";抛错后模型停在坏状态,
    // 之后每次 resize 都失败、图表也就再也跟不上容器宽度。init + setOption 是安全路径。
    onResize() {
      clearTimeout(this._resizeTimer)
      this._resizeTimer = setTimeout(() => {
        Object.keys(this.charts).forEach((key) => {
          const el = this.$refs[key]
          const c = this.charts[key]
          if (!el || !c) return
          if (el.clientWidth < 20 || el.clientHeight < 20) return
          if (Math.abs(el.clientWidth - c.getWidth()) < 2 && Math.abs(el.clientHeight - c.getHeight()) < 2) return
          this.disposeOne(key)
        })
        this.renderCharts()
      }, 250)
    },
    // lineOption:访问/拦截两条曲线。去掉网格与坐标轴重线,只留淡虚线刻度,
    // 数值用紧凑单位,贴近视觉参考的极简折线。
    lineOption(name, data, color, rgb) {
      return {
        grid: { left: 4, right: 12, top: 12, bottom: 0, containLabel: true },
        tooltip: {
          trigger: 'axis',
          axisPointer: { type: 'line', lineStyle: { color: '#cfd6e0' } },
          valueFormatter: (v) => fmtInt(v),
        },
        xAxis: {
          type: 'category',
          boundaryGap: false,
          data: this.bucketLabels,
          axisTick: { show: false },
          axisLine: { lineStyle: { color: '#eef1f5' } },
          axisLabel: { fontSize: 10, color: '#98a1ac', hideOverlap: true },
        },
        yAxis: {
          type: 'value',
          minInterval: 1,
          splitLine: { lineStyle: { color: '#f2f4f8', type: 'dashed' } },
          axisLabel: { fontSize: 10, color: '#98a1ac', formatter: (v) => fmtCompact(v) },
        },
        series: [
          {
            name,
            type: 'line',
            smooth: true,
            symbol: 'none',
            // 不要配 sampling:'lttb' 等降采样:echarts 5.6 的 processor/dataSample.js
            // 对**所有**折线生效,且 `count > 10 && coordSys.type` 的解引用排在
            // sampling 判空之前,coordSys 缺失时必抛 TypeError。分钟粒度最多 240 点,
            // 直接渲染即可,交给 resize 时重建(onResize)来保证尺寸跟随容器。
            data: data || [],
            lineStyle: { width: 2, color },
            areaStyle: {
              color: {
                type: 'linear', x: 0, y: 0, x2: 0, y2: 1,
                colorStops: [
                  { offset: 0, color: 'rgba(' + rgb + ',0.22)' },
                  { offset: 1, color: 'rgba(' + rgb + ',0)' },
                ],
              },
            },
          },
        ],
      }
    },
  },
}
</script>

<style scoped>
/* 视觉参考(雷池流量分析大盘)的落地样式:分组指标卡 + 迷你 QPS 柱图 +
   地域排行 + 双趋势 + 排行榜。颜色走语义点缀,控件仍用全站设计令牌。 */
.sp {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

/* ---------- 工具条 ---------- */
.sp-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.sp-bar-l,
.sp-bar-r {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.sp-pulse {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: #6c757d;
}
.sp-pulse i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #12b8b0;
  animation: sp-pulse 2.4s ease-out infinite;
}
.sp-pulse.busy i { background: #f2a44b; }
.sp-stamp,
.sp-foot-n { color: #98a1ac; font-size: 12px; }
.sp-scope {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 12px;
  color: #2c5aa0;
  background: #eef4ff;
  border: 1px solid #dbe8ff;
  border-radius: 999px;
  padding: 2px 8px;
}
.sp-sel {
  width: auto;
  min-width: 116px;
  padding: 5px 8px;
  font-size: 13px;
  font-family: inherit;
  border-radius: 8px;
  border: 1px solid #dfe4ea;
  background: #fff;
  cursor: pointer;
}
.sp-sel:hover { border-color: var(--primary); }
.sp-icon-btn {
  width: 30px;
  height: 30px;
  border: 1px solid #dfe4ea;
  background: #fff;
  color: #6c757d;
  border-radius: 8px;
  cursor: pointer;
  font-size: 15px;
  line-height: 1;
  font-family: inherit;
}
.sp-icon-btn:hover { border-color: var(--primary); color: var(--primary); }
.sp-icon-btn.sm { width: 24px; height: 24px; font-size: 13px; }
.sp-icon-btn.spin { animation: sp-spin 1s linear infinite; color: var(--primary); border-color: var(--primary); }

/* ---------- 卡片骨架 ---------- */
.sp-card {
  background: #fff;
  border: 1px solid #eef1f5;
  border-radius: 12px;
  padding: 12px 14px;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
  /* 网格/弹性子项默认 min-width:auto,echarts 画布的内联宽度会把轨道顶宽,
     这里显式归零,窄屏才压得下来。 */
  min-width: 0;
}
.sp-gh {
  display: flex;
  align-items: center;
  gap: 4px;
  font-weight: 600;
  font-size: 13.5px;
  margin-bottom: 8px;
}
.sp-glink { font-weight: 400; font-size: 12px; }
.sp-empty {
  height: 130px;
  display: flex;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: 0 12px;
  color: #98a1ac;
  font-size: 12.5px;
  background: repeating-linear-gradient(45deg, #fafbfd, #fafbfd 10px, #f5f7fa 10px, #f5f7fa 20px);
  border-radius: 8px;
}
.sp-empty.short { height: 92px; }

/* ---------- 指标带 ---------- */
.sp-metrics {
  display: grid;
  grid-template-columns: minmax(0, 1.45fr) minmax(0, 1.45fr) minmax(0, 1fr);
  gap: 12px;
  align-items: stretch;
}
.sp-mgroup { display: flex; flex-direction: column; }
.sp-cells {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 6px 12px;
  padding: 4px 0;
}
.sp-cells.sub {
  grid-template-columns: repeat(2, 1fr);
  border-top: 1px dashed #eef1f5;
  margin-top: 4px;
  padding-top: 8px;
}
.sp-cell-l {
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 12px;
  color: #6c757d;
  white-space: nowrap;
}
.sp-cell-l i { width: 6px; height: 6px; border-radius: 2px; flex: none; }
.sp-cell-v {
  font-size: 22px;
  font-weight: 650;
  line-height: 1.25;
  font-variant-numeric: tabular-nums;
}
.sp-cell-v.dim { color: #b7bec8; font-weight: 500; }
.sp-cell-s {
  font-size: 11px;
  color: #98a1ac;
  margin-top: 1px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.sp-g {
  font-size: 10px;
  line-height: 14px;
  padding: 0 4px;
  border-radius: 4px;
  background: #eef2f7;
  color: #7a8797;
  font-weight: 400;
}

/* ---------- 实时 QPS ---------- */
.sp-qps { display: flex; flex-direction: column; }
.sp-qps-now { font-size: 15px; color: #0f9d95; font-variant-numeric: tabular-nums; }
/* QPS 迷你柱条:纯 CSS,固定高度(不用 flex:1,否则卡片高度变内容高时会被压成 0)。 */
.sp-qps-bars {
  display: flex;
  align-items: flex-end;
  gap: 2px;
  height: 112px;
}
.sp-qps-bars i {
  flex: 1;
  min-width: 2px;
  background: #17b3aa;
  border-radius: 2px 2px 0 0;
  transition: height .3s ease;
}
.sp-qps-bars i:hover { background: #0e9f97; }
.sp-qps-foot {
  display: flex;
  align-items: center;
  gap: 14px;
  font-size: 11.5px;
  color: #98a1ac;
  border-top: 1px dashed #eef1f5;
  margin-top: 6px;
  padding-top: 8px;
}
.sp-qps-foot b { color: #4c5461; font-variant-numeric: tabular-nums; }

/* ---------- 地域 + 双趋势 ---------- */
.sp-main {
  display: grid;
  grid-template-columns: minmax(0, 1.6fr) minmax(0, 1fr);
  gap: 12px;
  align-items: stretch;
}
.sp-trends { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.sp-trends .sp-card { flex: 1; min-width: 0; }
/* overflow:hidden 让画布的内联宽度不参与最小尺寸计算,否则容器再也缩不回去,
   图表就会一直停在旧宽度上。 */
.sp-line { width: 100%; height: 132px; min-width: 0; overflow: hidden; }
.sp-peak { font-weight: 400; font-size: 12px; color: #98a1ac; }
.sp-peak b { color: #1f2937; font-size: 13.5px; font-variant-numeric: tabular-nums; }

.sp-seg {
  display: inline-flex;
  border: 1px solid #e3e8ef;
  border-radius: 8px;
  overflow: hidden;
}
.sp-seg button {
  border: 0;
  background: #fff;
  color: #6c757d;
  font-size: 12px;
  font-family: inherit;
  padding: 3px 12px;
  cursor: pointer;
}
.sp-seg button + button { border-left: 1px solid #e3e8ef; }
.sp-seg button.on { background: var(--primary); color: #fff; }

.sp-geo-sum {
  display: grid;
  /* auto-fit + 下限:窄卡自动折成两行,而不是把标签压成一字一行。 */
  grid-template-columns: repeat(auto-fit, minmax(104px, 1fr));
  gap: 8px;
  margin-bottom: 4px;
}
.sp-geo-kpi {
  background: #f8fafc;
  border-radius: 8px;
  padding: 5px 10px;
  min-width: 0;
}
.sp-geo-kpi span { display: block; font-size: 11px; color: #98a1ac; white-space: nowrap; }
.sp-geo-kpi b { font-size: 15px; font-variant-numeric: tabular-nums; }
.sp-geo-kpi b.cap {
  display: block;
  font-size: 12px;
  font-weight: 500;
  color: #4c5461;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.sp-share {
  display: flex;
  height: 8px;
  border-radius: 999px;
  overflow: hidden;
  background: #f1f3f7;
  margin: 8px 0 2px;
}
.sp-share i { height: 100%; }
.sp-geo-list { list-style: none; margin: 4px 0 0; padding: 0; }
.sp-geo-list li {
  display: grid;
  grid-template-columns: 20px 96px 1fr auto;
  align-items: center;
  gap: 10px;
  padding: 5px 0;
}
.sp-geo-list li + li { border-top: 1px dashed #f0f2f6; }
.sp-geo-no {
  width: 18px;
  height: 18px;
  border-radius: 5px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 11px;
  font-weight: 600;
  color: #98a1ac;
  background: #f3f5f8;
}
.sp-geo-no.no-1 { background: #d5f3f0; color: #0d7d77; }
.sp-geo-no.no-2 { background: #e6f4f3; color: #35847f; }
.sp-geo-no.no-3 { background: #eef2f6; color: #5c7289; }
.sp-geo-name { font-size: 13px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.sp-geo-track { display: block; height: 8px; border-radius: 999px; background: #f1f3f7; overflow: hidden; }
.sp-geo-track i { display: block; height: 100%; border-radius: 999px; transition: width .3s ease; }
.sp-geo-val { font-size: 13px; font-weight: 600; font-variant-numeric: tabular-nums; }

/* ---------- 排行榜区 ---------- */
.sp-ranks {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}
.sp-foot {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
}

@keyframes sp-spin { to { transform: rotate(360deg); } }
@keyframes sp-pulse {
  0% { box-shadow: 0 0 0 0 rgba(18, 184, 176, .45); }
  70% { box-shadow: 0 0 0 7px rgba(18, 184, 176, 0); }
  100% { box-shadow: 0 0 0 0 rgba(18, 184, 176, 0); }
}

@media (max-width: 1280px) {
  .sp-metrics { grid-template-columns: 1fr 1fr; }
  .sp-qps { grid-column: 1 / -1; }
  .sp-qps-bars { height: 96px; }
  .sp-ranks { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 1100px) {
  .sp-main { grid-template-columns: 1fr; }
}
@media (max-width: 760px) {
  .sp-metrics { grid-template-columns: 1fr; }
  .sp-ranks { grid-template-columns: minmax(0, 1fr); }
  .sp-cells, .sp-cells.sub { grid-template-columns: repeat(2, 1fr); }
  .sp-geo-list li { grid-template-columns: 20px 76px 1fr auto; }
}
</style>
