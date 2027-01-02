<template>
  <div class="rk">
    <div v-if="!rows.length" class="rk-empty">{{ empty }}</div>
    <ul v-else class="rk-list">
      <li v-for="(it, i) in rows" :key="it.key + '#' + i" class="rk-row" :title="it.key + ': ' + fmtInt(it.count) + ' (' + it.share + ')'">
        <span class="rk-no" :class="'rk-no-' + (i < 3 ? i + 1 : 'n')">{{ i + 1 }}</span>
        <span class="rk-name">{{ it.key }}</span>
        <span class="rk-track"><i class="rk-fill" :style="{ width: it.pct + '%', background: accent }"></i></span>
        <span class="rk-val">{{ fmtCompact(it.count) }}</span>
      </li>
    </ul>
  </div>
</template>

<script>
// 排行榜条目列表(名称 + 进度条 + 数值),对应视觉参考里的右侧排行面板。
// 态势页的地域、攻击类型、攻击者 IP、站点、规则等多处复用,故抽成组件,
// 纯 DOM/CSS 渲染(不占 echarts 实例),数据量大时也不会拖慢页面。
import { fmtCompact, fmtInt } from '../utils/num'

export default {
  name: 'RankList',
  props: {
    // 后端 top 接口的原始形态:[{ key, count }]
    items: { type: Array, default: () => [] },
    accent: { type: String, default: 'var(--primary)' },
    empty: { type: String, default: '暂无数据' },
    // 只展示前 N 条,0 表示全部
    top: { type: Number, default: 0 },
  },
  computed: {
    rows() {
      const list = (this.items || [])
        .map((x) => ({ key: (x && (x.name || x.key)) || '—', count: Number((x && x.count) || 0) }))
        .filter((x) => x.count > 0)
        .sort((a, b) => b.count - a.count)
      const cut = this.top > 0 ? list.slice(0, this.top) : list
      const max = cut.length ? cut[0].count : 0
      const total = cut.reduce((s, x) => s + x.count, 0)
      return cut.map((x) => ({
        ...x,
        // 条长按最大值归一化,保证榜首铺满,和视觉参考一致。
        pct: max > 0 ? Math.max(2, (x.count / max) * 100) : 0,
        share: total > 0 ? ((x.count / total) * 100).toFixed(1) + '%' : '—',
      }))
    },
  },
  methods: { fmtCompact, fmtInt },
}
</script>

<style scoped>
.rk { width: 100%; }
.rk-list { list-style: none; margin: 0; padding: 0; }
.rk-row {
  display: grid;
  grid-template-columns: 20px minmax(64px, 1fr) 1.2fr auto;
  align-items: center;
  gap: 8px;
  padding: 5px 0;
}
.rk-row + .rk-row { border-top: 1px dashed #f0f2f6; }
.rk-no {
  width: 18px; height: 18px; border-radius: 5px;
  display: inline-flex; align-items: center; justify-content: center;
  font-size: 11px; font-weight: 600; color: #98a1ac; background: #f3f5f8;
}
.rk-no-1 { background: #ffe9c4; color: #a2681c; }
.rk-no-2 { background: #e8eef5; color: #5c7289; }
.rk-no-3 { background: #fbe2d4; color: #a4593a; }
.rk-name {
  font-size: 12.5px;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.rk-track { display: block; height: 6px; border-radius: 999px; background: #f1f3f7; overflow: hidden; }
.rk-fill { display: block; height: 100%; border-radius: 999px; transition: width .3s ease; }
.rk-val { font-size: 12.5px; font-weight: 600; font-variant-numeric: tabular-nums; }
.rk-empty { padding: 26px 0; text-align: center; color: #98a1ac; font-size: 12.5px; }
</style>
