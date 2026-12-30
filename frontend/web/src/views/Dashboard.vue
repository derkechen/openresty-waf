<template>
  <div>
    <div class="card">
      <div class="toolbar"><h3 class="card-h">资源概览</h3></div>
      <div class="grid cols-4">
        <div class="stat"><div class="num">{{ stats.sites ?? '-' }}</div><div class="lbl">站点</div></div>
        <div class="stat"><div class="num">{{ stats.certs ?? '-' }}</div><div class="lbl">证书</div></div>
        <div class="stat"><div class="num">{{ stats.upstreams ?? '-' }}</div><div class="lbl">上游</div></div>
        <div class="stat"><div class="num">{{ stats.users ?? '-' }}</div><div class="lbl">用户</div></div>
      </div>
    </div>

    <div class="card">
      <div class="toolbar"><h3 class="card-h">实时资源</h3></div>
      <div class="grid cols-4">
        <div class="stat"><div class="num">{{ fmt(rts.cpu) }}%</div><div class="lbl">CPU</div></div>
        <div class="stat"><div class="num">{{ fmt(rts.mem) }}%</div><div class="lbl">内存</div></div>
        <div class="stat"><div class="num">{{ fmt(rts.disk) }}%</div><div class="lbl">磁盘</div></div>
        <div class="stat"><div class="num">{{ rts.req ?? '-' }}</div><div class="lbl">请求速率</div></div>
      </div>
    </div>

    <div class="card table-card">
      <div class="toolbar" style="padding: 16px 16px 0">
        <h3 class="card-h">uuWAF 下发状态</h3>
        <button class="btn ghost sm" @click="loadStatus">刷新</button>
      </div>
      <table v-if="states.length">
        <thead><tr><th>节点</th><th>结果</th><th>指纹</th><th>时间</th><th>错误</th></tr></thead>
        <tbody>
          <tr v-for="s in states" :key="s.node_id">
            <td>#{{ s.node_id }}</td>
            <td><span class="tag" :class="s.result === 'ok' ? 'ok' : 'err'">{{ s.result || 'pending' }}</span></td>
            <td class="muted">{{ (s.fingerprint || '').slice(0, 12) }}</td>
            <td class="muted">{{ fmtTs(s.synced_at) }}</td>
            <td class="muted">{{ s.error }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">尚无下发记录。请在「站点防护绑定」关联站点与策略(保存后会自动下发);如需强制对齐,可点击顶栏「手动重新下发」。</p>
    </div>
  </div>
</template>

<script>
import { api } from '../api'
import { fmtTs } from '../utils/time'

export default {
  data() {
    return { stats: {}, rts: {}, states: [] }
  },
  async mounted() {
    try {
      const [st, rt] = await Promise.all([api.stats(), api.rts()])
      this.stats = st || {}
      this.rts = rt || {}
    } catch (e) {
      this.$emit('flash', { text: '加载统计失败:' + e.message, type: 'err' })
    }
    this.loadStatus()
  },
  methods: {
    fmtTs,
    fmt(v) {
      return typeof v === 'number' ? v.toFixed(1) : '-'
    },
    async loadStatus() {
      try {
        const r = await api.wafStatus()
        this.states = (r && r.states) || []
      } catch {
        this.states = []
      }
    },
  },
}
</script>

<style scoped>
.card-h {
  margin: 0;
  font-size: 15px;
}
.table-card .toolbar {
  margin-bottom: 12px;
}
</style>
