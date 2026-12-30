<template>
  <div class="iplists">
    <!-- 顶部分区切换 -->
    <div class="tabs">
      <button class="tab" :class="{ active: tab === 'black' }" @click="switchTab('black')">黑名单</button>
      <button class="tab" :class="{ active: tab === 'white' }" @click="switchTab('white')">白名单</button>
      <button class="tab" :class="{ active: tab === 'bans' }" @click="switchTab('bans')">系统封禁<span v-if="bans.length" class="badge">{{ bans.length }}</span></button>
    </div>

    <div v-if="error" class="msg err">{{ error }}</div>

    <!-- 名单:组 + 条目 -->
    <div v-if="tab !== 'bans'" class="two-pane">
      <!-- 左:组列表 -->
      <div class="pane groups">
        <div class="pane-hd">
          {{ tab === 'black' ? '黑名单组' : '白名单组' }}
          <button class="btn sm" @click="openGroupAdd">+ 新增组</button>
        </div>
        <p v-if="tab === 'white'" class="tip">白名单命中将<b>直接放行并跳过 CC / 自定义规则 / 人机验证</b>(仅留一条不计入拦截统计的审计事件)。</p>
        <div v-if="!groups.length" class="empty-inline">还没有组,点上方「新增组」开始。</div>
        <div
          v-for="g in groups"
          :key="g.id"
          class="group-row"
          :class="{ active: selectedGroup && selectedGroup.id === g.id }"
          @click="selectGroup(g)"
        >
          <div class="g-main">
            <span class="g-name">{{ g.name }}</span>
            <span class="tag" :class="g.enabled ? 'ok' : 'off'">{{ g.enabled ? '启用' : '停用' }}</span>
            <span class="muted small">{{ g.item_count }} 条</span>
          </div>
          <div class="g-ops" @click.stop>
            <button class="btn ghost sm" @click="openGroupEdit(g)">编辑</button>
            <button class="btn danger sm" @click="delGroup(g)">删除</button>
          </div>
        </div>
      </div>

      <!-- 右:条目 -->
      <div class="pane items">
        <div v-if="!selectedGroup" class="empty-inline">选择左侧一个组来管理它的 IP / CIDR 条目。</div>
        <template v-else>
          <div class="pane-hd">
            <span>{{ selectedGroup.name }} · 条目</span>
            <div class="row">
              <input v-model="itemSearch" class="search" placeholder="搜索 IP / CIDR" />
              <button class="btn sm" @click="openItemAdd">批量添加</button>
            </div>
          </div>
          <div v-if="!filteredItems.length" class="empty-inline">该组暂无条目。</div>
          <table v-else>
            <thead>
              <tr><th>IP / CIDR</th><th>启用</th><th>到期</th><th>备注</th><th>操作</th></tr>
            </thead>
            <tbody>
              <tr v-for="it in filteredItems" :key="it.id">
                <td class="mono">{{ it.value }}</td>
                <td>
                  <span class="tag clickable" :class="it.enabled ? 'ok' : 'off'" @click="toggleItem(it)">{{ it.enabled ? '是' : '否' }}</span>
                </td>
                <td class="muted">{{ it.expires_at ? fmtTs(it.expires_at) : '永久' }}</td>
                <td class="muted">{{ it.remark || '—' }}</td>
                <td><button class="btn danger sm" @click="delItem(it)">删除</button></td>
              </tr>
            </tbody>
          </table>
        </template>
      </div>
    </div>

    <!-- 系统封禁(只读) -->
    <div v-else class="pane bans">
      <div class="pane-hd">
        系统自动封禁 / 风险 IP
        <div class="row">
          <label class="ck"><input type="checkbox" v-model="autoRefresh" style="width:auto" /> 自动刷新(5s)</label>
          <button class="btn ghost sm" @click="loadBans">刷新</button>
        </div>
      </div>
      <p class="tip">
        <span class="src-badge cc">cc</span> 确定封禁(抗 CC,带 TTL 自动解除);
        <span class="src-badge freq">freq</span> 高频风险 IP(拦截累计达阈值,未达硬封禁、随 TTL 衰减)。
        均可解除封禁或一键转为永久黑名单。
      </p>
      <div v-if="!bans.length" class="empty-inline">当前没有系统封禁 / 风险 IP。</div>
      <table v-else>
        <thead>
          <tr><th>IP</th><th>归属地</th><th>来源</th><th>计数</th><th>剩余</th><th>操作</th></tr>
        </thead>
        <tbody>
          <tr v-for="(b, i) in bans" :key="b.ip + b.source + i">
            <td class="mono">{{ b.ip }}</td>
            <td>{{ b.region || '—' }}</td>
            <td>
              <span class="src-badge" :class="b.source">{{ b.source }}</span>
              <span v-if="b.is_permanent" class="tag info">已永久拉黑</span>
            </td>
            <td>{{ b.count || '—' }}</td>
            <td class="muted">{{ remain(b.expire) }}</td>
            <td>
              <button class="btn sm" :disabled="b.source === 'cc' && b.is_permanent" @click="toBlacklist(b)">加永久黑名单</button>
              <button class="btn ghost sm" @click="unban(b)">解除</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- 组新增 / 编辑 modal -->
    <div v-if="groupModal" class="modal-mask" @click.self="groupModal = false">
      <div class="modal">
        <h3>{{ groupEditing ? '编辑组' : '新增' + (tab === 'black' ? '黑' : '白') + '名单组' }}</h3>
        <div class="field">
          <label>名称 <span style="color:var(--danger)">*</span></label>
          <input v-model="groupForm.name" placeholder="如:办公出口 / 已知扫描器" />
        </div>
        <div class="field">
          <label>类型</label>
          <input :value="tab === 'black' ? '黑名单' : '白名单'" disabled />
          <div class="muted small">类型由所在分区决定,创建后不可改。</div>
        </div>
        <div class="field">
          <label>备注</label>
          <input v-model="groupForm.remark" />
        </div>
        <label class="ck"><input type="checkbox" v-model="groupForm.enabled" style="width:auto" /> {{ groupForm.enabled ? '已启用' : '未启用' }}</label>
        <div class="row modal-actions">
          <div class="spacer"></div>
          <button class="btn ghost" @click="groupModal = false">取消</button>
          <button class="btn" :disabled="saving" @click="saveGroup">{{ saving ? '保存中…' : '保存' }}</button>
        </div>
      </div>
    </div>

    <!-- 条目批量添加 modal -->
    <div v-if="itemModal" class="modal-mask" @click.self="itemModal = false">
      <div class="modal">
        <h3>批量添加条目 · {{ selectedGroup && selectedGroup.name }}</h3>
        <div class="field">
          <label>IP / CIDR(每行一个,支持 IPv4 / IPv6 / 网段)</label>
          <textarea v-model="itemValues" rows="6" placeholder="1.2.3.4&#10;10.0.0.0/8&#10;2001:db8::1"></textarea>
        </div>
        <div class="grid-2">
          <div class="field">
            <label>到期时间(留空=永久)</label>
            <input type="datetime-local" v-model="itemExpires" />
          </div>
          <div class="field">
            <label>备注</label>
            <input v-model="itemRemark" />
          </div>
        </div>
        <label class="ck"><input type="checkbox" v-model="itemEnabled" style="width:auto" /> {{ itemEnabled ? '新增后立即启用' : '新增后停用' }}</label>
        <div class="row modal-actions">
          <div class="spacer"></div>
          <button class="btn ghost" @click="itemModal = false">取消</button>
          <button class="btn" :disabled="saving" @click="saveItems">{{ saving ? '提交中…' : '添加' }}</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script>
import { api } from '../../api'
import { fmtTs } from '../../utils/time'

export default {
  name: 'WafIpLists',
  data() {
    return {
      tab: 'black',
      groups: [],
      selectedGroup: null,
      items: [],
      itemSearch: '',
      bans: [],
      error: '',
      saving: false,
      autoRefresh: true,
      _timer: null,
      // 组 modal
      groupModal: false,
      groupEditing: false,
      groupForm: { id: 0, name: '', remark: '', enabled: true },
      // 条目 modal
      itemModal: false,
      itemValues: '',
      itemExpires: '',
      itemRemark: '',
      itemEnabled: true,
    }
  },
  computed: {
    filteredItems() {
      const kw = this.itemSearch.trim().toLowerCase()
      if (!kw) return this.items
      return this.items.filter((it) => (it.value || '').toLowerCase().includes(kw) || (it.remark || '').toLowerCase().includes(kw))
    },
  },
  watch: {
    autoRefresh(on) {
      this._resetBanTimer()
      if (!on) return
    },
  },
  async mounted() {
    await this.loadGroups()
    this._resetBanTimer()
  },
  beforeUnmount() {
    if (this._timer) clearInterval(this._timer)
  },
  methods: {
    fmtTs,
    remain(expire) {
      if (!expire) return '—'
      const now = Math.floor(Date.now() / 1000)
      let s = expire - now
      if (s <= 0) return '已到期'
      const h = Math.floor(s / 3600)
      const m = Math.floor((s % 3600) / 60)
      const sec = s % 60
      if (h > 0) return `${h}h ${m}m`
      if (m > 0) return `${m}m ${sec}s`
      return `${sec}s`
    },
    switchTab(t) {
      if (this.tab === t) return
      this.tab = t
      this.error = ''
      if (t === 'bans') {
        this.loadBans()
        this._resetBanTimer()
      } else {
        if (this._timer) { clearInterval(this._timer); this._timer = null }
        this.selectedGroup = null
        this.items = []
        this.loadGroups()
      }
    },
    async loadGroups() {
      if (this.tab === 'bans') return
      try {
        const r = await api.getIpGroups(this.tab)
        this.groups = (r && r.groups) || []
        // 选中项若已被删,清空。
        if (this.selectedGroup && !this.groups.some((g) => g.id === this.selectedGroup.id)) {
          this.selectedGroup = null
          this.items = []
        }
      } catch (e) {
        this.error = '组加载失败:' + e.message
      }
    },
    async selectGroup(g) {
      this.selectedGroup = g
      this.itemSearch = ''
      await this.loadItems()
    },
    async loadItems() {
      if (!this.selectedGroup) return
      try {
        const r = await api.getIpItems(this.selectedGroup.id)
        this.items = (r && r.items) || []
      } catch (e) {
        this.error = '条目加载失败:' + e.message
      }
    },
    // ---- 组 CRUD ----
    openGroupAdd() {
      this.groupEditing = false
      this.groupForm = { id: 0, name: '', remark: '', enabled: true }
      this.groupModal = true
    },
    openGroupEdit(g) {
      this.groupEditing = true
      this.groupForm = { id: g.id, name: g.name, remark: g.remark || '', enabled: g.enabled }
      this.groupModal = true
    },
    async saveGroup() {
      if (!this.groupForm.name.trim()) { this.error = '组名称不能为空'; return }
      this.saving = true
      this.error = ''
      const payload = { type: this.tab, name: this.groupForm.name, remark: this.groupForm.remark, enabled: this.groupForm.enabled }
      try {
        if (this.groupEditing) {
          payload.id = this.groupForm.id
          await api.setIpGroup(payload)
        } else {
          await api.addIpGroup(payload)
        }
        this.groupModal = false
        await this.loadGroups()
      } catch (e) {
        this.error = '保存失败:' + e.message
      } finally {
        this.saving = false
      }
    },
    async delGroup(g) {
      if (!confirm(`删除组「${g.name}」及其全部条目?名单将在 ≤3 秒内实时收敛。`)) return
      try {
        await api.delIpGroups([g.id])
        if (this.selectedGroup && this.selectedGroup.id === g.id) { this.selectedGroup = null; this.items = [] }
        await this.loadGroups()
      } catch (e) {
        this.error = '删除失败:' + e.message
      }
    },
    // ---- 条目 ----
    openItemAdd() {
      this.itemValues = ''
      this.itemExpires = ''
      this.itemRemark = ''
      this.itemEnabled = true
      this.itemModal = true
    },
    async saveItems() {
      const values = this.itemValues.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean)
      if (!values.length) { this.error = '请至少填写一个 IP / CIDR'; return }
      this.saving = true
      this.error = ''
      const payload = {
        group_id: this.selectedGroup.id,
        values,
        enabled: this.itemEnabled,
        remark: this.itemRemark,
      }
      if (this.itemExpires) payload.expires_at = new Date(this.itemExpires).toISOString()
      try {
        await api.addIpItem(payload)
        this.itemModal = false
        await this.loadItems()
        await this.loadGroups()
      } catch (e) {
        this.error = '添加失败:' + e.message
      } finally {
        this.saving = false
      }
    },
    async toggleItem(it) {
      try {
        await api.setIpItem({ id: it.id, value: it.value, enabled: !it.enabled, expires_at: it.expires_at, remark: it.remark })
        await this.loadItems()
      } catch (e) {
        this.error = '更新失败:' + e.message
      }
    },
    async delItem(it) {
      if (!confirm(`删除条目 ${it.value}?`)) return
      try {
        await api.delIpItems([it.id])
        await this.loadItems()
        await this.loadGroups()
      } catch (e) {
        this.error = '删除失败:' + e.message
      }
    },
    // ---- 系统封禁 ----
    _resetBanTimer() {
      if (this._timer) { clearInterval(this._timer); this._timer = null }
      if (this.autoRefresh && this.tab === 'bans') {
        this._timer = setInterval(() => this.loadBans(), 5000)
      }
    },
    async loadBans() {
      if (this.tab !== 'bans') return
      try {
        const r = await api.getIpBans()
        this.bans = (r && r.bans) || []
      } catch (e) {
        // 轮询失败静默,不打断展示。
      }
    },
    async unban(b) {
      if (!confirm(`解除 ${b.ip} 的封禁 / 风险计数?`)) return
      try {
        await api.unbanIp(b.ip)
        await this.loadBans()
      } catch (e) {
        this.error = '解封失败:' + e.message
      }
    },
    async toBlacklist(b) {
      // 转永久黑名单:直接查/建一个黑名单组(不依赖当前分区已加载的 groups),再加条目。
      try {
        const gr = await api.getIpGroups('black')
        let list = (gr && gr.groups) || []
        let target = list.find((g) => g.type === 'black')
        if (!target) {
          const g = await api.addIpGroup({ type: 'black', name: '系统封禁转永久', enabled: true, remark: '由系统封禁一键转入' })
          target = g && g.id ? g : null
        }
        if (!target) { this.error = '无法定位黑名单组'; return }
        await api.addIpItem({ group_id: target.id, values: [b.ip], enabled: true, remark: '系统封禁转入' })
        this.$emit('flash', { text: `已将 ${b.ip} 加入永久黑名单`, type: 'ok' })
        await this.loadBans()
      } catch (e) {
        this.error = '转入黑名单失败:' + e.message
      }
    },
  },
}
</script>

<style scoped>
.iplists { display: flex; flex-direction: column; gap: 12px; }
.tabs { display: flex; gap: 6px; }
.tab { padding: 6px 16px; border-radius: 8px 8px 0 0; border: 1px solid var(--line); border-bottom: 0; background: #f1f5f9; cursor: pointer; font-size: 13px; }
.tab.active { background: #fff; font-weight: 600; color: var(--primary); }
.badge { margin-left: 6px; background: var(--danger); color: #fff; border-radius: 999px; padding: 0 6px; font-size: 11px; }
.two-pane { display: grid; grid-template-columns: 300px 1fr; gap: 12px; align-items: start; }
@media (max-width: 900px) { .two-pane { grid-template-columns: 1fr; } }
.pane { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 12px; }
.pane-hd { display: flex; justify-content: space-between; align-items: center; font-weight: 600; margin-bottom: 8px; gap: 10px; flex-wrap: wrap; }
.tip { color: var(--muted); font-size: 12px; margin: 0 0 8px; line-height: 1.6; }
.group-row { display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; border: 1px solid var(--line); border-radius: 8px; margin-bottom: 6px; cursor: pointer; }
.group-row:hover { background: #f8fafc; }
.group-row.active { border-color: var(--primary); background: #eff4ff; }
.g-main { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.g-name { font-weight: 500; }
.g-ops { display: flex; gap: 6px; }
.small { font-size: 12px; }
.mono { font-family: ui-monospace, Menlo, Consolas, monospace; }
.search { width: 180px; }
.empty-inline { color: var(--muted); font-size: 13px; padding: 16px 4px; }
.clickable { cursor: pointer; }
.src-badge { display: inline-block; padding: 1px 8px; border-radius: 6px; font-size: 11px; font-weight: 600; }
.src-badge.cc { background: #fde4de; color: #b43b28; }
.src-badge.freq { background: #fff2d9; color: #96651c; }
.grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.field { margin-bottom: 12px; }
.field label { display: block; margin-bottom: 4px; color: var(--muted); font-size: 12px; }
</style>
