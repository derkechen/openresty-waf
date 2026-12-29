<template>
  <div>
    <div class="pr-head">
      <button class="btn ghost sm" @click="back">← 返回策略</button>
      <h2 class="pr-title">
        策略「{{ policyName || '#' + policyId }}」引用的规则
        <InfoTip
          label="关系说明"
          html="此处管理的是<b>该策略引用了全局规则库里的哪些规则</b>,以及在本策略下是否启用。<br>规则内容本身在「规则库」维护,可被多个策略复用;改一处即全局生效。<br>某条规则真正下发到引擎需<b>两级都为真</b>:规则库的「库级启用」AND 本策略的「策略级启用」。"
        />
      </h2>
    </div>

    <div v-if="loading" class="card"><p class="empty">加载中…</p></div>
    <div v-else-if="loadErr" class="card"><p class="msg err">{{ loadErr }}</p></div>

    <template v-else>
      <!-- 上半区:已引用规则 -->
      <div class="card table-card">
        <div class="pr-sec-t">已引用规则({{ linked.length }})</div>
        <table v-if="linked.length">
          <thead>
            <tr>
              <th>名称</th>
              <th>类型</th>
              <th>威胁等级</th>
              <th>说明</th>
              <th style="white-space: nowrap">库级启用</th>
              <th style="white-space: nowrap">策略级启用</th>
              <th style="white-space: nowrap">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in linked" :key="r.id">
              <td>{{ r.name }}</td>
              <td><span class="tag info">{{ r.kind || 'lua' }}</span></td>
              <td>{{ threatCn(r.threat_level) }}</td>
              <td class="muted">{{ r.description || '—' }}</td>
              <td>
                <span class="tag" :class="r.rule_enabled ? 'ok' : 'off'">{{ r.rule_enabled ? '是' : '否' }}</span>
                <span v-if="!r.rule_enabled" class="pr-warn">(库内已停用,不会下发)</span>
              </td>
              <td>
                <label class="ck">
                  <input type="checkbox" style="width: auto" :checked="r.enabled" @change="toggle(r, $event.target.checked)" />
                  {{ r.enabled ? '启用' : '停用' }}
                </label>
              </td>
              <td><button class="btn danger sm" @click="remove(r)">移除引用</button></td>
            </tr>
          </tbody>
        </table>
        <p v-else class="empty">该策略尚未引用任何规则,可在下方「从规则库添加」中选择。</p>
      </div>

      <!-- 下半区:从规则库添加 -->
      <div class="card table-card">
        <div class="pr-sec-t">从规则库添加(未引用 {{ availableFiltered.length }}/{{ available.length }})</div>
        <div class="pr-toolbar">
          <input v-model="search" class="pr-search" placeholder="搜索规则名称 / 说明 / 类型…" />
          <span class="spacer"></span>
          <button class="btn ghost sm" :disabled="!selected.length" @click="selectAll">全选当页</button>
          <button class="btn ghost sm" :disabled="!selected.length" @click="clearSel">清空选择</button>
          <button class="btn sm" :disabled="!selected.length || adding" @click="addSelected">
            {{ adding ? '添加中…' : '添加所选(' + selected.length + ')' }}
          </button>
        </div>
        <table v-if="availableFiltered.length">
          <thead>
            <tr>
              <th style="width: 40px"></th>
              <th>名称</th>
              <th>类型</th>
              <th>威胁等级</th>
              <th>说明</th>
              <th style="white-space: nowrap">库级启用</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in availableFiltered" :key="r.id">
              <td><input type="checkbox" style="width: auto" :value="r.id" v-model="selected" /></td>
              <td>{{ r.name }}</td>
              <td><span class="tag info">{{ r.kind || 'lua' }}</span></td>
              <td>{{ threatCn(r.threat_level) }}</td>
              <td class="muted">{{ r.description || '—' }}</td>
              <td><span class="tag" :class="r.rule_enabled ? 'ok' : 'off'">{{ r.rule_enabled ? '是' : '否' }}</span></td>
            </tr>
          </tbody>
        </table>
        <p v-else class="empty">{{ available.length ? '没有匹配搜索条件的可选规则。' : '规则库里的规则都已被本策略引用。可去「规则库」新增。' }}</p>
      </div>
    </template>
  </div>
</template>

<script>
import InfoTip from '../../components/InfoTip.vue'
import { api } from '../../api'

const THREAT_CN = { low: '低', medium: '中', high: '高' }

export default {
  components: { InfoTip },
  emits: ['flash'],
  data() {
    return {
      loading: true,
      adding: false,
      loadErr: '',
      policyName: '',
      linked: [],
      available: [],
      selected: [],
      search: '',
    }
  },
  computed: {
    policyId() {
      return Number(this.$route.params.id) || 0
    },
    availableFiltered() {
      const q = this.search.trim().toLowerCase()
      if (!q) return this.available
      return this.available.filter(
        (r) =>
          String(r.name || '').toLowerCase().includes(q) ||
          String(r.description || '').toLowerCase().includes(q) ||
          String(r.kind || '').toLowerCase().includes(q),
      )
    },
  },
  async mounted() {
    await this.load()
  },
  methods: {
    threatCn(v) {
      return THREAT_CN[v] || v || '—'
    },
    back() {
      this.$router.push({ name: 'waf-policies' })
    },
    flash(text, type) {
      this.$emit('flash', { text, type: type || 'ok' })
    },
    async load() {
      if (!this.policyId) {
        this.loadErr = '缺少策略 id,请从「防护策略」页点「管理规则」进入。'
        this.loading = false
        return
      }
      this.loading = true
      this.loadErr = ''
      try {
        const r = await api.getPolicyRules(this.policyId)
        this.policyName = (r && r.policy && r.policy.name) || ''
        this.linked = (r && r.rules) || []
        this.available = (r && r.available) || []
        this.selected = []
      } catch (e) {
        this.loadErr = '加载失败:' + e.message
      } finally {
        this.loading = false
      }
    },
    selectAll() {
      this.selected = this.availableFiltered.map((r) => r.id)
    },
    clearSel() {
      this.selected = []
    },
    async addSelected() {
      if (!this.selected.length) return
      this.adding = true
      try {
        // 新引用默认关闭,避免误伤;添加后由用户在上方逐个启用。
        await api.addPolicyRules({ policy_id: this.policyId, rule_ids: this.selected.slice(), enabled: false })
        this.flash('已添加 ' + this.selected.length + ' 条引用(默认停用,请按需启用)')
        await this.load()
      } catch (e) {
        this.flash('添加失败:' + e.message, 'err')
      } finally {
        this.adding = false
      }
    },
    async toggle(r, checked) {
      try {
        await api.setPolicyRule({ policy_id: this.policyId, rule_id: r.id, enabled: checked })
        r.enabled = checked
        this.flash(checked ? '已在本策略启用规则「' + r.name + '」' : '已在本策略停用规则「' + r.name + '」')
      } catch (e) {
        r.enabled = !checked
        this.flash('切换失败:' + e.message, 'err')
      }
    },
    async remove(r) {
      if (!confirm('确认从本策略移除对规则「' + r.name + '」的引用?\n(仅解除引用,不会删除全局规则库中的该规则)')) return
      try {
        await api.delPolicyRule({ policy_id: this.policyId, rule_id: r.id })
        this.flash('已移除引用')
        await this.load()
      } catch (e) {
        this.flash('移除失败:' + e.message, 'err')
      }
    },
  },
}
</script>

<style scoped>
.pr-head { display: flex; align-items: center; gap: 12px; margin-bottom: 12px; }
.pr-title { font-size: 16px; margin: 0; }
.pr-sec-t { font-weight: 600; padding: 12px 16px; border-bottom: 1px solid var(--line); }
.pr-toolbar { display: flex; align-items: center; gap: 10px; padding: 12px 16px; border-bottom: 1px solid var(--line); }
.pr-search { max-width: 320px; }
.pr-warn { color: var(--warn); font-size: 12px; margin-left: 6px; }
</style>
