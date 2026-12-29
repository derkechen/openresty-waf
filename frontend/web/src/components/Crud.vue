<template>
  <div>
    <div class="toolbar">
      <slot name="toolbar" :rows="rows" :refresh="load" />
      <button class="btn" @click="openAdd">{{ addLabel }}</button>
    </div>

    <div v-if="!loading && rows.length === 0 && emptyHint" class="card">
      <p class="empty">{{ emptyHint }}</p>
    </div>
    <div v-else class="card table-card">
      <table v-if="rows.length">
        <thead>
          <tr>
            <th v-for="c in columns" :key="c.key">{{ c.label }}</th>
            <th style="white-space: nowrap">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="r in rows" :key="r.id">
            <td v-for="c in columns" :key="c.key">
              <span v-if="c.type === 'bool'" class="tag" :class="r[c.key] ? 'ok' : 'off'">{{ r[c.key] ? '是' : '否' }}</span>
              <span v-else-if="c.type === 'code'" class="muted">{{ truncate(r[c.key]) }}</span>
              <span v-else>{{ render(c, r) }}</span>
            </td>
            <td>
              <slot name="row-actions" :row="r" />
              <button class="btn ghost sm" @click="openEdit(r)">编辑</button>
              <button class="btn danger sm" @click="del(r)">删除</button>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else-if="loading" class="empty">加载中…</p>
      <p v-else class="empty">暂无数据。</p>
    </div>

    <div v-if="show" class="modal-mask" @click.self="show = false">
      <div class="modal form-modal">
        <h3>{{ editing ? '编辑 · ' + title : addLabel }}</h3>

        <div v-if="formError" class="msg err">{{ formError }}</div>

        <section v-for="(grp, gi) in groups" :key="gi" class="sec">
          <div v-if="grp.title" class="sec-t">{{ grp.title }}</div>
          <div class="form-grid">
            <div v-for="f in grp.fields" :key="f.key" class="field" :class="spanClass(f)">
              <label>
                {{ f.label }}
                <span v-if="f.required" style="color: var(--danger)">*</span>
                <InfoTip v-if="f.help" :html="f.help" />
              </label>

              <select v-if="f.type === 'select'" v-model="form[f.key]">
                <option :value="undefined">— 请选择 —</option>
                <option v-for="o in f.options || []" :key="o.value" :value="o.value">{{ o.label }}</option>
              </select>

              <label v-else-if="f.type === 'bool'" class="ck" style="height: 38px">
                <input type="checkbox" v-model="form[f.key]" style="width: auto" /> {{ form[f.key] ? '已启用' : '未启用' }}
              </label>

              <div v-else-if="f.type === 'textarea'" class="ta-wrap" :class="{ 'ta-short': f.rows }">
                <div v-if="resolveTemplates(f).length" class="ta-tools">
                  <span class="muted">快速插入模板:</span>
                  <button
                    v-for="t in resolveTemplates(f)"
                    :key="t.label"
                    class="chip"
                    type="button"
                    @click="applyTemplate(f, t)"
                  >{{ t.label }}</button>
                </div>
                <textarea v-model="form[f.key]" :rows="f.rows" :placeholder="placeholderFor(f)" spellcheck="false"></textarea>
              </div>

              <input v-else-if="f.type === 'number'" type="number" v-model.number="form[f.key]" :placeholder="f.placeholder || ''" />

              <input v-else :type="f.type === 'password' ? 'password' : 'text'" v-model="form[f.key]" :placeholder="f.placeholder || ''" />
            </div>
          </div>
        </section>

        <div class="row modal-actions">
          <div class="spacer"></div>
          <button class="btn ghost" @click="show = false">取消</button>
          <button class="btn" :disabled="saving" @click="save">{{ saving ? '保存中…' : '保存' }}</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script>
import InfoTip from './InfoTip.vue'

export default {
  components: { InfoTip },
  props: {
    title: { type: String, required: true },
    addLabel: { type: String, default: '新增' },
    hint: { type: String, default: '' },
    emptyHint: { type: String, default: '' },
    columns: { type: Array, required: true },
    fields: { type: Array, required: true },
    apiList: { type: Function, required: true },
    apiAdd: { type: Function, required: true },
    apiUpdate: { type: Function, required: true },
    apiDel: { type: Function, required: true },
    dataKey: { type: String, default: '' },
    defaults: { type: Object, default: () => ({}) },
    // 可选:保存前对 form 做业务级校验,返回字符串视为错误信息,返回空视为通过。
    validator: { type: Function, default: null },
  },
  data() {
    return { rows: [], loading: true, show: false, editing: false, form: {}, saving: false, formError: '' }
  },
  computed: {
    // 按字段的 section 分组(相邻同 section 归入同一区块;无 section 归入无标题区块)
    groups() {
      const out = []
      for (const f of this.fields) {
        const title = f.section || ''
        const last = out[out.length - 1]
        if (last && last.title === title) last.fields.push(f)
        else out.push({ title, fields: [f] })
      }
      return out
    },
  },
  emits: ['flash', 'loaded'],
  async mounted() {
    await this.load()
  },
  methods: {
    spanClass(f) {
      if (f.full || f.type === 'textarea') return 'span-2'
      return ''
    },
    async load() {
      this.loading = true
      try {
        const r = await this.apiList()
        this.rows = this.dataKey ? r[this.dataKey] || [] : Array.isArray(r) ? r : []
        this.$emit('loaded', r)
      } catch (e) {
        this.$emit('flash', { text: '加载失败:' + e.message, type: 'err' })
      } finally {
        this.loading = false
      }
    },
    render(c, r) {
      if (c.format) return c.format(r[c.key], r)
      return r[c.key]
    },
    truncate(v) {
      const s = typeof v === 'string' ? v : JSON.stringify(v)
      return s && s.length > 40 ? s.slice(0, 40) + '…' : s
    },
    openAdd() {
      this.editing = false
      // defaults 深拷贝一次,避免用户改一条时污染下一条。
      this.form = JSON.parse(JSON.stringify(this.defaults || {}))
      this.formError = ''
      this.show = true
    },
    openEdit(r) {
      this.editing = true
      this.form = JSON.parse(JSON.stringify(r))
      this.formError = ''
      this.show = true
    },
    applyTemplate(field, tpl) {
      // 模板可以覆盖整个字段值(replace),也可以追加到已有内容之后(默认追加)。
      if (!tpl || !tpl.content) return
      const cur = this.form[field.key] || ''
      if (tpl.replace || !String(cur).trim()) {
        this.form[field.key] = tpl.content
      } else {
        this.form[field.key] = String(cur).replace(/\s*$/, '') + '\n\n' + tpl.content
      }
    },
    // 模板支持两种形式:静态 field.templates 或函数 field.templatesFn(form) —
    // 后者用于依赖当前 form 其他字段(如 kind)动态切换模板集的场景。
    resolveTemplates(field) {
      if (typeof field.templatesFn === 'function') {
        try { return field.templatesFn(this.form) || [] } catch { return [] }
      }
      return field.templates || []
    },
    placeholderFor(field) {
      if (typeof field.placeholderFn === 'function') {
        try { return field.placeholderFn(this.form) || '' } catch { return field.placeholder || '' }
      }
      return field.placeholder || ''
    },
    validateForm() {
      // 依次遍历 required 字段,遇到空值立即返回中文提示。
      for (const f of this.fields) {
        if (!f.required) continue
        const v = this.form[f.key]
        if (v === undefined || v === null || v === '' || (typeof v === 'number' && v === 0 && f.type !== 'number')) {
          return `${f.label} 不能为空`
        }
      }
      if (this.validator) {
        const msg = this.validator(this.form)
        if (msg) return msg
      }
      return ''
    },
    async save() {
      const err = this.validateForm()
      if (err) {
        this.formError = err
        return
      }
      this.formError = ''
      this.saving = true
      try {
        if (this.editing) await this.apiUpdate(this.form)
        else await this.apiAdd(this.form)
        this.show = false
        this.$emit('flash', { text: '已保存', type: 'ok' })
        await this.load()
      } catch (e) {
        this.$emit('flash', { text: '保存失败:' + e.message, type: 'err' })
      } finally {
        this.saving = false
      }
    },
    async del(r) {
      if (!confirm('确认删除?删除后会自动触发防护规则重新下发。')) return
      try {
        await this.apiDel([r.id])
        this.$emit('flash', { text: '已删除', type: 'ok' })
        await this.load()
      } catch (e) {
        this.$emit('flash', { text: '删除失败:' + e.message, type: 'err' })
      }
    },
  },
}
</script>

<style scoped>
.ta-wrap textarea { min-height: 220px; }
/* 字段声明了 rows 就按行数取高(如「说明」给 2 行),不再套代码编辑器的 220px 最小高度;仍允许手动往下拉 */
.ta-wrap.ta-short textarea { min-height: 0; resize: vertical; }
.ta-tools { display: flex; gap: 8px; align-items: center; margin-bottom: 6px; font-size: 12px; color: var(--muted); flex-wrap: wrap; }
.ta-tools .chip { border: 1px dashed var(--line); background: #f8fafc; border-radius: 999px; padding: 3px 10px; cursor: pointer; font-size: 12px; }
.ta-tools .chip:hover { border-color: var(--primary); color: var(--primary); }
</style>
