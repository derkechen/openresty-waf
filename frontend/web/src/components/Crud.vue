<template>
  <div>
    <div class="toolbar">
      <div class="muted">{{ hint }}</div>
      <button class="btn" @click="openAdd">{{ addLabel }}</button>
    </div>

    <div class="card table-card">
      <table v-if="rows.length">
        <thead>
          <tr>
            <th v-for="c in columns" :key="c.key">{{ c.label }}</th>
            <th style="width: 140px">操作</th>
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
              <button class="btn ghost sm" @click="openEdit(r)">编辑</button>
              <button class="btn danger sm" @click="del(r)">删除</button>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">暂无数据。</p>
    </div>

    <div v-if="show" class="modal-mask" @click.self="show = false">
      <div class="modal form-modal">
        <h3>{{ editing ? '编辑 · ' + title : addLabel }}</h3>

        <section v-for="(grp, gi) in groups" :key="gi" class="sec">
          <div v-if="grp.title" class="sec-t">{{ grp.title }}</div>
          <div class="form-grid">
            <div v-for="f in grp.fields" :key="f.key" class="field" :class="spanClass(f)">
              <label>{{ f.label }}</label>

              <select v-if="f.type === 'select'" v-model="form[f.key]">
                <option :value="undefined">— 请选择 —</option>
                <option v-for="o in f.options || []" :key="o.value" :value="o.value">{{ o.label }}</option>
              </select>

              <label v-else-if="f.type === 'bool'" class="ck" style="height: 38px">
                <input type="checkbox" v-model="form[f.key]" style="width: auto" /> 启用
              </label>

              <textarea v-else-if="f.type === 'textarea'" v-model="form[f.key]" :placeholder="f.placeholder || ''"></textarea>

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
export default {
  props: {
    title: { type: String, required: true },
    addLabel: { type: String, default: '新增' },
    hint: { type: String, default: '' },
    columns: { type: Array, required: true },
    fields: { type: Array, required: true },
    apiList: { type: Function, required: true },
    apiAdd: { type: Function, required: true },
    apiUpdate: { type: Function, required: true },
    apiDel: { type: Function, required: true },
    dataKey: { type: String, default: '' },
    defaults: { type: Object, default: () => ({}) },
  },
  data() {
    return { rows: [], show: false, editing: false, form: {}, saving: false }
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
      try {
        const r = await this.apiList()
        this.rows = this.dataKey ? r[this.dataKey] || [] : Array.isArray(r) ? r : []
        this.$emit('loaded', r)
      } catch (e) {
        this.$emit('flash', { text: '加载失败:' + e.message, type: 'err' })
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
      this.form = { ...this.defaults }
      this.show = true
    },
    openEdit(r) {
      this.editing = true
      this.form = JSON.parse(JSON.stringify(r))
      this.show = true
    },
    async save() {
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
