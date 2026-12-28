<template>
  <div class="ups-page">
    <div class="toolbar">
      <div class="muted">upstream 定义(后端服务器 / 负载均衡 / 长连接),供站点转发规则引用。保存即写入 OpenResty 并热加载。</div>
      <button class="btn" @click="openAdd">新增上游</button>
    </div>

    <div class="card table-card">
      <table v-if="rows.length">
        <thead>
          <tr>
            <th style="width: 52px">#</th>
            <th style="width: 180px">名称</th>
            <th style="width: 120px">算法</th>
            <th>后端服务器</th>
            <th style="width: 132px">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="r in rows" :key="r.id">
            <td class="muted">{{ r.id }}</td>
            <td><b>{{ r.name }}</b></td>
            <td class="muted">{{ methodLabel(r.config) }}</td>
            <td class="muted">{{ serversSummary(r.config) }}</td>
            <td>
              <button class="btn ghost sm" @click="openEdit(r)">编辑</button>
              <button class="btn danger sm" @click="del(r)">删除</button>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">还没有上游。点击右上角「新增上游」添加后端服务器组。</p>
    </div>

    <div v-if="show" class="modal-mask" @click.self="show = false">
      <div class="modal ups-modal">
        <h3>{{ editing ? '编辑上游 · ' + (form.name || '#' + form.id) : '新增上游' }}</h3>

        <!-- 基本信息 -->
        <section class="sec">
          <div class="grid-2">
            <div class="field" style="margin-bottom: 0">
              <label>上游名称</label>
              <input v-model="form.name" placeholder="如 boyu-后端" />
            </div>
            <div class="field" style="margin-bottom: 0">
              <label>负载均衡算法</label>
              <select v-model="form.method">
                <option value="">轮询(默认)</option>
                <option value="ip_hash">ip_hash(会话保持)</option>
                <option value="least_conn">least_conn(最少连接)</option>
              </select>
            </div>
          </div>
        </section>

        <!-- 后端服务器 -->
        <section class="sec">
          <div class="sec-t">后端服务器<span class="sec-h">地址格式 host:port,可填权重与状态</span></div>
          <div class="list-head server-head"><span>地址 host:port</span><span>权重</span><span>状态</span><span></span></div>
          <div v-for="(s, i) in form.servers" :key="'s' + i" class="dyn-row server-row">
            <input v-model="form.servers[i].address" placeholder="127.0.0.1:8080" />
            <input type="number" v-model.number="form.servers[i].weight" placeholder="1" min="1" />
            <select v-model="form.servers[i].mode">
              <option value="normal">正常</option>
              <option value="down">下线 down</option>
              <option value="backup">备份 backup</option>
            </select>
            <button class="icon-btn" :disabled="form.servers.length <= 1" title="删除该服务器" @click="removeServer(i)">✕</button>
          </div>
          <button class="link-btn" @click="addServer">＋ 添加服务器</button>
        </section>

        <!-- 长连接 -->
        <section class="sec">
          <div class="sec-t">长连接 / 健康<span class="sec-h">留空表示不启用</span></div>
          <div class="grid-2">
            <div class="field" style="margin-bottom: 0">
              <label>keepalive(每进程空闲长连接数)</label>
              <input type="number" v-model.number="form.keepalive" placeholder="如 32" min="0" />
            </div>
            <div class="field" style="margin-bottom: 0">
              <label>keepalive_requests(单连接最大请求数)</label>
              <input type="number" v-model.number="form.keepaliveRequests" placeholder="如 1000" min="0" />
            </div>
          </div>
        </section>

        <!-- 高级 -->
        <section class="sec">
          <div class="field" style="margin-bottom: 0">
            <label>自定义指令(可选,原样追加)</label>
            <textarea
              v-model="form.custom"
              rows="3"
              spellcheck="false"
              placeholder="每行一条 nginx upstream 指令,如:&#10;server 10.0.0.9:8080 max_fails=3 fail_timeout=10s;&#10;zone upstream_backend 64k;"
            ></textarea>
          </div>
        </section>

        <!-- 预览 -->
        <section class="sec">
          <div class="sec-t">配置预览</div>
          <pre class="preview">upstream {{ editing ? form.id : '&lt;id&gt;' }} {
{{ previewText }}
}</pre>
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
import { api } from '../api'

function blankForm() {
  return {
    id: 0,
    name: '',
    method: 'ip_hash',
    servers: [{ address: '', weight: 1, mode: 'normal' }],
    keepalive: null,
    keepaliveRequests: null,
    custom: '',
  }
}

// 把结构化输入组装成 nginx upstream 指令体
function buildConfig(form) {
  const lines = []
  if (form.method) lines.push(form.method + ';')
  for (const s of form.servers) {
    const addr = (s.address || '').trim()
    if (!addr) continue
    let line = 'server ' + addr
    const w = Number(s.weight)
    if (w && w > 1) line += ' weight=' + w
    if (s.mode === 'down') line += ' down'
    else if (s.mode === 'backup') line += ' backup'
    line += ';'
    lines.push(line)
  }
  const ka = Number(form.keepalive)
  if (ka > 0) lines.push('keepalive ' + ka + ';')
  const kar = Number(form.keepaliveRequests)
  if (kar > 0) lines.push('keepalive_requests ' + kar + ';')
  const custom = (form.custom || '').trim()
  if (custom) lines.push(custom)
  return lines.join('\n')
}

// 把已有 config 反解析回结构化字段(尽力而为,无法识别的行归入自定义)
function parseConfig(config) {
  const out = { method: '', servers: [], keepalive: null, keepaliveRequests: null, customLines: [] }
  const raw = String(config || '')
  for (let line of raw.split('\n')) {
    line = line.trim().replace(/;$/, '')
    if (!line) continue
    if (line === 'ip_hash' || line === 'least_conn' || line === 'hash' || line.startsWith('hash ') || line === 'random' || line.startsWith('random ')) {
      // 仅 ip_hash / least_conn 进下拉,其余归自定义
      if (line === 'ip_hash' || line === 'least_conn') out.method = line
      else out.customLines.push(line + ';')
      continue
    }
    const sm = line.match(/^server\s+(\S+)(.*)$/)
    if (sm) {
      const addr = sm[1]
      const rest = sm[2] || ''
      const wm = rest.match(/weight=(\d+)/)
      const server = {
        address: addr,
        weight: wm ? Number(wm[1]) : 1,
        mode: /\bdown\b/.test(rest) ? 'down' : /\bbackup\b/.test(rest) ? 'backup' : 'normal',
      }
      // max_fails / fail_timeout 等少见参数保留到自定义,避免丢失
      const leftover = rest.replace(/weight=\d+/, '').replace(/\bdown\b/, '').replace(/\bbackup\b/, '').trim()
      if (leftover) out.customLines.push('server ' + addr + ' ' + leftover + ';')
      out.servers.push(server)
      continue
    }
    const kam = line.match(/^keepalive\s+(\d+)$/)
    if (kam) {
      out.keepalive = Number(kam[1])
      continue
    }
    const karm = line.match(/^keepalive_requests\s+(\d+)$/)
    if (karm) {
      out.keepaliveRequests = Number(karm[1])
      continue
    }
    out.customLines.push(line + ';')
  }
  if (!out.servers.length) out.servers.push({ address: '', weight: 1, mode: 'normal' })
  return out
}

export default {
  emits: ['flash'],
  data() {
    return {
      rows: [],
      show: false,
      editing: false,
      saving: false,
      form: blankForm(),
    }
  },
  computed: {
    previewText() {
      return buildConfig(this.form) || '(尚未填写后端服务器)'
    },
  },
  async mounted() {
    await this.load()
  },
  methods: {
    async load() {
      try {
        const r = await api.getUpstreams()
        this.rows = Array.isArray(r) ? r : []
      } catch (e) {
        this.$emit('flash', { text: '加载失败:' + e.message, type: 'err' })
      }
    },

    methodLabel(config) {
      const m = parseConfig(config).method
      if (m === 'ip_hash') return 'ip_hash'
      if (m === 'least_conn') return 'least_conn'
      return '轮询'
    },
    serversSummary(config) {
      const ss = parseConfig(config).servers.filter((s) => s.address)
      if (!ss.length) return '-'
      const s = ss.map((x) => x.address + (x.mode !== 'normal' ? '(' + x.mode + ')' : '')).join(', ')
      return s.length > 60 ? s.slice(0, 60) + '…' : s
    },
    flashErr(text) {
      this.$emit('flash', { text, type: 'err' })
    },

    addServer() {
      this.form.servers.push({ address: '', weight: 1, mode: 'normal' })
    },
    removeServer(i) {
      if (this.form.servers.length > 1) this.form.servers.splice(i, 1)
    },

    openAdd() {
      this.editing = false
      this.form = blankForm()
      this.show = true
    },
    openEdit(r) {
      this.editing = true
      const p = parseConfig(r.config)
      this.form = {
        id: r.id,
        name: r.name || '',
        method: p.method,
        servers: p.servers,
        keepalive: p.keepalive,
        keepaliveRequests: p.keepaliveRequests,
        custom: p.customLines.join('\n'),
      }
      this.show = true
    },

    async save() {
      const name = (this.form.name || '').trim()
      if (!name) return this.flashErr('请填写上游名称')

      const servers = this.form.servers.filter((s) => (s.address || '').trim())
      if (!servers.length) return this.flashErr('至少添加一个后端服务器地址')
      for (const s of servers) {
        const addr = s.address.trim()
        if (/[\s;{}]/.test(addr)) return this.flashErr('服务器地址不能包含空格或 ; { } :' + addr)
      }

      const custom = (this.form.custom || '').trim()
      if (custom.includes('}')) return this.flashErr('自定义指令不能包含 } (会破坏 upstream 块)')

      const config = buildConfig({ ...this.form, servers })
      const payload = { id: this.form.id, name, config }

      this.saving = true
      try {
        if (this.editing) await api.setUpstream(payload)
        else await api.addUpstream(payload)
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
      if (!confirm('确认删除上游「' + r.name + '」?被站点转发规则引用的上游无法删除。')) return
      try {
        await api.delUpstreams([r.id])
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
.table-card {
  padding: 0;
  overflow: hidden;
}
.empty {
  padding: 32px;
  text-align: center;
  color: var(--muted);
  margin: 0;
}

.ups-modal {
  width: 760px;
}
.sec {
  border-top: 1px solid var(--line);
  padding: 14px 0;
}
.sec:first-of-type {
  border-top: 0;
  padding-top: 2px;
}
.sec-t {
  font-weight: 600;
  margin-bottom: 10px;
}
.sec-h {
  font-weight: 400;
  color: var(--muted);
  font-size: 12px;
  margin-left: 8px;
}

.grid-2 {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
}
@media (max-width: 640px) {
  .grid-2 {
    grid-template-columns: 1fr;
  }
}

.dyn-row {
  display: grid;
  gap: 8px;
  align-items: center;
  margin-bottom: 8px;
}
.server-row {
  grid-template-columns: 2.2fr 0.7fr 1.1fr 34px;
}
.list-head {
  display: grid;
  gap: 8px;
  font-size: 12px;
  color: var(--muted);
  margin-bottom: 6px;
}
.server-head {
  grid-template-columns: 2.2fr 0.7fr 1.1fr 34px;
}

.icon-btn {
  border: 1px solid var(--line);
  background: #fff;
  color: var(--muted);
  border-radius: 8px;
  width: 34px;
  height: 34px;
  cursor: pointer;
  line-height: 1;
}
.icon-btn:hover:not(:disabled) {
  border-color: var(--danger);
  color: var(--danger);
}
.icon-btn:disabled {
  opacity: 0.35;
  cursor: not-allowed;
}

.link-btn {
  background: none;
  border: 0;
  color: var(--primary);
  cursor: pointer;
  padding: 4px 0;
  font-size: 13px;
}
.link-btn:hover {
  text-decoration: underline;
}

.preview {
  background: #0f172a;
  color: #e2e8f0;
  border-radius: 8px;
  padding: 12px 14px;
  font-family: ui-monospace, Menlo, Consolas, monospace;
  font-size: 12.5px;
  line-height: 1.6;
  white-space: pre-wrap;
  word-break: break-all;
  margin: 0;
}

.modal-actions {
  margin-top: 8px;
}
</style>
