<template>
  <div class="sites-page">
    <div class="toolbar">
      <div class="muted">站点是域名 / 监听 / 反代规则的唯一来源;新增或修改会自动把防护规则重新下发到已绑定的引擎。</div>
      <button class="btn" @click="openAdd">新增站点</button>
    </div>

    <div class="card table-card">
      <table v-if="rows.length">
        <thead>
          <tr>
            <th style="width: 52px">#</th>
            <th style="width: 160px">名称</th>
            <th>域名</th>
            <th style="width: 150px">监听</th>
            <th style="width: 120px">证书</th>
            <th style="width: 210px">开关</th>
            <th style="width: 132px">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="r in rows" :key="r.id">
            <td class="muted">{{ r.id }}</td>
            <td><b>{{ r.name }}</b></td>
            <td class="muted">{{ shortList(parseArr(r.domains)) }}</td>
            <td class="muted">{{ listenersSummary(r.listeners) }}</td>
            <td class="muted">{{ certName(r.cert_id) }}</td>
            <td>
              <span v-if="r.force_ssl" class="tag ok">强制HTTPS</span>
              <span v-if="r.hsts" class="tag ok">HSTS</span>
              <span v-if="r.http2" class="tag ok">HTTP/2</span>
              <span v-if="r.cache" class="tag ok">缓存</span>
              <span v-if="r.gzip" class="tag ok">Gzip</span>
              <span v-if="r.ipv6" class="tag ok">IPv6</span>
            </td>
            <td>
              <button class="btn ghost sm" @click="openEdit(r)">编辑</button>
              <button class="btn danger sm" @click="del(r)">删除</button>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">还没有站点。点击右上角「新增站点」创建第一个站点。</p>
    </div>

    <div v-if="show" class="modal-mask" @click.self="show = false">
      <div class="modal site-modal">
        <h3>{{ editing ? '编辑站点 · ' + (form.name || '#' + form.id) : '新增站点' }}</h3>

        <!-- 基本信息 -->
        <section class="sec">
          <div class="sec-t">基本信息</div>
          <div class="field">
            <label>站点名称</label>
            <input v-model="form.name" placeholder="如 boyu 官网" />
          </div>
        </section>

        <!-- 域名 -->
        <section class="sec">
          <div class="sec-t">域名<span class="sec-h">一行填一个,支持通配符 *.example.com</span></div>
          <div v-for="(d, i) in form.domains" :key="'d' + i" class="dyn-row domain-row">
            <input v-model="form.domains[i]" placeholder="example.com" @keyup.enter="onDomainEnter(i)" />
            <button class="icon-btn" :disabled="form.domains.length <= 1" title="删除该域名" @click="removeDomain(i)">✕</button>
          </div>
          <button class="link-btn" @click="addDomain">＋ 添加域名</button>
        </section>

        <!-- 监听端口 -->
        <section class="sec">
          <div class="sec-t">监听端口<span class="sec-h">HTTPS 端口需勾选 SSL 并选择证书</span></div>
          <div class="quick-add">
            <button class="chip" @click="addPreset(80, false)">＋ HTTP :80</button>
            <button class="chip" @click="addPreset(443, true)">＋ HTTPS :443</button>
          </div>
          <div class="list-head listener-head"><span>端口</span><span>SSL</span><span></span></div>
          <div v-for="(l, i) in form.listeners" :key="'l' + i" class="dyn-row listener-row">
            <input type="number" v-model.number="form.listeners[i].port" placeholder="8080" min="1" max="65535" />
            <label class="ck"><input type="checkbox" v-model="form.listeners[i].ssl" style="width: auto" /> 启用</label>
            <button class="icon-btn" :disabled="form.listeners.length <= 1" title="删除该端口" @click="removeListener(i)">✕</button>
          </div>
          <button class="link-btn" @click="addListener">＋ 添加端口</button>
        </section>

        <!-- 转发规则 -->
        <section class="sec">
          <div class="sec-t">转发规则<span class="sec-h">把某个路径反向代理到已存在的上游</span></div>
          <div class="list-head loc-head"><span>路径 path</span><span>协议</span><span>上游 upstream</span><span>上游路径</span><span></span></div>
          <div v-for="(loc, i) in form.locations" :key="'loc' + i" class="dyn-row loc-row">
            <input v-model="form.locations[i].path" placeholder="/" />
            <select v-model="form.locations[i].protocol">
              <option value="http">http</option>
              <option value="https">https</option>
            </select>
            <select v-model="form.locations[i].upstream_id">
              <option :value="undefined" disabled>— 选择上游 —</option>
              <option v-for="o in upstreamOptions" :key="o.value" :value="o.value">{{ o.label }}</option>
            </select>
            <input v-model="form.locations[i].upstream_path" placeholder="/" />
            <button class="icon-btn" :disabled="form.locations.length <= 1" title="删除该规则" @click="removeLocation(i)">✕</button>
          </div>
          <button class="link-btn" @click="addLocation">＋ 添加转发规则</button>
          <p v-if="!upstreamOptions.length" class="hint-warn">还没有上游,无法选择。请先到 <a @click="go('upstreams')">上游管理</a> 新建上游后回来选择。</p>
        </section>

        <!-- 证书 -->
        <section class="sec">
          <div class="sec-t">SSL 证书</div>
          <div class="field">
            <label>证书</label>
            <select v-model="form.cert_id">
              <option :value="0">— 不启用 / 无 —</option>
              <option v-for="o in certOptions" :key="o.value" :value="o.value">{{ o.label }}</option>
            </select>
            <p v-if="!certOptions.length" class="hint-warn">还没有可用证书。请先到 <a @click="go('certs')">证书 / DNS</a> 申请或上传证书。</p>
          </div>
        </section>

        <!-- 功能开关 -->
        <section class="sec">
          <div class="sec-t">功能开关</div>
          <div class="switch-grid">
            <label class="ck"><input type="checkbox" v-model="form.force_ssl" style="width: auto" /> 强制 HTTPS</label>
            <label class="ck"><input type="checkbox" v-model="form.hsts" style="width: auto" /> HSTS</label>
            <label class="ck"><input type="checkbox" v-model="form.http2" style="width: auto" /> HTTP/2</label>
            <label class="ck"><input type="checkbox" v-model="form.ipv6" style="width: auto" /> 监听 IPv6</label>
            <label class="ck"><input type="checkbox" v-model="form.cache" style="width: auto" /> 静态缓存</label>
            <label class="ck"><input type="checkbox" v-model="form.gzip" style="width: auto" /> Gzip 压缩</label>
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
import { api } from '../api'

// 兼容后端返回的 JSON 字符串或已解析数组
function safeArr(v) {
  if (Array.isArray(v)) return v
  if (typeof v === 'string' && v.trim()) {
    try {
      const p = JSON.parse(v)
      return Array.isArray(p) ? p : []
    } catch {
      return []
    }
  }
  return []
}

function blankForm() {
  return {
    id: 0,
    name: '',
    domains: [''],
    listeners: [
      { port: 80, ssl: false },
      { port: 443, ssl: true },
    ],
    locations: [{ path: '/', protocol: 'http', upstream_id: undefined, upstream_path: '/' }],
    cert_id: 0,
    force_ssl: true,
    hsts: false,
    http2: false,
    ipv6: false,
    cache: false,
    gzip: false,
  }
}

export default {
  emits: ['flash'],
  data() {
    return {
      rows: [],
      certOptions: [],
      upstreamOptions: [],
      show: false,
      editing: false,
      saving: false,
      form: blankForm(),
    }
  },
  async mounted() {
    await this.load()
  },
  methods: {
    async load() {
      try {
        const r = await api.getSites()
        this.rows = (r && r.sites) || []
        this.certOptions = (r && r.cert_options) || []
        this.upstreamOptions = (r && r.upstream_options) || []
      } catch (e) {
        this.$emit('flash', { text: '加载失败:' + e.message, type: 'err' })
      }
    },

    // ---- 展示辅助 ----
    parseArr(v) {
      return safeArr(v)
    },
    shortList(arr) {
      const s = (arr || []).join(', ')
      if (!s) return '-'
      return s.length > 48 ? s.slice(0, 48) + '…' : s
    },
    listenersSummary(v) {
      const ls = safeArr(v)
      if (!ls.length) return '-'
      return ls.map((l) => l.port + (l.ssl ? ' (SSL)' : '')).join(', ')
    },
    certName(id) {
      id = Number(id) || 0
      if (!id) return '无'
      const o = this.certOptions.find((c) => Number(c.value) === id)
      return o ? o.label : '#' + id
    },
    flashErr(text) {
      this.$emit('flash', { text, type: 'err' })
    },
    go(name) {
      this.show = false
      this.$router.push({ name })
    },

    // ---- 域名 ----
    addDomain() {
      this.form.domains.push('')
    },
    onDomainEnter(i) {
      if (i === this.form.domains.length - 1 && (this.form.domains[i] || '').trim()) {
        this.form.domains.push('')
      }
    },
    removeDomain(i) {
      if (this.form.domains.length > 1) this.form.domains.splice(i, 1)
    },

    // ---- 监听端口 ----
    addPreset(port, ssl) {
      if (!this.form.listeners.some((l) => Number(l.port) === port)) {
        this.form.listeners.push({ port, ssl })
      }
    },
    addListener() {
      this.form.listeners.push({ port: null, ssl: false })
    },
    removeListener(i) {
      if (this.form.listeners.length > 1) this.form.listeners.splice(i, 1)
    },

    // ---- 转发规则 ----
    addLocation() {
      this.form.locations.push({ path: '/', protocol: 'http', upstream_id: undefined, upstream_path: '/' })
    },
    removeLocation(i) {
      if (this.form.locations.length > 1) this.form.locations.splice(i, 1)
    },

    // ---- 打开表单 ----
    openAdd() {
      this.editing = false
      this.form = blankForm()
      this.show = true
    },
    openEdit(r) {
      this.editing = true
      const domains = safeArr(r.domains)
      const listeners = safeArr(r.listeners).map((l) => ({ port: Number(l.port), ssl: !!l.ssl }))
      const locations = safeArr(r.locations).map((l) => ({
        path: l.path || '/',
        protocol: l.protocol || 'http',
        upstream_id: Number(l.upstream_id) || undefined,
        upstream_path: l.upstream_path || '/',
      }))
      this.form = {
        id: r.id,
        name: r.name || '',
        domains: domains.length ? domains.slice() : [''],
        listeners: listeners.length ? listeners : [{ port: 80, ssl: false }],
        locations: locations.length ? locations : [{ path: '/', protocol: 'http', upstream_id: undefined, upstream_path: '/' }],
        cert_id: Number(r.cert_id) || 0,
        force_ssl: !!r.force_ssl,
        hsts: !!r.hsts,
        http2: !!r.http2,
        ipv6: !!r.ipv6,
        cache: !!r.cache,
        gzip: !!r.gzip,
      }
      this.show = true
    },

    // ---- 保存:把结构化输入组装成后端需要的 JSON ----
    async save() {
      const name = (this.form.name || '').trim()
      if (!name) return this.flashErr('请填写站点名称')

      const domains = [...new Set(this.form.domains.map((d) => (d || '').trim()).filter(Boolean))]
      if (!domains.length) return this.flashErr('至少填写一个域名')

      const seen = new Set()
      const listeners = []
      for (const l of this.form.listeners) {
        const port = Number(l.port)
        if (!port || port < 1 || port > 65535) return this.flashErr('监听端口无效:' + l.port)
        if (seen.has(port)) continue
        seen.add(port)
        listeners.push({ port, ssl: !!l.ssl })
      }
      if (!listeners.length) return this.flashErr('至少添加一个监听端口')

      const certId = Number(this.form.cert_id) || 0
      if (listeners.some((l) => l.ssl) && !certId) {
        return this.flashErr('存在启用 SSL 的监听端口,请先选择证书')
      }

      const locations = []
      for (const loc of this.form.locations) {
        const path = (loc.path || '').trim()
        if (!path) return this.flashErr('转发规则的路径不能为空')
        const uid = Number(loc.upstream_id) || 0
        if (!uid) return this.flashErr('请为每条转发规则选择上游(upstream)')
        locations.push({
          path,
          protocol: loc.protocol || 'http',
          upstream_id: uid,
          upstream_path: (loc.upstream_path || '').trim() || '/',
        })
      }
      if (!locations.length) return this.flashErr('至少添加一条转发规则')

      const payload = {
        name,
        domains: JSON.stringify(domains),
        listeners: JSON.stringify(listeners),
        locations: JSON.stringify(locations),
        cert_id: certId,
        force_ssl: !!this.form.force_ssl,
        hsts: !!this.form.hsts,
        http2: !!this.form.http2,
        ipv6: !!this.form.ipv6,
        cache: !!this.form.cache,
        gzip: !!this.form.gzip,
      }
      if (this.editing) payload.id = this.form.id

      this.saving = true
      try {
        if (this.editing) await api.setSite(payload)
        else await api.addSite(payload)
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
      if (!confirm('确认删除站点「' + r.name + '」?删除后会自动触发防护规则重新下发。')) return
      try {
        await api.delSites([r.id])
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

.site-modal {
  width: 800px;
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

.dyn-row {
  display: grid;
  gap: 8px;
  align-items: center;
  margin-bottom: 8px;
}
.domain-row {
  grid-template-columns: 1fr 34px;
}
.listener-row {
  grid-template-columns: 1fr 110px 34px;
}
.loc-row {
  grid-template-columns: 1.1fr 0.75fr 1.3fr 1fr 34px;
}

.list-head {
  display: grid;
  gap: 8px;
  font-size: 12px;
  color: var(--muted);
  margin-bottom: 6px;
}
.listener-head {
  grid-template-columns: 1fr 110px 34px;
}
.loc-head {
  grid-template-columns: 1.1fr 0.75fr 1.3fr 1fr 34px;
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

.quick-add {
  display: flex;
  gap: 8px;
  margin-bottom: 12px;
}
.chip {
  border: 1px dashed var(--line);
  background: #f8fafc;
  border-radius: 999px;
  padding: 5px 12px;
  cursor: pointer;
  font-size: 12px;
  color: var(--text);
}
.chip:hover {
  border-color: var(--primary);
  color: var(--primary);
}

.switch-grid {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 10px 16px;
}
.ck {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  color: var(--text);
}

.hint-warn {
  color: var(--warn);
  font-size: 12px;
  margin: 8px 0 0;
}
.hint-warn a {
  cursor: pointer;
  text-decoration: underline;
}

.modal-actions {
  margin-top: 8px;
}

@media (max-width: 640px) {
  .switch-grid {
    grid-template-columns: repeat(2, 1fr);
  }
}
</style>
