<template>
  <div class="sites-page">
    <div class="toolbar">
      <button class="btn" @click="openAdd">新增站点</button>
    </div>

    <div class="card table-card">
      <table v-if="rows.length">
        <thead>
          <tr>
            <th style="width: 52px">#</th>
            <th style="width: 160px">名称</th>
            <th>域名</th>
            <th style="width: 130px">类型</th>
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
            <td>
              <span
                v-for="t in siteTypes(r)"
                :key="t"
                class="tag"
                :class="t === 'static' ? 'info' : 'off'"
                :title="typeHint(r, t)"
              >{{ t === 'static' ? '静态' : '反代' }}</span>
            </td>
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
      <p v-else class="empty">还没有站点。点击右上角「新增站点」开始 —— 反代站需先准备「上游」与证书;静态站只需在「转发规则」里选「静态站点」并填目录,再把页面放到宿主机 ./om_sites/&lt;目录&gt;/ 下。</p>
    </div>

    <div v-if="show" class="modal-mask" @click.self="show = false">
      <div class="modal form-modal">
        <h3>{{ editing ? '编辑站点 · ' + (form.name || '#' + form.id) : '新增站点' }}</h3>

        <!-- 基本信息 -->
        <section class="sec">
          <div class="field" style="margin-bottom: 0">
            <label>站点名称</label>
            <input v-model="form.name" placeholder="如 boyu-官网" />
          </div>
        </section>

        <!-- 域名 -->
        <section class="sec">
          <div class="sec-t">域名<InfoTip html="一行一个,可添加多行。支持通配符 *.example.com(需配合 DNS-01 申请的通配符证书)。" /></div>
          <div class="dyn-row domain-row" v-for="(d, i) in form.domains" :key="'d' + i">
            <input v-model="form.domains[i]" placeholder="example.com" />
            <button class="icon-btn" :disabled="form.domains.length <= 1" title="删除该域名" @click="form.domains.splice(i, 1)">✕</button>
          </div>
          <button class="link-btn" @click="form.domains.push('')">＋ 添加域名</button>
        </section>

        <!-- 监听端口 -->
        <section class="sec">
          <div class="sec-t">监听端口<InfoTip html="勾选 HTTPS 的端口需在下方选择证书;通配符 / HTTPS 建议同时监听 80 用于自动跳转。可用上方快捷按钮一键添加常用端口。" /></div>
          <div class="quick-add">
            <button class="chip" @click="addPreset(80, false)">+ 80 (HTTP)</button>
            <button class="chip" @click="addPreset(443, true)">+ 443 (HTTPS)</button>
            <button class="chip" @click="addPreset(8080, false)">+ 8080</button>
            <button class="chip" @click="addPreset(8443, true)">+ 8443 (HTTPS)</button>
          </div>
          <div class="list-head listener-head"><span>端口</span><span>HTTPS (SSL)</span><span></span></div>
          <div v-for="(l, i) in form.listeners" :key="'l' + i" class="dyn-row listener-row">
            <input type="number" v-model.number="form.listeners[i].port" placeholder="80" min="1" max="65535" />
            <label class="ck">
              <input type="checkbox" v-model="form.listeners[i].ssl" style="width: auto" /> {{ form.listeners[i].ssl ? '已启用' : '不启用' }}
            </label>
            <button class="icon-btn" :disabled="form.listeners.length <= 1" title="删除该端口" @click="form.listeners.splice(i, 1)">✕</button>
          </div>
          <button class="link-btn" @click="form.listeners.push({ port: null, ssl: false })">＋ 添加端口</button>
        </section>

        <!-- 证书 -->
        <section class="sec">
          <div class="field" style="margin-bottom: 0">
            <label>HTTPS 证书</label>
            <select v-model.number="form.cert_id">
              <option :value="0">— 不使用 / 无 —</option>
              <option v-for="o in certOptions" :key="o.value" :value="o.value">{{ o.label }}</option>
            </select>
          </div>
          <p v-if="hasSslListener && !form.cert_id" class="hint-warn">
            存在 HTTPS 监听端口但未选择证书,保存会失败。请先在
            <a @click="go('certs')">证书 / DNS</a>
            申请或上传证书后回来选择。
          </p>
          <p v-else-if="!certOptions.length" class="hint-warn">
            还没有可用证书,可到
            <a @click="go('certs')">证书 / DNS</a>
            页申请。
          </p>
        </section>

        <!-- 请求体上限 -->
        <section class="sec">
          <div class="field" style="margin-bottom: 0">
            <label>请求体上限 (client_max_body_size)<InfoTip html="<b>作用</b>:该站点 Nginx 允许接收的最大请求体。超过此值的请求由 <b>Nginx 在进入 WAF/上游前直接返回 413</b>,是防止大请求体耗尽带宽/连接/磁盘的<b>真正闸门</b>。<br><b>留空</b>:继承全局默认 <code>20m</code>(见 <code>nginx.conf</code>)。<br><b>取值</b>:如 <code>20m</code>、<code>500k</code>、<code>1g</code>、<code>1024</code>(纯数字按字节),<code>0</code> 表示该站点不限(慎用)。<br><b>与 WAF 检查窗口的区别</b>:WAF 只检查 body 的前 <code>1 MiB</code>;这里控制的是「允许多大」,不是「检查多大」。个别上传接口需要更大时,请在下方对应转发规则单独设更高的 <code>体上限</code>。" /></label>
            <input v-model="form.max_body_size" placeholder="留空继承默认 20m,例如 20m / 1g / 0" />
          </div>
        </section>

        <!-- 转发规则 -->
        <section class="sec">
          <div class="sec-t">转发规则<InfoTip html="【反向代理】把站点路径反代到某个上游(后端服务器组);上游路径为转发到后端时重写的路径,默认 /。<br />【静态站点】由引擎直接读取挂载目录下的文件,目录名对应宿主机 <b>./om_sites/&lt;站点目录&gt;/</b>,把 index.html 等页面放进去即可访问;留空则默认用站点域名作为目录名。勾选 SPA 回落后,未命中的路径会回送到 /index.html(Vue/React history 路由需要),不勾选则返回 404。" /></div>
          <div v-if="!upstreamOptions.length && hasProxyLocation" class="hint-warn" style="margin-top: 0; margin-bottom: 10px">
            还没有上游,请先到
            <a @click="go('upstreams')">上游</a>
            页创建后端服务器组。
          </div>
          <div class="list-head loc-head"><span>路径</span><span>类型</span><span>协议</span><span>上游</span><span>上游路径</span><span>体上限</span><span></span></div>
          <div v-for="(loc, i) in form.locations" :key="'loc' + i" class="dyn-row loc-row">
            <input v-model="form.locations[i].path" placeholder="/" />
            <select v-model="form.locations[i].type">
              <option value="proxy">反向代理</option>
              <option value="static">静态站点</option>
            </select>
            <template v-if="form.locations[i].type === 'static'">
              <input v-model="form.locations[i].root" class="span-2" :placeholder="staticDirHint()" />
              <label class="ck">
                <input type="checkbox" v-model="form.locations[i].spa" style="width: auto" /> SPA 回落
              </label>
            </template>
            <template v-else>
              <select v-model="form.locations[i].protocol">
                <option value="http">http</option>
                <option value="https">https</option>
              </select>
              <select v-model.number="form.locations[i].upstream_id">
                <option :value="0">— 选择上游 —</option>
                <option v-for="o in upstreamOptions" :key="o.value" :value="o.value">{{ o.label }}</option>
              </select>
              <input v-model="form.locations[i].upstream_path" placeholder="/ (转发到上游的路径)" />
            </template>
            <input v-model="form.locations[i].body_limit" title="该路径的 client_max_body_size,如 1g;留空继承站点/全局默认" placeholder="默认" />
            <button class="icon-btn" :disabled="form.locations.length <= 1" title="删除该规则" @click="form.locations.splice(i, 1)">✕</button>
          </div>
          <button class="link-btn" @click="addLocation">＋ 添加转发规则</button>
        </section>

        <!-- 开关 -->
        <section class="sec">
          <div class="sec-t">功能开关</div>
          <div class="switch-grid">
            <label class="ck"><input type="checkbox" v-model="form.force_ssl" style="width: auto" /> 强制 HTTPS 跳转 <InfoTip label="?" html="<b>作用</b>:对该站点注入 <code>force_ssl.conf</code>,把访问 <code>http://</code> 的请求以 <code>301</code> 永久重定向到同名 <code>https://</code>。<br><b>前提</b>:站点必须已配置 HTTPS 监听并选择证书,否则跳转后会因无有效证书而无法访问。<br><b>建议</b>:签发证书后开启,并配合下方 HSTS 一起用。" /></label>
            <label class="ck"><input type="checkbox" v-model="form.hsts" style="width: auto" /> HSTS <InfoTip label="?" html="<b>作用</b>:响应头注入 <code>Strict-Transport-Security</code>(有效期见 <code>hsts.conf</code> 的 <code>max-age</code>),告诉浏览器在有效期内<b>只用 HTTPS</b> 访问本站,即便用户手输 http 也直接走 HTTPS,可缓解降级与 SSL 剥离攻击。<br><b>注意</b>:一旦下发较难撤回(浏览器会记住),请确认该域名<b>长期具备有效 HTTPS 证书</b>再开启。" /></label>
            <label class="ck"><input type="checkbox" v-model="form.http2" style="width: auto" /> HTTP/2 <InfoTip label="?" html="<b>作用</b>:在该 server 上开启 <code>http2 on;</code>,启用 HTTP/2 多路复用、头部压缩等特性,提升页面加载与并发性能。<br><b>前提</b>:HTTP/2 需 HTTPS(TLS)才能被浏览器实际使用,请确保已配置证书与 443 等 SSL 监听。<br>关闭则仅以 HTTP/1.1 提供服务。" /></label>
            <label class="ck"><input type="checkbox" v-model="form.cache" style="width: auto" /> 静态缓存 <InfoTip label="?" html="<b>作用</b>:启用响应缓存。<b>反向代理</b>location 走 <code>cache.conf</code>(<code>proxy_cache</code> 缓存回源结果);<b>本地静态</b>站点走 <code>static_cache.conf</code>(下发 <code>Cache-Control</code> 让浏览器/CDN 缓存,因对本地文件 proxy_cache 无意义)。<br><b>取舍</b>:开启可降低回源压力、加快响应;内容更新频繁或有登录态/动态数据时慎用,以免缓存到过期或用户相关内容。" /></label>
            <label class="ck"><input type="checkbox" v-model="form.gzip" style="width: auto" /> Gzip 压缩 <InfoTip label="?" html="<b>作用</b>:控制该站点是否对文本响应(HTML/CSS/JS 等)做 gzip 压缩。默认<b>开启</b>;关闭时在该 server 注入 <code>gzip off;</code>。<br><b>收益</b>:开启显著减小传输体积、加快加载(尤其文本资源);一般保持开启,仅当上游已压缩或 CPU 受限时关闭。" /></label>
            <label class="ck"><input type="checkbox" v-model="form.ipv6" style="width: auto" /> 监听 IPv6 <InfoTip label="?" html="<b>作用</b>:为站点的每个监听端口额外生成 <code>listen [::]:端口</code>,使其同时接受 IPv6 连接(默认仅监听 IPv4)。<br><b>前提</b>:宿主机/容器需具备可用的 IPv6 地址与网络,否则该项不影响 IPv4 访问。" /></label>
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
import InfoTip from '../components/InfoTip.vue'

function blankLocation() {
  return { path: '/', type: 'proxy', protocol: 'http', upstream_id: 0, upstream_path: '/', root: '', spa: false, body_limit: '' }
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
    cert_id: 0,
    locations: [blankLocation()],
    http2: true,
    ipv6: false,
    cache: false,
    gzip: true,
    force_ssl: true,
    hsts: false,
    max_body_size: '',
  }
}

export default {
  components: { InfoTip },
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
  computed: {
    hasSslListener() {
      return this.form.listeners.some((l) => l.ssl && Number(l.port) > 0)
    },
    hasProxyLocation() {
      return this.form.locations.some((l) => l.type !== 'static')
    },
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
    go(name) {
      this.show = false
      this.$router.push({ name })
    },
    parseArr(v) {
      try {
        const a = typeof v === 'string' ? JSON.parse(v) : v
        return Array.isArray(a) ? a : []
      } catch {
        return []
      }
    },
    shortList(arr) {
      if (!arr || !arr.length) return '-'
      const s = arr.join(', ')
      return s.length > 56 ? s.slice(0, 56) + '…' : s
    },
    listenersSummary(v) {
      const arr = this.parseArr(v)
      if (!arr.length) return '-'
      return arr.map((l) => l.port + (l.ssl ? '(SSL)' : '')).join(', ')
    },
    certName(id) {
      const o = this.certOptions.find((x) => x.value === id)
      return o ? o.label : id ? '#' + id : '-'
    },
    // 站点类型由转发规则聚合而来:同一站点可以静态与反代混用。
    siteTypes(r) {
      const types = []
      for (const l of this.parseArr(r.locations)) {
        const t = l.type === 'static' ? 'static' : 'proxy'
        if (!types.includes(t)) types.push(t)
      }
      return types.length ? types : ['proxy']
    },
    typeHint(r, t) {
      const locs = this.parseArr(r.locations).filter((l) => (l.type === 'static' ? 'static' : 'proxy') === t)
      if (t === 'proxy') {
        const ups = locs.map((l) => this.upstreamName(l.upstream_id)).filter(Boolean)
        return '转发到上游:' + (ups.join(', ') || '未选择')
      }
      return '站点目录:./om_sites/' + locs.map((l) => (l.root || '').trim() || '(留空按域名)').join(', ')
    },
    upstreamName(id) {
      const o = this.upstreamOptions.find((x) => x.value === Number(id))
      return o ? o.label : id ? '#' + id : ''
    },
    flashErr(text) {
      this.$emit('flash', { text, type: 'err' })
    },
    addPreset(port, ssl) {
      if (this.form.listeners.some((l) => Number(l.port) === port)) return
      const empty = this.form.listeners.find((l) => !l.port)
      if (empty) {
        empty.port = port
        empty.ssl = ssl
      } else {
        this.form.listeners.push({ port, ssl })
      }
    },
    addLocation() {
      this.form.locations.push(blankLocation())
    },
    // 静态目录留空时由后端回落到首个精确域名,这里把同名提示直接给到输入框。
    staticDirHint() {
      const domain = this.form.domains.map((d) => (d || '').trim()).find((d) => d && !d.startsWith('*.'))
      return domain || '站点目录名(留空默认用域名)'
    },

    openAdd() {
      this.editing = false
      this.form = blankForm()
      this.show = true
    },
    openEdit(r) {
      this.editing = true
      const listeners = this.parseArr(r.listeners).map((l) => ({ port: l.port, ssl: !!l.ssl }))
      const locations = this.parseArr(r.locations).map((l) => ({
        path: l.path || '/',
        type: l.type === 'static' ? 'static' : 'proxy',
        protocol: l.protocol || 'http',
        upstream_id: l.upstream_id || 0,
        upstream_path: l.upstream_path || '/',
        root: l.root || '',
        spa: !!l.spa,
        body_limit: l.body_limit || '',
      }))
      const domains = this.parseArr(r.domains)
      this.form = {
        id: r.id,
        name: r.name || '',
        domains: domains.length ? domains.slice() : [''],
        listeners: listeners.length ? listeners : [{ port: 80, ssl: false }],
        cert_id: r.cert_id || 0,
        locations: locations.length ? locations : [blankLocation()],
        http2: !!r.http2,
        ipv6: !!r.ipv6,
        cache: !!r.cache,
        gzip: !!r.gzip,
        force_ssl: !!r.force_ssl,
        hsts: !!r.hsts,
        max_body_size: r.max_body_size || '',
      }
      this.show = true
    },

    async save() {
      const name = (this.form.name || '').trim()
      if (!name) return this.flashErr('请填写站点名称')

      const domains = Array.from(
        new Set(this.form.domains.map((d) => (d || '').trim().toLowerCase()).filter(Boolean))
      )
      if (!domains.length) return this.flashErr('请至少填写一个域名')
      const dregx = /^(\*\.)?[0-9a-z]([0-9a-z-]{0,61}[0-9a-z])?(\.[0-9a-z]([0-9a-z-]{0,61}[0-9a-z])?)+$/
      for (const d of domains) {
        if (!dregx.test(d)) return this.flashErr('域名格式不正确:' + d)
      }

      const listeners = this.form.listeners
        .map((l) => ({ port: Number(l.port), ssl: !!l.ssl }))
        .filter((l) => l.port > 0 && l.port <= 65535)
      if (!listeners.length) return this.flashErr('请至少配置一个有效监听端口')
      const seen = new Set()
      for (const l of listeners) {
        if (seen.has(l.port)) return this.flashErr('监听端口重复:' + l.port)
        seen.add(l.port)
      }

      const locations = this.form.locations
        .map((l) => {
          const type = l.type === 'static' ? 'static' : 'proxy'
          return {
            path: (l.path || '').trim(),
            type,
            protocol: l.protocol || 'http',
            upstream_id: Number(l.upstream_id) || 0,
            upstream_path: (l.upstream_path || '/').trim() || '/',
            root: (l.root || '').trim().replace(/^\/+|\/+$/g, ''),
            spa: !!l.spa,
            body_limit: (l.body_limit || '').trim(),
          }
        })
        .filter((l) => l.path && (l.type === 'static' || l.upstream_id > 0))
      if (!locations.length) return this.flashErr('请至少配置一条转发规则(反向代理规则需选择上游)')
      const dirRegx = /^[0-9a-zA-Z._-]+(\/[0-9a-zA-Z._-]+)*$/
      const sizeRegx = /^(0|[1-9][0-9]*[kKmMgG]?)$/
      const maxBody = (this.form.max_body_size || '').trim()
      if (maxBody && !sizeRegx.test(maxBody)) {
        return this.flashErr('请求体上限格式不正确(示例 20m / 500k / 1g / 1024 / 0):' + maxBody)
      }
      for (const l of locations) {
        if (!/^\//.test(l.path)) return this.flashErr('转发路径需以 / 开头:' + l.path)
        if (l.body_limit && !sizeRegx.test(l.body_limit)) {
          return this.flashErr('转发规则体上限格式不正确(路径 ' + l.path + '):' + l.body_limit)
        }
        const badSeg = l.root.split('/').some((s) => s === '..' || s === '.')
        if (l.type === 'static' && l.root && (!dirRegx.test(l.root) || badSeg)) {
          return this.flashErr('站点目录只允许字母、数字与 . - _ /,且不能用 .. 越出 om_sites:' + l.root)
        }
      }

      if (listeners.some((l) => l.ssl) && !this.form.cert_id) {
        return this.flashErr('存在 HTTPS 监听端口,请先选择证书')
      }

      const payload = {
        id: this.form.id,
        name,
        domains: JSON.stringify(domains),
        listeners: JSON.stringify(listeners),
        locations: JSON.stringify(
          locations.map((l) => {
            const base = l.type === 'static'
              ? { path: l.path, type: 'static', root: l.root, spa: l.spa }
              : { path: l.path, type: 'proxy', protocol: l.protocol, upstream_id: l.upstream_id, upstream_path: l.upstream_path }
            if (l.body_limit) base.body_limit = l.body_limit
            return base
          })
        ),
        cert_id: this.form.cert_id || 0,
        http2: this.form.http2,
        ipv6: this.form.ipv6,
        cache: this.form.cache,
        gzip: this.form.gzip,
        force_ssl: this.form.force_ssl,
        hsts: this.form.hsts,
        max_body_size: maxBody,
      }

      this.saving = true
      try {
        if (this.editing) await api.setSite(payload)
        else await api.addSite(payload)
        this.show = false
        this.$emit('flash', { text: '已保存并热加载', type: 'ok' })
        await this.load()
      } catch (e) {
        this.$emit('flash', { text: '保存失败:' + e.message, type: 'err' })
      } finally {
        this.saving = false
      }
    },

    async del(r) {
      if (!confirm('确认删除站点「' + r.name + '」?删除后会自动触发热加载与防护规则重新下发。')) return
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
