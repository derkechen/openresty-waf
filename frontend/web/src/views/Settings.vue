<template>
  <div class="settings-page">
    <div class="toolbar">
      <button class="btn" :disabled="saving" @click="save">{{ saving ? '保存中…' : '保存全部' }}</button>
    </div>

    <div class="card">
      <section v-for="g in groups" :key="g.title" class="sec">
        <div class="sec-t">{{ g.title }}</div>
        <div class="conf-grid">
          <div v-for="k in g.items" :key="k.key" class="field">
            <label>{{ k.label }}</label>
            <textarea v-model="form[k.key]" spellcheck="false" :placeholder="k.placeholder || ''"></textarea>
          </div>
        </div>
      </section>

      <div class="row modal-actions">
        <div class="spacer"></div>
        <button class="btn" :disabled="saving" @click="save">{{ saving ? '保存中…' : '保存全部' }}</button>
      </div>
    </div>

    <!-- 人机验证(Anubis)。与上面的 conf 文本编辑器刻意分开:
         这里全是结构化字段,不暴露 YAML / upstream 原文 —— 让用户手改那些东西
         只会把 nginx -t 搞挂,而值又与策略/设置表单重复,正是“两处不一致”的历史缺陷。 -->
    <div class="card anubis-card">
      <section class="sec">
        <div class="sec-t">人机验证(Anubis)<InfoTip :html="anubisHint" label="怎么运作" /></div>
        <div class="conf-grid">
          <div class="field">
            <label>启用引擎</label>
            <label class="ck"><input type="checkbox" v-model="anubis.enabled" style="width:auto" /> {{ anubis.enabled ? '已启用' : '未启用' }}</label>
          </div>
          <div class="field">
            <label>运行形态 <InfoTip :html="hintManaged" label="?" /></label>
            <select v-model="anubis.managed">
              <option value="managed">托管(由 OM 启动并保活)</option>
              <option value="external">外部实例(OM 只填 upstream,不管进程)</option>
              <option value="disabled">停用</option>
            </select>
          </div>
          <div class="field">
            <label>监听地址 <InfoTip :html="hintBind" label="?" /></label>
            <input v-model="anubis.bind" placeholder="127.0.0.1:8923" />
          </div>
          <div class="field">
            <label>metrics 监听地址 <InfoTip :html="hintMetricsBind" label="?" /></label>
            <input v-model="anubis.metrics_bind" placeholder="127.0.0.1:9091" />
          </div>
          <div class="field">
            <label>默认挑战难度(1-12) <InfoTip :html="hintDifficulty" label="?" /></label>
            <input type="number" min="1" max="12" v-model.number="anubis.default_difficulty" />
          </div>
          <div class="field">
            <label>默认挑战算法 <InfoTip :html="hintAlgorithm" label="?" /></label>
            <select v-model="anubis.default_algorithm">
              <option v-for="a in algorithms" :key="a" :value="a">{{ a }}</option>
            </select>
          </div>
          <div class="field">
            <label>策略预置 <InfoTip :html="hintPreset" label="?" /></label>
            <select v-model="anubis.policy_preset">
              <option value="minimal">minimal(只按站点限定下发挑战)</option>
              <option value="default">default(导入官方 bot 规则)</option>
            </select>
          </div>
          <div class="field">
            <label>pass Cookie 有效期 <InfoTip :html="hintCookieExp" label="?" /></label>
            <input v-model="anubis.cookie_expiration" placeholder="168h" />
          </div>
          <div class="field">
            <label>Cookie SameSite <InfoTip :html="hintSameSite" label="?" /></label>
            <select v-model="anubis.cookie_same_site">
              <option v-for="s in sameSites" :key="s" :value="s">{{ s }}</option>
            </select>
          </div>
          <div class="field">
            <label>Cookie 属性 <InfoTip :html="hintCookieFlags" label="?" /></label>
            <div class="row">
              <label class="ck"><input type="checkbox" v-model="anubis.cookie_secure" style="width:auto" /> Secure</label>
              <label class="ck"><input type="checkbox" v-model="anubis.cookie_http_only" style="width:auto" /> HttpOnly</label>
            </div>
          </div>
          <div class="field">
            <label>HTTPS 前提 <InfoTip :html="hintRequireHttps" label="?" /></label>
            <label class="ck"><input type="checkbox" v-model="anubis.require_https" style="width:auto" /> 非 HTTPS 不下发挑战</label>
          </div>
          <div class="field">
            <label>fail-open <InfoTip :html="hintFailOpen" label="?" /></label>
            <label class="ck"><input type="checkbox" v-model="anubis.fail_open" style="width:auto" /> 引擎不可达时放行</label>
          </div>
          <div class="field">
            <label>引擎日志级别</label>
            <select v-model="anubis.log_level">
              <option v-for="l in logLevels" :key="l" :value="l">{{ l }}</option>
            </select>
          </div>
          <div class="field">
            <label>可执行文件路径 <InfoTip :html="hintBinary" label="?" /></label>
            <input v-model="anubis.binary" placeholder="/opt/om/bin/anubis" />
          </div>
        </div>
      </section>

      <section class="sec">
        <div class="sec-t">挑战页定制<InfoTip :html="pageHint" label="生效时机" /></div>
        <div class="conf-grid">
          <div class="field">
            <label>改写层 <InfoTip :html="hintPageRewrite" label="?" /></label>
            <select v-model="anubis.page_rewrite">
              <option value="native">native(官方页上叠加自己的标题/样式/文案)</option>
              <option value="custom">custom(整页模板接管)</option>
              <option value="off">off(不接管,用官方原页)</option>
            </select>
          </div>
          <div class="field">
            <label>内容真相源 <InfoTip :html="hintPageSync" label="?" /></label>
            <select v-model="anubis.page_sync">
              <option value="db">db(后台是唯一编辑入口,总是覆盖磁盘)</option>
              <option value="disk">disk(磁盘为准,后台只播种不覆盖)</option>
            </select>
          </div>
          <div class="field">
            <label>页面缓存 TTL(秒) <InfoTip :html="hintPageTtl" label="?" /></label>
            <input type="number" min="0" max="60" v-model.number="anubis.page_cache_ttl" />
          </div>
          <div class="field">
            <label>磁盘位置</label>
            <input :value="pageDir" readonly />
          </div>
        </div>
        <div class="row">
          <router-link class="btn ghost sm" to="/waf/challenge-page">编辑挑战页</router-link>
        </div>
      </section>

      <section class="sec">
        <div class="sec-t">运行状态</div>
        <div class="status-grid">
          <div><span class="muted">已安装</span> {{ stTag(anubisStatus.installed) }}</div>
          <div><span class="muted">状态</span>
            <span class="tag" :class="stateClass">{{ stateLabel }}</span>
          </div>
          <div><span class="muted">PID</span> {{ anubisStatus.pid || '—' }}</div>
          <div><span class="muted">版本</span> {{ anubisStatus.version || '—' }}</div>
          <div><span class="muted">监听</span> {{ anubisStatus.bind || '—' }}</div>
          <div><span class="muted">受保护站点</span> {{ anubisStatus.protected_hosts || 0 }}</div>
        </div>
        <div v-if="anubisStatus.last_error" class="msg err">最近错误:{{ anubisStatus.last_error }}</div>
        <div class="row">
          <button class="btn ghost sm" :disabled="acting" @click="restart">强制重启引擎</button>
          <button class="btn danger sm" :disabled="acting" @click="resetKey">重置签名密钥</button>
          <InfoTip :html="hintKeyReset" label="重置后果" />
          <div class="spacer"></div>
          <button class="btn ghost sm" @click="showLog = !showLog">{{ showLog ? '收起引擎日志' : '展开引擎日志' }}</button>
        </div>
        <pre v-if="showLog" class="log-tail">{{ anubisStatus.log_tail || '(暂无输出)' }}</pre>
      </section>

      <div class="row modal-actions">
        <div class="spacer"></div>
        <button class="btn" :disabled="savingAnubis" @click="saveAnubis">{{ savingAnubis ? '保存中…' : '保存人机验证设置' }}</button>
      </div>
    </div>
  </div>
</template>

<script>
import { api } from '../api'
import InfoTip from '../components/InfoTip.vue'

// 与后端白名单完全一致(pkg/waf/anubis_render.go 的 challengeAlgorithmWhitelist)。
// 多一个少一个都会造成“前端能选但后端静默回落 fast”,因此两边必须同改。
const ALGORITHMS = ['fast', 'slow', 'sha256', 'hashx', 'argon2id', 'metarefresh', 'preact']
const SAME_SITES = ['None', 'Lax', 'Strict', 'Default']
const LOG_LEVELS = ['DEBUG', 'INFO', 'WARN', 'ERROR']

// anubisDefaults 是后端读不到行时的同构默认值(与 db.AnubisConfig.applyDefaults 对齐)。
function anubisDefaults() {
  return {
    enabled: false,
    managed: 'managed',
    binary: '/opt/om/bin/anubis',
    bind: '127.0.0.1:8923',
    metrics_bind: '127.0.0.1:9091',
    policy_preset: 'minimal',
    default_difficulty: 4,
    default_algorithm: 'fast',
    cookie_expiration: '168h',
    cookie_secure: true,
    cookie_same_site: 'None',
    cookie_http_only: false,
    require_https: true,
    fail_open: true,
    log_level: 'INFO',
    key_path: '',
    page_rewrite: 'native',
    page_sync: 'db',
    page_cache_ttl: 1,
  }
}

export default {
  components: { InfoTip },
  data() {
    return {
      saving: false,
      form: {},
      savingAnubis: false,
      acting: false,
      showLog: false,
      algorithms: ALGORITHMS,
      sameSites: SAME_SITES,
      logLevels: LOG_LEVELS,
      anubis: anubisDefaults(),
      anubisStatus: {},
      pageDir: '',
      groups: [
        {
          title: '基础',
          items: [
            { key: 'resolver', label: 'resolver.conf', placeholder: 'resolver 8.8.8.8 valid=30s;' },
            { key: 'real_ip', label: 'real_ip.conf', placeholder: 'set_real_ip_from ...; real_ip_header ...;' },
            { key: 'log', label: 'log.conf' },
          ],
        },
        {
          title: 'SSL 与强制跳转',
          items: [
            { key: 'ssl', label: 'ssl.conf' },
            { key: 'hsts', label: 'hsts.conf' },
            { key: 'force_ssl', label: 'force_ssl.conf' },
          ],
        },
        {
          title: '压缩与缓存',
          items: [
            { key: 'gzip', label: 'gzip.conf' },
            { key: 'cache', label: 'cache.conf' },
          ],
        },
        {
          title: '代理与转发',
          items: [
            { key: 'proxy', label: 'proxy.conf' },
            { key: 'proxy_ip', label: 'proxy_ip.conf' },
            { key: 'websocket', label: 'websocket.conf' },
          ],
        },
        {
          title: '其他',
          items: [{ key: 'error_page', label: 'error_page.conf' }],
        },
      ],
    }
  },
  async mounted() {
    try {
      this.form = (await api.getOmConfig()) || {}
    } catch (e) {
      this.$emit('flash', { text: '加载配置失败:' + e.message, type: 'err' })
    }
    await this.loadAnubis()
  },
  computed: {
    stateLabel() {
      const m = { running: '运行中', error: '异常', external: '外部实例', off: '未运行' }
      return m[this.anubisStatus.state] || '未运行'
    },
    stateClass() {
      const s = this.anubisStatus.state
      if (s === 'running') return 'ok'
      if (s === 'error') return 'err'
      return 'off'
    },
    anubisHint() {
      return (
        '<b>怎么运作</b>:引擎以 subrequest 认证模式跑在回环地址上,由 OpenResty 的 Lua 层在访问阶段调用它做 PoW 挑战。<br>' +
        '<b>分层原则</b>:只有<b>进程级</b>参数(Cookie 属性、密钥、监听地址、fail-open)在本页;' +
        '能<b>按站点</b>生效的参数(启停、难度、算法、豁免)在「防护策略 → 人机验证」。两处不重复,不会出现“改了不生效”。<br>' +
        '<b>保存后果</b>:本页保存会重渲染策略与站点规则、热加载 OpenResty,并按指纹<b>重启引擎</b>。' +
        '因签名密钥已持久化,<b>已通过的浏览器不会失效</b>,但正在进行、尚未解完的挑战会失败,客户端重试即可。<br>' +
        '<b>上线路径</b>:本页启用 → 单个站点先开<b>观察</b>跑 24h → 看「安全态势」的 human 维度确认误伤面 → 再切强制并逐站点推广。<br>' +
        '<b>挑战入口是个例外</b>:<code>/.om-challenge/</code> 为了不让挑战页自己再触发一次人机验证(死循环),刻意不过 WAF 规则 —— 代价是 CC、IP 黑名单、地域、URL 特征规则都不覆盖这个入口。作为补位,它自带<b>按源 IP 30 次/10 秒</b>的独立计数,超限回 <code>429 + Retry-After</code>,窗口过后自动恢复(是“稍后再试”,不是封禁)。事件以 <code>rule=challenge-rl</code> 落进同一份 <code>waf_events.log</code>。'
      )
    },
    pageHint() {
      return (
        '<b>挑战页的修改不需要重启也不需要 reload</b>,保存后约 <b>1 秒</b>内全面生效(上界 = 下面的 TTL)。' +
        '实现路径是:SQLite → 同步器写磁盘 HTML → Lua 按 TTL 读盘改写。<br>' +
        '<b>分级回滚</b>:切 <code>off</code> 后挑战入口回到官方页,不涉引擎重启。<br>' +
        '<b>持久化</b>:页面存在 om_data 卷的 pages/ 里,容器重建不丢;误删后一分钟内 cron 会自动从数据库还原。'
      )
    },
    hintManaged() {
      return (
        '<b>托管</b>:OM 把引擎作为子进程启动并保活(二进制已烘焙进镜像)。崩溃会自愈,连续失败按 1m→5m→10m 退避。<br>' +
        '<b>外部实例</b>:你自己在别处跑引擎,OM 只把上方监听地址写进 nginx upstream,<b>不启动也不重启</b>任何进程。<br>' +
        '<b>停用</b>:upstream 标为 down(保留名字以保证 nginx -t 通过),进程停止。'
      )
    },
    hintBind() {
      return (
        '引擎监听地址,必须只监听回环或内网。<b>后台会拒纳 0.0.0.0 / ::</b> —— 引擎自带 / 挑战页与静态资源,' +
        '一旦暴露到公网,本方案的全部安全假设(check 端点只由 nginx 内部子请求访问、X-Real-IP 由 nginx 强制覆写)就失效了。<br>' +
        'host 网络下该地址不对外暴露,<b>无需新增端口</b>。改这里会同时重渲染 anubis.conf,两边始终一致。'
      )
    },
    hintMetricsBind() {
      return '引擎自带的 metrics 监听地址。默认 9091 是为了避开 OM 自身面板;仅回环可达,v1 不会把它接入任何仪表盘。留空则不启 metrics。'
    },
    hintDifficulty() {
      return '站点挑战里没单独填时用的默认值。SHA-256 前导零个数:+1 则客户端计算量约 ×16,服务端校验成本基本不变。建议 3~5;&gt;6 会明显拖慢低端设备。'
    },
    hintAlgorithm() {
      return '全局默认算法。<code>fast</code> 兼容最好且校验极快;<code>hashx</code> / <code>argon2id</code> 抗 GPU 更强但校验更吃 CPU(非 amd64/arm64 慎用);<code>metarefresh</code> 是无 JS 环境的降级。'
    },
    hintPreset() {
      return (
        '<b>minimal</b>:只产出按站点域名限定的 CHALLENGE 规则与一条兜底 ALLOW,行为完全可预测。<br>' +
        '<b>default</b>:额外导入 Anubis 官方 bot 规则(搜索引擎 ALLOW、已知恶意 bot DENY)。它排在站点规则之前。<br>' +
        '<b>注意</b>:官方规则<b>不按 host 限定</b>,会对所有到达引擎的请求生效。因为只有启用人机验证的站点才会调 check,影响面可控,但 SEO 依赖重的站点建议选 default。'
      )
    },
    hintCookieExp() {
      return 'Go duration 格式,<code>168h</code> = 7 天。它是“解完一次挑战能众多久”——越短越安全,越长回访体验越好。必须是正数且能被后端解析,否则保存会被拒绝。'
    },
    hintSameSite() {
      return '默认 <code>None</code>:挑战页与业务同源,但跨域嵌入场景下 None 最不容易丢 Cookie。若站点不需要跨域,<code>Lax</code> 更保守。'
    },
    hintCookieFlags() {
      return (
        '<b>Secure</b>:浏览器只在 HTTPS 下发回该 Cookie。保持开启 + 下方“要求 HTTPS”同时开启,是避免<b>无限挑战循环</b>的标准组合。<br>' +
        '<b>HttpOnly</b>:挑战页 JS 需要读状态,<b>默认关闭</b>;除非你确定自己不用 native/custom 改写。'
      )
    },
    hintRequireHttps() {
      return (
        '<b>建议保持开启</b>。引擎下发 pass Cookie 时无条件带 Secure 标志,若站点只听 HTTP,浏览器会丢弃该 Cookie → 解完挑战仍被判定为“无 Cookie 能力” → <b>无限挑战循环</b>。<br>' +
        '开启后,非 HTTPS 请求会在 Lua 层直接短路放行(记一条 skip_insecure_scheme 事件),不会下发挑战。'
      )
    },
    hintFailOpen() {
      return (
        '<b>开启(默认)</b>:引擎不可达/超时/5xx 时直接放行业财,并在 waf_events.log 记 <code>anubis_unavailable:&lt;site&gt;</code> 一条。防止“一个辅助防护能力把整站打挂”。<br>' +
        '<b>关闭</b>:不可达即阻断。仅适合“宁可短暂不可用也不能放过 bot”的站点。'
      )
    },
    hintBinary() {
      return '镜像内烘焙的单二进制路径,无外部依赖。文件不存在时状态页会显示“未安装”,且不会启动进程(不会报错,也不影响其它功能)。'
    },
    hintPageRewrite() {
      return (
        '<b>off</b>:不接管页面,挑战入口直接指向引擎官方页(最保守的回滚位)。此时 pages/ 不会产出任何文件。<br>' +
        '<b>native</b>(推荐):在官方页上<b>只插入、不删除</b>标题/样式/文案 —— 挑战数据必须原样留在 <code>&lt;head&gt;</code>,否则 PoW 永远解不完。<br>' +
        '<b>custom</b>:整页模板接管,自由度最高但依赖“挑战数据内联在 head”这一实现细节,引擎升级需重跑回归。'
      )
    },
    hintPageSync() {
      return (
        '<b>db</b>(默认):后台是唯一真相,保存总是覆盖磁盘。<br>' +
        '<b>disk</b>:磁盘文件为准,后台保存<b>不会覆盖已存在的 HTML</b>(只在文件缺失时播种),你可以直接把 om_data 卷挂出来用编辑器改。<br>' +
        '误切到 disk 后发现“后台保存不生效”,改回 db 就会立即重盖。'
      )
    },
    hintPageTtl() {
      return (
        '每个 OpenResty worker 独立缓存页体的秒数。默认 1 —— “实时”与“每请求读盘”的折中(页体只几 KB)。<br>' +
        '<b>0</b> = 每请求读盘,仅供排障,不建议长期运行。<b>上限 60</b>。注意“实时”是指 ≤ 这个值,不是零延迟。'
      )
    },
    hintKeyReset() {
      return '<b>危</b>:重新生成签名密钥会让<b>所有已发放的 pass 立即失效</b>,在线客户端全部需要重新解一次挑战。仅在密钥泄露或需要强制全员重解时使用。'
    },
  },
  methods: {
    stTag(v) {
      return v ? '是' : '否'
    },
    async loadAnubis() {
      try {
        const r = await api.getAnubisConfig()
        this.anubis = Object.assign(anubisDefaults(), r && r.config ? r.config : {})
      } catch (e) {
        this.$emit('flash', { text: '加载人机验证配置失败:' + e.message, type: 'err' })
      }
      this.loadAnubisStatus()
    },
    async loadAnubisStatus() {
      try {
        const r = await api.getAnubisStatus()
        this.anubisStatus = (r && r.status) || {}
        this.pageDir = (r && r.page_dir) || ''
      } catch (e) {
        this.$emit('flash', { text: '读取引擎状态失败:' + e.message, type: 'err' })
      }
    },
    async saveAnubis() {
      this.savingAnubis = true
      try {
        const r = await api.setAnubisConfig(this.anubis)
        if (r && r.error) throw new Error(r.error)
        this.$emit('flash', { text: '已保存,正在重新下发并拉起引擎…', type: 'ok' })
        // 重启是异步的,给同步器一点时间再拉一次状态。
        setTimeout(this.loadAnubisStatus, 2500)
      } catch (e) {
        this.$emit('flash', { text: '保存失败:' + e.message, type: 'err' })
      } finally {
        this.savingAnubis = false
      }
    },
    async restart() {
      this.acting = true
      try {
        const r = await api.restartAnubis()
        if (r && r.error) throw new Error(r.error)
        this.anubisStatus = (r && r.status) || this.anubisStatus
        this.$emit('flash', { text: '已按当前配置重新拉起引擎', type: 'ok' })
      } catch (e) {
        this.$emit('flash', { text: '重启失败:' + e.message, type: 'err' })
      } finally {
        this.acting = false
      }
    },
    async resetKey() {
      if (!confirm('重置签名密钥会使所有已通过的浏览器重新挑一次挑战(在线客户端全部重解)。确认继续?')) return
      this.acting = true
      try {
        const r = await api.resetAnubisKey()
        if (r && r.error) throw new Error(r.error)
        this.anubisStatus = (r && r.status) || this.anubisStatus
        this.$emit('flash', { text: '密钥已重置,所有旧 pass 失效', type: 'ok' })
      } catch (e) {
        this.$emit('flash', { text: '重置失败:' + e.message, type: 'err' })
      } finally {
        this.acting = false
      }
    },
    async save() {
      this.saving = true
      try {
        const r = await api.setOmConfig(this.form)
        if (r && r.error) throw new Error(r.error)
        this.$emit('flash', { text: '配置已保存并生效', type: 'ok' })
      } catch (e) {
        this.$emit('flash', { text: '保存失败:' + e.message, type: 'err' })
      } finally {
        this.saving = false
      }
    },
  },
}
</script>

<style scoped>
.conf-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px 16px;
}
.conf-grid textarea {
  min-height: 110px;
}
.anubis-card {
  margin-top: 16px;
}
.status-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 8px 16px;
  margin-bottom: 10px;
}
.log-tail {
  margin-top: 10px;
  max-height: 260px;
  overflow: auto;
  background: #0f172a;
  color: #e2e8f0;
  padding: 10px 12px;
  border-radius: 8px;
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-all;
}
@media (max-width: 760px) {
  .conf-grid {
    grid-template-columns: 1fr;
  }
}
</style>
