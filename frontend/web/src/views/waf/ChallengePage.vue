<template>
  <div class="cp-page">
    <div v-if="error" class="msg err">{{ error }}</div>

    <div class="cp-layout">
      <!-- 左:页面选择 -->
      <div class="card cp-side">
        <div class="sec-t">选择要编辑的页面</div>
        <ul class="site-list">
          <li v-for="o in pageOptions" :key="o.value">
            <button class="pick" :class="{ on: siteId === o.value }" @click="select(o.value)">
              <span class="nm">{{ o.label }}</span>
              <span class="tag" :class="badge(o.value).cls">{{ badge(o.value).text }}</span>
            </button>
          </li>
        </ul>
        <p class="muted tip">
          站点没有自己的定制页时,自动回落到「全局默认」;两者都没有则显示引擎官方页。
        </p>
      </div>

      <!-- 右:表单 + 预览 -->
      <div class="card cp-main">
        <div class="row cp-hd">
          <h3>{{ currentLabel }}</h3>
          <div class="spacer"></div>
          <button class="btn ghost sm" @click="load">重新加载</button>
        </div>

        <div v-if="!existing" class="msg">
          该页面尚未创建过定制内容,下面是可直接保存的默认表单。
        </div>

        <section class="sec">
          <div class="sec-t">基本 <InfoTip :html="hintScope" label="能力边界" /></div>
          <div class="form-grid">
            <div class="field">
              <!-- 全局页也暴露启用开关:方案原稿建议在选中全局时隐藏它,但隐藏后
                   Enabled 的零值(false)会让全局页静默失效 —— 正是本项目严禁的
                   「存了不生效」。可见且可控优于隐藏。 -->
              <label>{{ siteId === 0 ? '启用全局默认页' : '启用本站点定制' }}</label>
              <label class="ck">
                <input type="checkbox" v-model="form.enabled" style="width:auto" />
                {{ form.enabled ? (siteId === 0 ? '已启用' : '已启用(覆盖全局页)') : '未启用(回落全局页)' }}
              </label>
            </div>
            <div class="field">
              <label>定制模式 <InfoTip :html="hintMode" label="?" /></label>
              <select v-model="form.mode">
                <option value="native">native · 在官方页上叠加</option>
                <option value="custom">custom · 整页模板接管</option>
              </select>
            </div>
            <div class="field span-2">
              <label>备注</label>
              <input v-model="form.remark" placeholder="给自己看的说明,不影响渲染" />
            </div>
          </div>
        </section>

        <section v-if="form.mode === 'native'" class="sec">
          <div class="sec-t">native 内容 <InfoTip :html="hintNative" label="只插入不删除" /></div>
          <div class="form-grid">
            <div class="field span-2">
              <label>页面标题 <InfoTip :html="hintTitle" label="?" /></label>
              <input v-model="form.title" maxlength="128" placeholder="稍等,正在确认你不是机器人…" />
            </div>
            <div class="field span-2">
              <label>head 注入 <InfoTip :html="hintHead" label="?" /></label>
              <textarea v-model="form.head_html" rows="4" spellcheck="false"
                placeholder='&lt;link rel="icon" href="/.om-challenge/assets/favicon.png"&gt;'></textarea>
            </div>
            <div class="field span-2">
              <label>正文上方 <InfoTip :html="hintBodyTop" label="?" /></label>
              <textarea v-model="form.body_top" rows="3" spellcheck="false"
                placeholder="&lt;div class=&quot;brand-bar&quot;&gt;博远科技&lt;/div&gt;"></textarea>
            </div>
            <div class="field span-2">
              <label>正文底部 <InfoTip :html="hintBodyFoot" label="?" /></label>
              <textarea v-model="form.body_foot" rows="3" spellcheck="false"
                placeholder="&lt;footer&gt;© 2026 博远科技 · 京ICP备00000000号&lt;/footer&gt;"></textarea>
            </div>
            <div class="field span-2">
              <label>CSS <InfoTip :html="hintCss" label="?" /></label>
              <textarea v-model="form.css" rows="8" spellcheck="false"
                placeholder="#status{font-size:20px} #progress{border-radius:999px}"></textarea>
            </div>
          </div>
        </section>

        <section v-else class="sec">
          <div class="sec-t">custom 整页模板 <InfoTip :html="hintCustom" label="占位符" /></div>
          <div class="tpl-bar">
            可用占位符:
            <!-- 占位符字面量必须来自 JS 变量:Vue 模板编译器看到文本里的 {{ 就会开一个插值,
                 而插值内嵌套的 {{ / }} 会提前闭合,导致“Unterminated string constant”。 -->
            <code class="req" v-text="PH_HEAD"></code>
            <code class="req" v-text="PH_BODY"></code>
            <code v-text="PH_TITLE"></code>
            <code v-text="PH_REDIR"></code>
            <code v-text="PH_HOST"></code>
            <span class="must">前两个必须同时存在,否则挑战数据无处注入、PoW 不可解(后台会拒存)。</span>
          </div>
          <div class="field">
            <textarea class="code" v-model="form.template" rows="22" spellcheck="false"></textarea>
          </div>
          <div class="row">
            <button class="btn ghost sm" @click="insertPlaceholder(PH_HEAD)">插入 head 占位符</button>
            <button class="btn ghost sm" @click="insertPlaceholder(PH_BODY)">插入 body 占位符</button>
            <button class="btn ghost sm" @click="useStarterTemplate">载入起始模板</button>
            <button class="btn ghost sm" @click="fetchNative">取一次官方原页作起点</button>
          </div>
        </section>

        <div class="row cp-actions">
          <button class="btn" :disabled="saving" @click="save">{{ saving ? '保存中…' : '保存' }}</button>
          <button class="btn ghost" :disabled="previewing" @click="preview">{{ previewing ? '生成中…' : '预览' }}</button>
          <button class="btn danger ghost" @click="revert">{{ siteId === 0 ? '清空全局页' : '恢复官方页' }}</button>
          <div class="spacer"></div>
          <span v-if="savedPath" class="muted path" :title="savedPath">磁盘:{{ savedPath }}</span>
        </div>
        <div v-if="savedNote" class="msg">{{ savedNote }}</div>
      </div>
    </div>

    <div v-if="showPreview" class="card cp-preview">
      <div class="row cp-hd">
        <h3>预览</h3>
        <div class="spacer"></div>
        <button class="btn ghost sm" @click="showPreview = false">关闭</button>
      </div>
      <div v-if="disclaimer" class="msg warn">{{ disclaimer }}</div>
      <iframe :srcdoc="previewHtml" class="preview-frame" sandbox="allow-same-origin" title="挑战页预览"></iframe>
    </div>
  </div>
</template>

<script>
import { api } from '../../api'
import InfoTip from '../../components/InfoTip.vue'

// starterTemplate 是 custom 模式的起始骨架。它把引擎原生 DOM 锚点与必需的 CSS 变量
// 一并留出,并且两个必选占位符就位 —— 用户从「能跑」的状态开始改,而不是从空白开始
// 写出一个让 PoW 失效的页面。
const STARTER_TEMPLATE = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{TITLE}}</title>
  {{ANUBIS_HEAD}}
  <style>
    :root { --brand: #4b3fbf; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
           background: #f6f7fb; color: #1f2430; display: grid; place-items: center; min-height: 100vh; }
    .wrap { width: min(560px, 92vw); background: #fff; border-radius: 16px;
            padding: 32px 28px; box-shadow: 0 12px 40px rgba(31,36,48,.10); }
    #progress { height: 8px; background: #e8eaf3; border-radius: 999px; overflow: hidden; }
    .bar-inner { height: 100%; background: var(--brand); width: 0; transition: width .2s; }
    footer { margin-top: 24px; font-size: 12px; color: #8b93a7; }
  </style>
</head>
<body id="top">
  <div class="wrap">
    {{ANUBIS_BODY}}
    <footer>© 2026 你的公司名</footer>
  </div>
</body>
</html>
`

export default {
  components: { InfoTip },
  emits: ['flash'],
  data() {
    return {
      error: '',
      sites: [],
      pages: {},
      siteId: 0,
      existing: true,
      form: this.blank(),
      saving: false,
      previewing: false,
      showPreview: false,
      previewHtml: '',
      disclaimer: '',
      savedPath: '',
      savedNote: '',
      PH_HEAD: '{{ANUBIS_HEAD}}',
      PH_BODY: '{{ANUBIS_BODY}}',
      PH_TITLE: '{{TITLE}}',
      PH_REDIR: '{{REDIR}}',
      PH_HOST: '{{HOST}}',
    }
  },
  computed: {
    pageOptions() {
      const out = [{ value: 0, label: '全局默认' }]
      for (const s of this.sites) out.push({ value: s.value, label: s.label })
      return out
    },
    currentLabel() {
      const hit = this.pageOptions.find((o) => o.value === this.siteId)
      return hit ? hit.label : '未知页面'
    },
    hintMode() {
      return '<b>native</b>:只在官方页上<b>插入</b>内容,绝不删除任何原有节点 —— 挑战数据(templ.JSONScript)必须留在 <code>&lt;head&gt;</code> 里,PoW 才解得开。安全、引擎升级不易坏,推荐。<br><b>custom</b>:整页由你的模板接管,自由度最高,但依赖「挑战数据内联在 head」这一实现细节,引擎升版后需要重测。<br><b>升版的最坏情况是静默降级</b>:解析不到挑战数据时原样输出引擎官方页,页面照样能解题、不会白屏,但<b>你的定制样式会丢失</b>,只在 error.log 留一条 WARN。所以升级 Anubis 后必须回到本页实测一次,不能只看服务是否活着。'
    },
    hintScope() {
      return (
        '<b>只管挑战页,不管拒绝页</b>:这里定制的是「让你算一道题」那一页。真正被 DENY 的场景走项目既有的拦截页/错误页体系,不归本页;引擎自带的 <code>/~error</code> 一类页面在 subrequest 模式下不在链路上,没有模板可改。<br>' +
        '<b>“实时”的上界是缓存 TTL</b>(系统设置里 <code>page_cache_ttl</code>,默认 1 秒,可设 0-60;0 = 每请求读盘,仅供排障)。所以保存后是「≤ TTL 全面生效」而不是零延迟。<br>' +
        '<b>只覆盖已部署且启用了人机验证的站点</b>:远端引擎节点收不到挑战规则,它的挑战页自然也不会同步到这里(见「防护引擎 → 热加载命令」)。<br>' +
        '<b>没有资源上传口</b>:图片字体请放到 <code>assets</code> 目录(挂卷或 <code>docker cp</code>),放上去即可用 <code>/.om-challenge/assets/...</code> 引用,不经过数据库。'
      )
    },
    hintNative() {
      return '这里的字段全部是<b>追加</b>:head 注入排在官方 <code>&lt;/head&gt;</code> 之前,正文上方排在 <code>&lt;body&gt;</code> 开标签之后,正文底部排在 <code>&lt;/body&gt;</code> 之前,CSS 单独成块且位于官方内联样式<b>之后</>(因此同优先级选择器能覆盖它)。'
    },
    hintTitle() {
      return '替换官方 <code>&lt;title&gt;</code>,即<b>浏览器标签页 / 书签</b> 上那个标题;若原页没有 title 则插到 head 开头。留空 = 不改。'
        + '<br><b>注意</b>:页面中央那个可见大标题是 <code>&lt;h1 id="title"&gt;</code>,官方 JS 在跑挑战时会不断重写它的文字,静态改它没有意义。'
        + '要换可见文案请用 <b>custom 整页模板</b>,或用 CSS 隐藏它再配合「正文上方」放自己的标题:'
        + '<pre>#title{display:none}</pre>'
    },
    hintHead() {
      return '放 <code>&lt;link&gt;</code> / <code>&lt;style&gt;</code> / <code>&lt;meta&gt;</code> 引用。自己的图片请放到 assets 目录并用 <code>/.om-challenge/assets/...</code> 引用(挂卷或 docker cp 放入,放上去就能引用,无需同步)。'
    },
    hintBodyTop() {
      return '品牌头部、logo、说明文案。注意<b>不要</b>在这里放任何 <code>&lt;script&gt;</code> 去改写 Anubis 的 DOM(id=status / id=progress / class=bar-inner 都是解题流程在用)。'
    },
    hintBodyFoot() {
      return '版权、备案号、客服链接。'
    },
    hintCss() {
      return '常用锚点:<code>#status</code>(主标题)、<code>#progress</code> 与 <code>.bar-inner</code>(进度条)、<code>#anubis_logo</code>、<code>#emojis</code>。这里的内容会被包进 <code>&lt;style id="om-challenge-css"&gt;</code>,不必自己写 style 标签。'
    },
    hintCustom() {
      return '<code>{{ANUBIS_HEAD}}</code> = 引擎原 <code>&lt;head&gt;</code> 的<b>内层</b>(含 challenge / version / base_prefix / public_url 四段 JSON 数据与自带样式);<code>{{ANUBIS_BODY}}</code> = 原 <code>&lt;body&gt;</code> 内层。<b>删掉这两个占位符就等于让挑战永远解不完</b>,因此后台会直接拒存。'
    },
  },
  async mounted() {
    await this.load()
  },
  methods: {
    blank(id = 0) {
      return {
        site_id: id,
        enabled: true,
        mode: 'native',
        title: '',
        head_html: '',
        body_top: '',
        body_foot: '',
        css: '',
        template: '',
        remark: '',
      }
    },
    badge(id) {
      const p = this.pages[id]
      if (!p) return { text: '未定制', cls: 'off' }
      if (!p.enabled) return { text: '已停用', cls: 'off' }
      if (!p.active) return { text: '校验未过', cls: 'err' }
      return { text: p.mode === 'custom' ? '整页模板' : '已定制', cls: 'ok' }
    },
    async load() {
      this.error = ''
      try {
        const r = await api.listChallengePages()
        this.sites = r.sites || []
        const map = {}
        for (const p of r.pages || []) map[p.site_id] = p
        this.pages = map
        await this.loadForm(this.siteId)
      } catch (e) {
        this.error = '加载失败:' + e.message
      }
    },
    async loadForm(id) {
      const known = this.pages[id]
      if (known) {
        this.form = Object.assign(this.blank(id), known, { site_id: id })
        this.existing = true
        this.savedPath = known.path || ''
        return
      }
      try {
        const r = await api.getChallengePage(id)
        this.form = Object.assign(this.blank(id), (r && r.page) || {}, { site_id: id })
        this.existing = !!(r && r.existing)
        this.savedPath = (r && r.page && r.page.path) || ''
      } catch (e) {
        this.error = '读取页面失败:' + e.message
      }
    },
    async select(id) {
      if (id === this.siteId) return
      this.siteId = id
      this.showPreview = false
      this.savedNote = ''
      await this.loadForm(id)
    },
    insertPlaceholder(ph) {
      this.form.template = (this.form.template || '') + (this.form.template ? '\n' : '') + ph
    },
    useStarterTemplate() {
      this.form.template = STARTER_TEMPLATE
    },
    async fetchNative() {
      try {
        const r = await api.getNativeChallengePage()
        if (r && r.html) {
          // 原始页不含占位符,直接把 head/body 内层无处注入的教训转成提示:
          // 存档它供参考,但模板仍从起始骨架开始,避免用户以为原页可直接当模板用。
          this.download('anubis-native.html', r.html)
          this.$emit('flash', { text: '官方原页已下载;把它作为样式参考,模板请仍保留两个占位符', type: 'ok' })
        }
      } catch (e) {
        this.$emit('flash', { text: '取官方原页失败:' + e.message, type: 'err' })
      }
    },
    download(name, text) {
      const a = document.createElement('a')
      a.href = URL.createObjectURL(new Blob([text], { type: 'text/html;charset=utf-8' }))
      a.download = name
      a.click()
      setTimeout(() => URL.revokeObjectURL(a.href), 5000)
    },
    payload() {
      return {
        site_id: this.siteId,
        enabled: !!this.form.enabled,
        mode: this.form.mode,
        title: this.form.title || '',
        head_html: this.form.head_html || '',
        body_top: this.form.body_top || '',
        body_foot: this.form.body_foot || '',
        css: this.form.css || '',
        template: this.form.template || '',
        remark: this.form.remark || '',
      }
    },
    async save() {
      this.saving = true
      this.savedNote = ''
      try {
        const r = await api.setChallengePage(this.payload())
        if (r && r.error) throw new Error(r.error)
        this.savedPath = (r && r.path) || ''
        this.savedNote = r && r.warning
          ? r.warning
          : '已保存。磁盘:' + this.savedPath + ' —— 约 1 秒内全面生效(无需 reload、无需重启引擎)。'
        this.$emit('flash', { text: '已保存,约 1 秒内生效', type: 'ok' })
        await this.load()
      } catch (e) {
        this.$emit('flash', { text: '保存失败:' + e.message, type: 'err' })
      } finally {
        this.saving = false
      }
    },
    async preview() {
      this.previewing = true
      try {
        const r = await api.previewChallengePage(this.payload())
        if (r && r.error) throw new Error(r.error)
        this.previewHtml = (r && r.html) || ''
        this.disclaimer = (r && r.disclaimer) || ''
        this.showPreview = true
      } catch (e) {
        this.$emit('flash', { text: '预览失败:' + e.message, type: 'err' })
      } finally {
        this.previewing = false
      }
    },
    async revert() {
      const word = this.siteId === 0 ? '清空全局默认页(之后所有未单独定制的站点都会显示引擎官方页)' : '删除本站点的定制页,回落到全局默认页'
      if (!confirm('确认' + word + '?')) return
      try {
        const r = await api.delChallengePage(this.siteId)
        if (r && r.error) throw new Error(r.error)
        this.$emit('flash', { text: '已恢复,约 1 秒内生效', type: 'ok' })
        this.showPreview = false
        await this.load()
      } catch (e) {
        this.$emit('flash', { text: '恢复失败:' + e.message, type: 'err' })
      }
    },
  },
}
</script>

<style scoped>
.cp-layout {
  display: grid;
  grid-template-columns: 240px 1fr;
  gap: 16px;
  align-items: start;
}
.cp-side,
.cp-main,
.cp-preview {
  padding: 14px 16px;
}
.cp-side {
  position: sticky;
  top: 12px;
}
.site-list {
  list-style: none;
  margin: 0;
  padding: 0;
}
.site-list .pick {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 8px;
  background: transparent;
  border: 0;
  border-radius: 8px;
  padding: 8px 10px;
  cursor: pointer;
  text-align: left;
  font-size: 13px;
  color: var(--text);
}
.site-list .pick:hover {
  background: #f5f7fb;
}
.site-list .pick.on {
  background: var(--primary-soft, #eef2ff);
  color: var(--primary);
}
.site-list .nm {
  flex: 1;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.tip {
  font-size: 12px;
  line-height: 1.6;
  margin: 10px 0 0;
}
.cp-hd h3 {
  margin: 0;
  font-size: 15px;
}
.cp-actions {
  margin-top: 14px;
  gap: 8px;
}
.path {
  font-size: 12px;
  max-width: 420px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.tpl-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--muted);
  background: #f8fafc;
  border: 1px dashed var(--line);
  border-radius: 8px;
  padding: 8px 10px;
  margin-bottom: 10px;
}
.tpl-bar code {
  background: #eef2ff;
  color: var(--primary);
  border-radius: 6px;
  padding: 1px 6px;
  font-size: 12px;
}
.tpl-bar code.req {
  background: #fdecef;
  color: #b4234a;
}
.tpl-bar .must {
  color: #b4234a;
}
textarea.code {
  min-height: 380px;
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  font-size: 12px;
  line-height: 1.55;
}
.preview-frame {
  width: 100%;
  height: 520px;
  border: 1px solid var(--line);
  border-radius: 10px;
  background: #fff;
}
.msg.warn {
  background: #fff7e6;
  color: #8a5a00;
}
@media (max-width: 900px) {
  .cp-layout {
    grid-template-columns: 1fr;
  }
  .cp-side {
    position: static;
  }
}
</style>
