<template>
  <div class="layout">
    <aside class="sidebar">
      <div class="brand">
        OpenResty WAF
        <small>统一后台 · OM 主控 + uuWAF 引擎</small>
      </div>
      <nav class="nav">
        <div class="nav-group">概览</div>
        <router-link to="/">仪表盘</router-link>
        <router-link to="/security-posture">安全态势</router-link>

        <div class="nav-group">站点管理</div>
        <router-link to="/sites">站点</router-link>
        <router-link to="/upstreams">上游</router-link>
        <router-link to="/certs">证书 / DNS</router-link>

        <div class="nav-group">安全防护 (uuWAF)</div>
        <router-link to="/waf/nodes">防护节点</router-link>
        <router-link to="/waf/policies">防护策略</router-link>
        <router-link to="/waf/rules">规则库</router-link>
        <router-link to="/waf/iplists">IP 名单</router-link>
        <router-link to="/waf/bindings">站点防护绑定</router-link>
        <router-link to="/waf/events">拦截日志</router-link>
        <router-link to="/logs/access">访问日志</router-link>

        <div class="nav-group">人机验证</div>
        <router-link to="/waf/challenge-page">挑战页</router-link>
        <router-link to="/waf/human-verification">人机验证</router-link>

        <div class="nav-group">系统</div>
        <router-link to="/users">用户</router-link>
        <router-link to="/settings">设置</router-link>
      </nav>
    </aside>

    <div class="main">
      <div class="topbar">
        <h1>{{ title }}<InfoTip v-if="hint" :html="hint" label="页面说明" /></h1>
        <div class="row">
          <button class="btn ghost sm" @click="doSync">手动重新下发</button>
          <InfoTip :html="syncHint" label="重新下发说明" />
          <button class="btn ghost sm" @click="logout">退出</button>
        </div>
      </div>
      <div class="content">
        <div v-if="flash" class="msg" :class="flashType">{{ flash }}</div>
        <router-view @flash="onFlash" />
      </div>
    </div>
  </div>
</template>

<script>
import { api } from '../api'
import { auth } from '../api'
import InfoTip from '../components/InfoTip.vue'

const titles = {
  dashboard: '仪表盘',
  'security-posture': '安全态势大盘',
  sites: '站点管理',
  upstreams: '上游管理',
  certs: 'SSL 证书 / DNS 校验',
  users: '用户管理',
  settings: '系统设置',
  'waf-nodes': 'uuWAF 防护节点',
  'waf-policies': '防护策略',
  'waf-policy-rules': '策略引用规则',
  'waf-rules': '规则库',
  'waf-bindings': '站点防护绑定',
  'waf-challenge-page': '挑战页',
  'waf-human-verification': '人机验证',
  'waf-events': '拦截日志',
  'access-logs': '访问日志',
  'waf-iplists': 'IP 名单',
}

// hints 是各页面的「页面级说明」文案,统一渲染在顶栏标题后的「?」悬浮提示里。
const hints = {
  'security-posture': 'WAF 流量与拦截的只读大盘,数据有两个来源:<b>拦截类</b>(拦截次数 / 攻击者 IP / 来源地域 / 攻击类型 / 命中规则)来自引擎写入、每分钟批量入库的拦截事件表,可按区间与站点筛选;<b>访问类</b>(请求总数 / 区间请求 / 独立访客 / QPS / 访问来源地域)来自引擎共享内存的实时计数,<b>是全局口径</b>,不区分站点,且分钟计数约保留 25 小时、小时计数约 12 小时,更早的区间会缺数据(相应格子显示「—」而不是错值)。逐条排查请到「拦截日志」。',
  sites: '站点是域名 / 监听 / 反代规则的唯一来源;新增或修改会自动把防护规则重新下发到已绑定的引擎。',
  upstreams: 'upstream 定义(后端服务器 / 负载均衡 / 长连接),供站点转发规则引用。保存即写入 OpenResty 并热加载。',
  certs: '证书的唯一来源。ACME 申请支持 HTTP-01 / DNS-01 校验;签发后 OM 直接用于本地引擎站点,纳管独立引擎时才会把 PEM 同步到其证书目录。',
  settings: 'OM 全局 OpenResty 配置片段(ssl / gzip / proxy / log 等),保存后自动 reload 生效。',
  users: '后台账号。role: 0=管理员,1=普通用户。启用 OTP 后登录需动态口令。',
  'waf-nodes': '默认使用本地引擎(OM 自身 OpenResty):配置目录 /opt/om/nginx/lua,证书目录与 reload 命令留空即走内置热加载,无需 MySQL。',
  'waf-policies': '策略是防护参数的模板:抗 CC 阈值/窗口/封禁时长生效;并在「管理规则」里从全局规则库勾选要启用的自定义规则(多对多引用,同一规则可被多个策略复用)。域名不在此处维护,统一在「站点防护绑定」里选择 OM 站点。语义/AI/RASP 等高级引擎属闭源部分,本地引擎不执行。',
  'waf-policy-rules': '为当前策略管理它引用的全局规则:从规则库添加引用、在本策略下启停、或移除引用。规则内容请到「规则库」修改;一条规则可被多个策略各自引用与独立启停。',
  'waf-rules': '全局可复用的规则库(Lua / DSL)。规则不再从属于某个策略,而是由各策略在此之外「引用」使用。支持两种类型:Lua(uuWAF 风格脚本)和 DSL(声明式 matcher/action JSON)。首启动自动播种 30+ 条 Lua 参考规则 + 6 条 DSL 示例,默认全部关闭。此处「库级启用」是总开关,关闭则对所有引用它的策略都不下发。',
  'waf-bindings': '把 OM 站点(域名唯一来源)绑定到某节点启用的防护策略。此处不重复录入域名 —— 站点即下拉选项。',
  'waf-challenge-page': '人机验证挑战页的定制面。选左侧要编的页(全局默认或某站点定制页),右侧填内容并预览;<b>保存后约 1 秒内全面生效</b> —— 不需 reload OpenResty、不需重启引擎。内容存在数据库(SQLite 是唯一真相源),磁盘上的 HTML 只是派生态:误删、容器重建、换机器都会自动还原。<code>page_sync=disk</code> 时可以直接改挂卷里的文件。',
  'waf-events': '引擎侧拦截/放行事件的只读查询页。事件由引擎写入后每分钟批量入库,因此本页数据相比实时有 ≤ 1 分钟延迟(属预期)。可按时间区间、攻击类型、地域、IP、站点、动作、关键字组合筛选;归属地国外只显示国家名、国内显示省份+城市。',
  'waf-iplists': '全局生效的 IP 黑/白名单(支持单 IP 与 CIDR)。<b>命中白名单直接放行并跳过 CC/自定义规则/人机验证</b>(仅留一条审计事件,不计入拦截统计);命中黑名单直接拦截。增删改/启停<b>免 reload 实时生效</b>(默认 ≤ 3 秒)。“系统封禁”分区只读展示引擎自动产生的 CC 封禁(source=cc)与高频风险 IP(source=freq),可一键解封或转为永久黑名单。',
  'waf-human-verification': '人机验证(Anubis)引擎的<b>进程级</b>配置面:启用开关、运行形态、监听地址、默认挑战难度/算法、Cookie 属性、fail-open、签名密钥与运行状态。能<b>按站点</b>生效的参数(启停、难度、算法、豁免)在「防护策略」里维护,两处不重复。挑战页正文请到「挑战页」子菜单编辑。',
  'access-logs': 'nginx 主访问日志(<code>logs/access.log</code>)的只读尾部查看,按 proxy 日志格式解析成结构化字段。默认展示最近 200 行,可按 IP / 路径 / 状态 / UA 关键字过滤。保留天数与强制轮转在「设置 → 日志设置」调整;此页只读,不改动任何日志。',
}

export default {
  components: { InfoTip },
  data() {
    return {
      flash: '',
      flashType: 'ok',
      timer: null,
      syncHint:
        '<b>做什么:</b>把所有启用的 uuWAF 防护节点与后台数据库重新对齐 —— 从当前数据重新渲染并下发:各站点的 <b>CC 防护规则</b>、各策略的<b>自定义规则</b>(Lua / DSL)、规则索引 <code>index.txt</code> 与清单 <code>manifest.json</code>;纳管独立引擎节点时还会同步<b>证书 PEM</b>(本地引擎证书已由 OM 直接落盘)。同时清理已删除项遗留的派生文件,最后触发一次<b>热加载</b>生效。<br><b>何时用:</b>通常<b>不需要</b>手点 —— 站点 / 证书 / 节点 / 策略 / 规则 / 绑定的任何增删改都会自动幂等下发(无变化则跳过)。仅在<b>自动下发失败</b>(后台异步执行,失败只在日志留痕、界面不提示),或你<b>直接改过引擎上的文件</b>后,用它强制重新对齐。',
    }
  },
  computed: {
    title() {
      return titles[this.$route.name] || 'OpenResty WAF'
    },
    hint() {
      return hints[this.$route.name] || ''
    },
  },
  methods: {
    onFlash({ text, type }) {
      this.flash = text
      this.flashType = type || 'ok'
      clearTimeout(this.timer)
      this.timer = setTimeout(() => (this.flash = ''), 4000)
    },
    async doSync() {
      try {
        const r = await api.wafSync()
        this.onFlash({ text: '已触发重新下发:' + JSON.stringify(r.states || r.state || r), type: 'ok' })
      } catch (e) {
        this.onFlash({ text: '下发失败:' + e.message, type: 'err' })
      }
    },
    logout() {
      auth.clear()
      this.$router.push({ name: 'login' })
    },
  },
}
</script>
