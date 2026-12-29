<template>
  <Crud
    title="防护策略"
    add-label="新增策略"
    data-key="policies"
    :columns="columns"
    :fields="fields"
    :defaults="{ enabled: true, cc_window: 60, cc_threshold: 360, cc_block_time: 300, challenge_mode: 'off' }"
    :api-list="api.getWafPolicies"
    :api-add="api.addWafPolicy"
    :api-update="api.setWafPolicy"
    :api-del="api.delWafPolicies"
    @flash="$emit('flash', $event)"
  >
    <template #row-actions="{ row }">
      <button class="btn ghost sm" @click="gotoRules(row)">管理规则</button>
    </template>
  </Crud>
</template>

<script>
import Crud from '../../components/Crud.vue'
import { api } from '../../api'

// 列表里把三态模式翻译成人读中文;off 用破折号,避免与"未配置"看起来像两件事。
function modeLabel(v) {
  if (v === 'enforce') return '强制'
  if (v === 'observe') return '观察'
  return '—'
}

export default {
  components: { Crud },
  emits: ['flash'],
  data() {
    return {
      api,
      columns: [
        { key: 'name', label: '名称' },
        { key: 'enabled', label: '启用', type: 'bool' },
        { key: 'cc_threshold', label: 'CC 阈值', format: (v, r) => `${v}/ ${r.cc_window}s` },
        { key: 'cc_block_time', label: '封禁(秒)' },
        { key: 'challenge_mode', label: '人机验证', format: modeLabel },
      ],
      fields: [
        { key: 'name', label: '策略名称', section: '基本信息' },
        { key: 'enabled', label: '启用', type: 'bool', section: '基本信息' },
        {
          key: 'cc_window',
          label: 'CC 统计窗口(秒)',
          type: 'number',
          section: 'CC 防护',
          help:
            '<b>什么是 CC 防护?</b> CC(HTTP Flood)是用大量看似正常的请求恶意刷接口、拖垮后端的攻击。CC 防护就是限制<b>同一 IP 在统计窗口内的请求频率</b>。<br>' +
            '<b>统计窗口</b>:多长时间内累计同一 IP 的请求次数。窗口越短反应越即时,越长越能识别慢速持续刷量。常用 60 秒。',
        },
        {
          key: 'cc_threshold',
          label: 'CC 阈值(窗口内请求数)',
          type: 'number',
          section: 'CC 防护',
          help:
            '在上方的统计窗口内,同一 IP 请求数达到此值即触发封禁。<br>' +
            '数值越<b>低</b>越严格(易误伤正常高频用户),越<b>高</b>越宽松。普通内容站点建议 100~300;登录、短信验证码、下单等敏感接口建议更低(如 20~60)。设为 0 会回退到默认 360。',
        },
        {
          key: 'cc_block_time',
          label: '超限封禁时长(秒)',
          type: 'number',
          section: 'CC 防护',
          help: 'IP 触发阈值后被封禁(直接切断后续请求)的时长,到期自动解除。建议 60~300;攻击持续可调更长。设为 0 会回退到默认 300。',
        },
        {
          key: 'challenge_mode',
          label: '人机验证',
          type: 'select',
          section: '人机验证',
          options: [
            { label: '关闭', value: 'off' },
            { label: '观察(只记录不拦截)', value: 'observe' },
            { label: '强制', value: 'enforce' },
          ],
          help:
            '<b>原理</b>:采用 Proof-of-Work 挑战(引擎 Anubis),让浏览器算一道计算题而不是做验证码 —— 对正常用户几乎无感,对脚本代价极高。<br>' +
            '<b>观察模式</b>:照常记事件但<b>不拦截</b>,用于上线前评估误伤面,强烈建议先跑 24 小时再看「安全态势」的 human 维度。<br>' +
            '<b>强制模式的两个前提</b>:① 站点必须已启用 HTTPS(系统设置默认开启「要求 HTTPS」,非 HTTPS 请求会自动不下发挑战,以免 Cookie Secure 引发<b>无限挑战循环</b>);② App 内置 HTTP 库、支付回调、监控探针等非浏览器客户端必须写进下方豁免表,它们无法解 PoW。<br>' +
            '<b>体验代价</b>:首次访问会多一次挑战页往返(浏览器算完题再回到原 URL),之后凭 pass cookie 直通 —— 同一浏览器不会反复看到挑战页。难度越高这一次越慢。<br>' +
            '<b>pass 凭据只绑源 IP</b>(引擎的安全语义,默认不关):实测同 IP 换 UA 仍直通,换 IP 就作废。因此手机在 4G/WiFi 之间切换、运营商 CGNAT 出口漂移、IPv6 临时地址重写都会让用户重新解一次题 —— <b>移动端流量重的站点建议停在观察模式</b>,而不是无条件强制。<br>' +
            '启停切换会重启人机验证进程(签名密钥已持久化,<b>已通过的浏览器不会失效</b>,但正在解题的客户端需重试一次)。仅对本地引擎节点生效,绑到远端引擎的策略不会下发挑战规则。',
        },
        {
          key: 'challenge_difficulty',
          label: '挑战难度(0=用全局默认)',
          type: 'number',
          section: '人机验证',
          help:
            'SHA-256 前导零个数,取值 0~12,<b>0 表示沿用系统设置里的全局默认(4)</b>。<br>' +
            '难度 +1,客户端计算量约 ×16,而<b>服务端校验成本基本不变</b>。&gt;6 会明显拖慢低端手机与公用电脑。建议 3~5。',
        },
        {
          key: 'challenge_algorithm',
          label: '挑战算法(留空=用全局默认)',
          type: 'select',
          section: '人机验证',
          options: [
            { label: '沿用全局默认', value: '' },
            { label: 'fast(推荐,兼容最好)', value: 'fast' },
            { label: 'slow', value: 'slow' },
            { label: 'sha256', value: 'sha256' },
            { label: 'hashx(抗 GPU 更强)', value: 'hashx' },
            { label: 'argon2id(抗 GPU 最强,很吃 CPU)', value: 'argon2id' },
            { label: 'metarefresh(无 JS 环境降级)', value: 'metarefresh' },
            { label: 'preact(页面更美观但体积更大)', value: 'preact' },
          ],
          help:
            '白名单外的值会被后端回落为 <code>fast</code>。<br>' +
            '<b>argon2id / hashx</b> 内存硬度高、更难用 GPU 批量算,但服务端<b>校验也明显更耗 CPU</b>;非 amd64/arm64 架构上尤其慢。<br>' +
            '<b>metarefresh</b> 靠 meta 刷新,给完全禁用 JS 的客户端兜底,体验较差。<br>' +
            '注意:改难度或算法会改变规则哈希,<b>已持有 pass 的客户端需要重新解一次挑战</b>(引擎设计如此,非缺陷)。',
        },
        {
          key: 'challenge_exempt_paths',
          label: '豁免路径',
          type: 'textarea',
          rows: 4,
          section: '人机验证',
          placeholder: '/.well-known/\n/robots.txt\n/api/webhook*',
          help:
            '每行一条,<b>前缀</b>匹配;末尾 <code>*</code> 视为通配(等同于去掉星号做前缀匹配)。以 <code>#</code> 开头的行是注释。上限 64 条。<br>' +
            '<b>务必豁免 <code>/.well-known/</code></b> —— 否则证书签发(ACME HTTP-01)会被挑战挡住,导致 HTTPS 开关失败。',
        },
        {
          key: 'challenge_exempt_ua',
          label: '豁免 User-Agent',
          type: 'textarea',
          rows: 4,
          section: '人机验证',
          placeholder: '(google|bing)bot\ncurl/\d',
          help:
            '每行一条<b>正则</b>(忽略大小写,匹配失败仅记一次 WARN 并跳过该行,不会中断防护)。上限 64 条。<br>' +
            '用于放行必须直连的合法爬虫与监控。<b>UA 可伪造</b>,因此豁免 UA 只适合“允许被绕过”的场景;真正的搜索引擎白名单建议用系统设置的「策略预置 = default」导入官方规则。',
        },
        {
          key: 'challenge_exempt_ip',
          label: '豁免来源 IP',
          type: 'textarea',
          rows: 4,
          section: '人机验证',
          placeholder: '203.0.113.5\n10.0.0.0/8',
          help:
            '每行一条 IP 或 CIDR(IPv4 按掩码比较,IPv6 按十六进制前缀比较)。上限 64 条。<br>' +
            '用于内部服务、支付回调、健康探针。比较的是 <code>$remote_addr</code>(nginx 强制覆写,客户端伪造无效)。',
        },
        { key: 'remark', label: '备注', section: '其他', full: true },
      ],
    }
  },
  methods: {
    modeLabel,
    gotoRules(row) {
      this.$router.push({ name: 'waf-policy-rules', params: { id: String(row.id) } })
    },
  },
}
</script>
