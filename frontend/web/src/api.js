// 统一后台 API 客户端:所有请求走 openresty-manager 现有 /api/v1(站点/证书/上游/用户/设置)
// 以及我们新增的 /api/v1/admin/waf/*(节点/策略/规则/绑定/下发/状态)。
// 令牌存 localStorage,单点登录 = 一次登录进一个后台。

const TOKEN_KEY = 'omwaf_token'

export const auth = {
  get token() {
    return localStorage.getItem(TOKEN_KEY) || ''
  },
  set token(v) {
    if (v) localStorage.setItem(TOKEN_KEY, v)
    else localStorage.removeItem(TOKEN_KEY)
  },
  clear() {
    localStorage.removeItem(TOKEN_KEY)
  },
}

async function req(method, path, body) {
  const headers = { 'Content-Type': 'application/json' }
  if (auth.token) headers['Authorization'] = 'Bearer ' + auth.token
  const opt = { method, headers }
  if (body !== undefined) opt.body = JSON.stringify(body)
  const res = await fetch(path, opt)
  if (res.status === 401) {
    auth.clear()
    window.location.hash = '#/login'
    throw new Error('未授权,请重新登录')
  }
  const text = await res.text()
  let data
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = text
  }
  if (data && typeof data === 'object' && data.error) throw new Error(data.error)
  return data
}

export const api = {
  // ---- auth ----
  login: (username, password, otp) => req('POST', '/api/v1/login', { username, password, otp }),

  // ---- dashboard ----
  stats: () => req('GET', '/api/v1/admin/stats'),
  rts: () => req('GET', '/api/v1/admin/rts'),

  // ---- sites / certs / upstreams / users / settings (OM 原有真实来源) ----
  getSites: () => req('GET', '/api/v1/admin/sites'),
  addSite: (b) => req('POST', '/api/v1/admin/sites', b),
  setSite: (b) => req('PUT', '/api/v1/admin/sites', b),
  delSites: (keys) => req('DELETE', '/api/v1/admin/sites', { keys }),

  getCerts: () => req('GET', '/api/v1/admin/certs'),
  addCert: (b) => req('POST', '/api/v1/admin/certs', b),
  setCert: (b) => req('PUT', '/api/v1/admin/certs', b),
  delCerts: (keys) => req('DELETE', '/api/v1/admin/certs', { keys }),

  getUpstreams: () => req('GET', '/api/v1/admin/upstreams'),
  addUpstream: (b) => req('POST', '/api/v1/admin/upstreams', b),
  setUpstream: (b) => req('PUT', '/api/v1/admin/upstreams', b),
  delUpstreams: (keys) => req('DELETE', '/api/v1/admin/upstreams', { keys }),

  getUsers: () => req('GET', '/api/v1/admin/users'),
  addUser: (b) => req('POST', '/api/v1/admin/users', b),
  setUser: (b) => req('PUT', '/api/v1/admin/users', b),
  delUsers: (keys) => req('DELETE', '/api/v1/admin/users', { keys }),

  getOmConfig: () => req('GET', '/api/v1/admin/om_config'),
  setOmConfig: (b) => req('PUT', '/api/v1/admin/om_config', b),

  // ---- uuWAF 融合(新增) ----
  getWafNodes: () => req('GET', '/api/v1/admin/waf/nodes'),
  addWafNode: (b) => req('POST', '/api/v1/admin/waf/nodes', b),
  setWafNode: (b) => req('PUT', '/api/v1/admin/waf/nodes', b),
  delWafNodes: (keys) => req('DELETE', '/api/v1/admin/waf/nodes', { keys }),

  getWafPolicies: () => req('GET', '/api/v1/admin/waf/policies'),
  addWafPolicy: (b) => req('POST', '/api/v1/admin/waf/policies', b),
  setWafPolicy: (b) => req('PUT', '/api/v1/admin/waf/policies', b),
  delWafPolicies: (keys) => req('DELETE', '/api/v1/admin/waf/policies', { keys }),

  getWafRules: () => req('GET', '/api/v1/admin/waf/rules'),
  addWafRule: (b) => req('POST', '/api/v1/admin/waf/rules', b),
  setWafRule: (b) => req('PUT', '/api/v1/admin/waf/rules', b),
  delWafRules: (keys) => req('DELETE', '/api/v1/admin/waf/rules', { keys }),

  // ---- 策略引用全局规则库(多对多) ----
  getPolicyRules: (pid) => req('GET', '/api/v1/admin/waf/policy-rules?policy_id=' + encodeURIComponent(pid)),
  addPolicyRules: (b) => req('POST', '/api/v1/admin/waf/policy-rules', b),
  setPolicyRule: (b) => req('PUT', '/api/v1/admin/waf/policy-rules', b),
  delPolicyRule: (b) => req('DELETE', '/api/v1/admin/waf/policy-rules', b),

  getWafBindings: () => req('GET', '/api/v1/admin/waf/bindings'),
  addWafBinding: (b) => req('POST', '/api/v1/admin/waf/bindings', b),
  setWafBinding: (b) => req('PUT', '/api/v1/admin/waf/bindings', b),
  delWafBindings: (keys) => req('DELETE', '/api/v1/admin/waf/bindings', { keys }),

  wafSync: (nodeId = 0) => req('POST', '/api/v1/admin/waf/sync', { node_id: nodeId }),
  wafStatus: () => req('GET', '/api/v1/admin/waf/status'),

  // ---- 人机验证(Anubis):全局配置与进程运维 ----
  // 这些接口会触发重渲染 + 按指纹重启引擎。
  getAnubisConfig: () => req('GET', '/api/v1/admin/anubis/config'),
  setAnubisConfig: (b) => req('PUT', '/api/v1/admin/anubis/config', b),
  getAnubisStatus: () => req('GET', '/api/v1/admin/anubis/status'),
  restartAnubis: () => req('POST', '/api/v1/admin/anubis/restart', {}),
  resetAnubisKey: () => req('POST', '/api/v1/admin/anubis/key/reset', {}),

  // ---- 挑战页定制 ----
  // 注意:页面保存/删除在后端**只落盘不 reload**,因此它们与上面的 wafSync 完全无关。
  listChallengePages: () => req('GET', '/api/v1/admin/anubis/pages'),
  getChallengePage: (siteId = 0) => req('GET', '/api/v1/admin/anubis/page?site_id=' + encodeURIComponent(siteId)),
  setChallengePage: (b) => req('PUT', '/api/v1/admin/anubis/page', b),
  delChallengePage: (siteId = 0) => req('DELETE', '/api/v1/admin/anubis/page?site_id=' + encodeURIComponent(siteId)),
  previewChallengePage: (b) => req('POST', '/api/v1/admin/anubis/page/preview', b),
  // 取一次引擎未经改写的挑战页 HTML,作为编写 custom 模板的起点。
  getNativeChallengePage: () => req('GET', '/api/v1/admin/anubis/page/native'),

  // ---- 安全态势页 ----
  postureSummary: (range = '24h', siteId = 0) => req('GET', `/api/v1/admin/dashboard/summary?range=${encodeURIComponent(range)}&site_id=${encodeURIComponent(siteId || 0)}`),
  postureTimeseries: (range = '24h', siteId = 0) => req('GET', `/api/v1/admin/dashboard/timeseries?range=${encodeURIComponent(range)}&site_id=${encodeURIComponent(siteId || 0)}`),
  postureTop: (range = '24h', limit = 10, siteId = 0) => req('GET', `/api/v1/admin/dashboard/top?range=${encodeURIComponent(range)}&limit=${limit}&site_id=${encodeURIComponent(siteId || 0)}`),
  postureLive: () => req('GET', '/api/v1/admin/dashboard/live'),

  // ---- 日志:访问日志查看 + 保留配置 ----
  getAccessLogs: (params = {}) => {
    const qs = Object.entries(params)
      .filter(([, v]) => v !== undefined && v !== null && v !== '')
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
      .join('&')
    return req('GET', '/api/v1/admin/logs/access' + (qs ? '?' + qs : ''))
  },
  getLogConfig: () => req('GET', '/api/v1/admin/log_config'),
  setLogConfig: (b) => req('PUT', '/api/v1/admin/log_config', b),

  // ---- 需求 2:拦截事件独立页(只读分页查询 + 筛选候选值) ----
  wafEvents: (params = {}) => {
    const qs = Object.entries(params)
      .filter(([, v]) => v !== undefined && v !== null && v !== '')
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
      .join('&')
    return req('GET', '/api/v1/admin/waf/events' + (qs ? '?' + qs : ''))
  },
  wafEventFilters: () => req('GET', '/api/v1/admin/waf/events/filters'),

  // ---- 需求 4:黑白名单(组 / 条目 / 系统封禁)。写操作在后端只落文件不 reload。 ----
  getIpGroups: (type = '') => req('GET', '/api/v1/admin/waf/ip-groups' + (type ? '?type=' + encodeURIComponent(type) : '')),
  addIpGroup: (b) => req('POST', '/api/v1/admin/waf/ip-groups', b),
  setIpGroup: (b) => req('PUT', '/api/v1/admin/waf/ip-groups', b),
  delIpGroups: (keys) => req('DELETE', '/api/v1/admin/waf/ip-groups', { keys }),

  getIpItems: (groupId) => req('GET', '/api/v1/admin/waf/ip-items?group_id=' + encodeURIComponent(groupId || 0)),
  addIpItem: (b) => req('POST', '/api/v1/admin/waf/ip-items', b),
  setIpItem: (b) => req('PUT', '/api/v1/admin/waf/ip-items', b),
  delIpItems: (keys) => req('DELETE', '/api/v1/admin/waf/ip-items', { keys }),

  getIpBans: () => req('GET', '/api/v1/admin/waf/ip-bans'),
  unbanIp: (ip) => req('POST', '/api/v1/admin/waf/ip-bans/unban', { ip }),
}
