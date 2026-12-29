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

  // ---- 安全态势页 ----
  postureSummary: (range = '24h') => req('GET', '/api/v1/admin/dashboard/summary?range=' + encodeURIComponent(range)),
  postureTimeseries: (range = '24h') => req('GET', '/api/v1/admin/dashboard/timeseries?range=' + encodeURIComponent(range)),
  postureTop: (range = '24h', limit = 10) => req('GET', `/api/v1/admin/dashboard/top?range=${encodeURIComponent(range)}&limit=${limit}`),
  postureLive: () => req('GET', '/api/v1/admin/dashboard/live'),
}
