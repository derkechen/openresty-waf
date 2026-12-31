import { createRouter, createWebHashHistory } from 'vue-router'
import { auth } from './api'
import Layout from './views/Layout.vue'

const routes = [
  { path: '/login', name: 'login', component: () => import('./views/Login.vue') },
  {
    path: '/',
    component: Layout,
    meta: { auth: true },
    children: [
      { path: '', name: 'dashboard', component: () => import('./views/Dashboard.vue') },
      { path: 'sites', name: 'sites', component: () => import('./views/Sites.vue') },
      { path: 'upstreams', name: 'upstreams', component: () => import('./views/Upstreams.vue') },
      { path: 'certs', name: 'certs', component: () => import('./views/Certs.vue') },
      { path: 'users', name: 'users', component: () => import('./views/Users.vue') },
      { path: 'settings', name: 'settings', component: () => import('./views/Settings.vue') },
      { path: 'waf/nodes', name: 'waf-nodes', component: () => import('./views/waf/Nodes.vue') },
      { path: 'waf/policies', name: 'waf-policies', component: () => import('./views/waf/Policies.vue') },
      { path: 'waf/policies/:id/rules', name: 'waf-policy-rules', component: () => import('./views/waf/PolicyRules.vue') },
      { path: 'waf/rules', name: 'waf-rules', component: () => import('./views/waf/Rules.vue') },
      { path: 'waf/bindings', name: 'waf-bindings', component: () => import('./views/waf/Bindings.vue') },
      { path: 'waf/challenge-page', name: 'waf-challenge-page', component: () => import('./views/waf/ChallengePage.vue') },
      { path: 'waf/human-verification', name: 'waf-human-verification', component: () => import('./views/waf/HumanVerification.vue') },
      { path: 'waf/events', name: 'waf-events', component: () => import('./views/waf/Events.vue') },
      { path: 'logs/access', name: 'access-logs', component: () => import('./views/waf/AccessLogs.vue') },
      { path: 'waf/iplists', name: 'waf-iplists', component: () => import('./views/waf/IpLists.vue') },
      { path: 'security-posture', name: 'security-posture', component: () => import('./views/SecurityPosture.vue') },
    ],
  },
  { path: '/:pathMatch(.*)*', redirect: '/' },
]

const router = createRouter({ history: createWebHashHistory(), routes })

router.beforeEach((to) => {
  if (to.matched.some((r) => r.meta.auth) && !auth.token) return { name: 'login' }
  if (to.name === 'login' && auth.token) return { name: 'dashboard' }
  return true
})

export default router
