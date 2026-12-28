<template>
  <div class="certs-page">
    <div class="toolbar">
      <div class="toolbar-hint">
        <InfoTip
          html="证书的唯一来源。ACME 申请支持 HTTP-01 / DNS-01 校验;签发后 OM 直接用于本地引擎站点,纳管独立引擎时才会把 PEM 同步到其证书目录。"
          label="页面说明"
        />
      </div>
      <button class="btn" @click="openAdd">申请 / 上传证书</button>
    </div>

    <div class="card table-card">
      <table v-if="rows.length">
        <thead>
          <tr>
            <th style="width: 52px">#</th>
            <th style="width: 160px">名称</th>
            <th style="width: 96px">类型</th>
            <th>域名</th>
            <th style="width: 160px">到期</th>
            <th style="width: 132px">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="r in rows" :key="r.id">
            <td class="muted">{{ r.id }}</td>
            <td><b>{{ r.name }}</b></td>
            <td>
              <span class="tag" :class="r.type === 0 ? 'ok' : 'off'">{{ r.type === 0 ? 'ACME' : '上传' }}</span>
            </td>
            <td class="muted">{{ shortList(parseArr(r.domains)) }}</td>
            <td class="muted">{{ fmtDate(r.expires) }}</td>
            <td>
              <button class="btn ghost sm" @click="openEdit(r)">编辑</button>
              <button class="btn danger sm" @click="del(r)">删除</button>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">还没有证书。点击右上角「申请 / 上传证书」创建 —— 站点开启 HTTPS 时需要选择这里的证书。</p>
    </div>

    <div v-if="show" class="modal-mask" @click.self="show = false">
      <div class="modal form-modal">
        <h3>{{ editing ? '编辑证书 · ' + (form.name || '#' + form.id) : '申请 / 上传证书' }}</h3>

        <!-- 基本信息 -->
        <section class="sec">
          <div class="grid-2">
            <div class="field" style="margin-bottom: 0">
              <label>证书名称</label>
              <input v-model="form.name" placeholder="如 boyu-主站证书" />
            </div>
            <div class="field" style="margin-bottom: 0">
              <label>类型</label>
              <select v-model.number="form.type">
                <option :value="0">ACME 自动申请(Let's Encrypt)</option>
                <option :value="1">上传已有证书</option>
              </select>
            </div>
          </div>
        </section>

        <!-- ACME -->
        <template v-if="form.type === 0">
          <section class="sec">
            <div class="sec-t">域名<InfoTip html="一行一个,支持通配符 *.example.com(通配符必须用 DNS-01 校验)。" /></div>
            <div class="dyn-row domain-row" v-for="(d, i) in form.domains" :key="'d' + i">
              <input v-model="form.domains[i]" placeholder="example.com" />
              <button class="icon-btn" :disabled="form.domains.length <= 1" title="删除该域名" @click="form.domains.splice(i, 1)">✕</button>
            </div>
            <button class="link-btn" @click="form.domains.push('')">＋ 添加域名</button>
          </section>

          <section class="sec">
            <div class="grid-2">
              <div class="field" style="margin-bottom: 0">
                <label>邮箱(接收到期通知)</label>
                <input v-model="form.email" placeholder="you@example.com" />
              </div>
              <div class="field" style="margin-bottom: 0">
                <label>校验方式</label>
                <label class="ck" style="height: 38px">
                  <input type="checkbox" v-model="form.dns_challenge" style="width: auto" /> 使用 DNS-01 校验(通配符 / 内网必须)
                </label>
              </div>
            </div>
            <p v-if="!form.dns_challenge" class="hint-warn">HTTP-01 需要 80 端口可从公网访问;若申请通配符证书或站点不对外,请勾选 DNS-01。</p>
          </section>

          <section class="sec" v-if="form.dns_challenge">
            <div class="grid-2">
              <div class="field" style="margin-bottom: 0">
                <label>DNS 服务商</label>
                <select v-model="form.dns_provider" @change="onProviderChange">
                  <option value="">— 请选择 —</option>
                  <optgroup label="国内">
                    <option v-for="o in domesticProviders" :key="o.value" :value="o.value">{{ o.label }}</option>
                  </optgroup>
                  <optgroup label="国际">
                    <option v-for="o in intlProviders" :key="o.value" :value="o.value">{{ o.label }}</option>
                  </optgroup>
                </select>
              </div>
              <div class="field" style="margin-bottom: 0">
                <label>DNS 凭据(环境变量)<InfoTip html="这是申请方(如 lego)调用你 DNS 服务商 API 时读取的<b>环境变量</b>,格式为<b>每行一个</b> <code>KEY=VALUE</code>,而不是 JSON。OM 会把它注入证书签发进程,由服务商 API 自动写入 <code>_acme-challenge</code> TXT 记录完成 DNS-01 校验。请只替换等号右侧为你的真实密钥,左侧变量名<b>不要改</b>。" /><span v-if="form.dns_provider" class="sec-h"><a class="link-btn" style="padding:0" @click="fillTemplate">↻ 重新填入模板</a></span></label>
                <textarea
                  v-model="form.dns_credential"
                  rows="5"
                  spellcheck="false"
                  placeholder="选择服务商后自动填入,按需替换等号右侧的值"
                ></textarea>
              </div>
            </div>
          </section>
        </template>

        <!-- 上传 -->
        <template v-if="form.type === 1">
          <section class="sec">
            <div class="field">
              <label>证书内容(PEM)</label>
              <textarea v-model="form.crt" rows="6" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"></textarea>
            </div>
            <div class="field" style="margin-bottom: 0">
              <label>私钥内容(PEM)</label>
              <textarea v-model="form.key" rows="6" spellcheck="false" placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----"></textarea>
            </div>
          </section>
        </template>

        <div class="row modal-actions">
          <div class="spacer"></div>
          <button class="btn ghost" @click="show = false">取消</button>
          <button class="btn" :disabled="saving" @click="save">{{ saving ? '处理中…' : '保存 / 签发' }}</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script>
import { api } from '../api'
import InfoTip from '../components/InfoTip.vue'

const DNS_PROVIDERS = [
  // 国内
  { value: 'alidns', label: '阿里云 Alibaba Cloud DNS', group: '国内' },
  { value: 'tencentcloud', label: '腾讯云 / DNSPod', group: '国内' },
  { value: 'huaweicloud', label: '华为云 Huawei Cloud', group: '国内' },
  { value: 'baiducloud', label: '百度云 Baidu Cloud', group: '国内' },
  { value: 'volcengine', label: '火山引擎 Volcengine', group: '国内' },
  { value: 'westcn', label: '西部数码 West.cn', group: '国内' },
  // 国际(常见)
  { value: 'cloudflare', label: 'Cloudflare', group: '国际' },
  { value: 'route53', label: 'Amazon Route 53', group: '国际' },
  { value: 'azuredns', label: 'Azure DNS', group: '国际' },
  { value: 'googledomains', label: 'Google Domains', group: '国际' },
  { value: 'digitalocean', label: 'DigitalOcean', group: '国际' },
  { value: 'hetzner', label: 'Hetzner', group: '国际' },
  { value: 'linode', label: 'Linode', group: '国际' },
  { value: 'vultr', label: 'Vultr', group: '国际' },
  { value: 'godaddy', label: 'GoDaddy', group: '国际' },
  { value: 'namecheap', label: 'Namecheap', group: '国际' },
  { value: 'ovh', label: 'OVH', group: '国际' },
  { value: 'gandi', label: 'Gandi', group: '国际' },
  { value: 'gandiv5', label: 'Gandi Live DNS (v5)', group: '国际' },
  { value: 'ns1', label: 'NS1', group: '国际' },
  { value: 'cloudns', label: 'ClouDNS', group: '国际' },
  { value: 'dnsimple', label: 'DNSimple', group: '国际' },
  { value: 'dnsmadeeasy', label: 'DNS Made Easy', group: '国际' },
  { value: 'easydns', label: 'EasyDNS', group: '国际' },
  { value: 'bunny', label: 'Bunny', group: '国际' },
  { value: 'vercel', label: 'Vercel', group: '国际' },
  { value: 'pdns', label: 'PowerDNS', group: '国际' },
  { value: 'rfc2136', label: 'RFC2136 (BIND 等)', group: '国际' },
  { value: 'oraclecloud', label: 'Oracle Cloud', group: '国际' },
  { value: 'sakuracloud', label: 'Sakura Cloud', group: '国际' },
  { value: 'conoha', label: 'ConoHa', group: '国际' },
  { value: 'constellix', label: 'Constellix', group: '国际' },
  { value: 'civo', label: 'Civo', group: '国际' },
  { value: 'dyn', label: 'Dyn', group: '国际' },
  { value: 'exoscale', label: 'Exoscale', group: '国际' },
  { value: 'glesys', label: 'Glesys', group: '国际' },
  { value: 'inwx', label: 'INWX', group: '国际' },
  { value: 'mythicbeasts', label: 'MythicBeasts', group: '国际' },
  { value: 'namedotcom', label: 'Name.com', group: '国际' },
  { value: 'nifcloud', label: 'NIFCloud', group: '国际' },
  { value: 'rackspace', label: 'Rackspace', group: '国际' },
  { value: 'duckdns', label: 'Duck DNS', group: '国际' },
  { value: 'auroradns', label: 'Aurora DNS', group: '国际' },
  { value: 'liquidweb', label: 'Liquid Web', group: '国际' },
  { value: 'clouddns', label: 'CloudDNS', group: '国际' },
  { value: 'stackpath', label: 'Stackpath', group: '国际' },
  { value: 'zoneee', label: 'Zone.ee', group: '国际' },
  { value: 'zonomi', label: 'Zonomi', group: '国际' },
  { value: 'yandex', label: 'Yandex', group: '国际' },
  { value: 'iij', label: 'IIJ (Japan)', group: '国际' },
  { value: 'designate', label: 'OpenStack Designate', group: '国际' },
  { value: 'arvancloud', label: 'ArvanCloud', group: '国际' },
]

const DNS_CREDENTIALS = {
  alidns: 'ALICLOUD_ACCESS_KEY=your-access-key-id\nALICLOUD_SECRET_KEY=your-secret-access-key\nALICLOUD_SECURITY_TOKEN=your-sts-token',
  tencentcloud: 'TENCENTCLOUD_SECRET_ID=your-secret-id\nTENCENTCLOUD_SECRET_KEY=your-secret-key',
  huaweicloud: 'HUAWEICLOUD_ACCESS_KEY_ID=access-key-id\nHUAWEICLOUD_SECRET_ACCESS_KEY=secret-key\nHUAWEICLOUD_REGION=cn-north-4',
  baiducloud: 'BAIDUCLOUD_ACCESS_KEY_ID=xxx\nBAIDUCLOUD_SECRET_ACCESS_KEY=yyy',
  volcengine: 'VOLC_ACCESSKEY=xxx\nVOLC_SECRETKEY=yyy',
  westcn: 'WESTCN_USERNAME="xxx"\nWESTCN_PASSWORD="yyy"',
  cloudflare: 'CLOUDFLARE_DNS_API_TOKEN=1234567890abcdefghijklmnopqrstuvwxyz',
  route53: 'AWS_ACCESS_KEY_ID=your_key_id\nAWS_SECRET_ACCESS_KEY=your_secret_access_key\nAWS_REGION=aws-region\nAWS_HOSTED_ZONE_ID=your_hosted_zone_id',
  azuredns: 'AZURE_CLIENT_ID=<your service principal client ID>\nAZURE_TENANT_ID=<your service principal tenant ID>\nAZURE_CLIENT_SECRET=<your service principal client secret>',
  googledomains: 'GOOGLE_DOMAINS_ACCESS_TOKEN=xxxxxxxxxx',
  digitalocean: 'DO_AUTH_TOKEN=xxxxxx',
  hetzner: 'HETZNER_API_KEY=xxxxxxxx-xxxx-xxxx-xxxx',
  linode: 'LINODE_TOKEN=xxxxx',
  vultr: 'VULTR_API_KEY=xxxxx',
  godaddy: 'GODADDY_API_KEY=xxxxxxxx\nGODADDY_API_SECRET=yyyyyyyy',
  namecheap: 'NAMECHEAP_API_USER=user\nNAMECHEAP_API_KEY=key',
  ovh: 'OVH_APPLICATION_KEY=1234567898765432\nOVH_APPLICATION_SECRET=b9841238fe\nOVH_CONSUMER_KEY=256vfsd347245sdfg\nOVH_ENDPOINT=ovh-eu',
  gandi: 'GANDI_API_KEY=abcdefghijklmnopqrstuvwx',
  gandiv5: 'GANDIV5_PERSONAL_ACCESS_TOKEN=abcdefghijklmno',
  ns1: 'NS1_API_KEY=xxxx',
  cloudns: 'CLOUDNS_AUTH_ID=xxxx\nCLOUDNS_AUTH_PASSWORD=yyyy',
  dnsimple: 'DNSIMPLE_OAUTH_TOKEN=1234567890abcdefghijklmnopqrstuvwxyz',
  dnsmadeeasy: 'DNSMADEEASY_API_KEY=xxxxxx\nDNSMADEEASY_API_SECRET=yyyyy',
  easydns: 'EASYDNS_TOKEN=xxx\nEASYDNS_KEY=yyy',
  bunny: 'BUNNY_API_KEY=xxxxxxxx-xxxx-xxxx',
  vercel: 'VERCEL_API_TOKEN=xxxxxx',
  pdns: 'PDNS_API_URL=http://pdns-server:80/\nPDNS_API_KEY=xxxx',
  rfc2136: 'RFC2136_NAMESERVER=127.0.0.1\nRFC2136_TSIG_KEY=example.com\nRFC2136_TSIG_ALGORITHM=hmac-sha256\nRFC2136_TSIG_SECRET=YWJjZGVmZGdoaWprbG1=',
  oraclecloud: 'OCI_PRIVKEY_FILE="~/.oci/oci_api_key.pem"\nOCI_PRIVKEY_PASS="secret"\nOCI_TENANCY_OCID="ocid1.tenancy.oc1..secret"\nOCI_USER_OCID="ocid1.user.oc1..secret"\nOCI_PUBKEY_FINGERPRINT="00:00:00:00:00:00:00"\nOCI_REGION="us-phoenix-1"\nOCI_COMPARTMENT_OCID="ocid1.tenancy.oc1..secret"',
  sakuracloud: 'SAKURACLOUD_ACCESS_TOKEN=xxxxx\nSAKURACLOUD_ACCESS_TOKEN_SECRET=yyyyy',
  conoha: 'CONOHA_TENANT_ID=487727e3921d44e3bfe7ebb337bf085e\nCONOHA_API_USERNAME=xxxx\nCONOHA_API_PASSWORD=yyyy',
  constellix: 'CONSTELLIX_API_KEY=xxxxxxxx-xxxx-xxxx-xxxx-xxxxx\nCONSTELLIX_SECRET_KEY=xxxxxxxx-xxxx-xxxx-xxxx-xxxxx',
  civo: 'CIVO_TOKEN=xxxxxx',
  dyn: 'DYN_CUSTOMER_NAME=xxxxxx\nDYN_USER_NAME=yyyyy\nDYN_PASSWORD=zzzz',
  exoscale: 'EXOSCALE_API_KEY=abcdefghijklmnopqrstuvwx\nEXOSCALE_API_SECRET=xxxxxxx',
  glesys: 'GLESYS_API_USER=xxxxx\nGLESYS_API_KEY=yyyyy',
  inwx: 'INWX_USERNAME=xxxxxxxxxx\nINWX_PASSWORD=yyyyyyyyyy\nINWX_SHARED_SECRET=zzzzzzzzzz',
  mythicbeasts: 'MYTHICBEASTS_USERNAME=myuser\nMYTHICBEASTS_PASSWORD=mypass',
  namedotcom: 'NAMECOM_USERNAME=foo.bar\nNAMECOM_API_TOKEN=a379a6f6eeafb9a',
  nifcloud: 'NIFCLOUD_ACCESS_KEY_ID=xxxx\nNIFCLOUD_SECRET_ACCESS_KEY=yyyy',
  rackspace: 'RACKSPACE_USER=xxxx\nRACKSPACE_API_KEY=yyyy',
  duckdns: 'DUCKDNS_TOKEN=xxxxxx',
  auroradns: 'AURORA_API_KEY=xxxxx\nAURORA_SECRET=yyyyyy',
  liquidweb: 'LWAPI_USERNAME=someuser\nLWAPI_PASSWORD=somepass',
  clouddns: 'CLOUDDNS_CLIENT_ID=bLsdFAks23429841238feb177a572aX\nCLOUDDNS_EMAIL=you@example.com\nCLOUDDNS_PASSWORD=b9841238feb177a84330f',
  stackpath: 'STACKPATH_CLIENT_ID=xxxxx\nSTACKPATH_CLIENT_SECRET=yyyyy\nSTACKPATH_STACK_ID=zzzzz',
  zoneee: 'ZONEEE_API_USER=xxxxx\nZONEEE_API_KEY=yyyyy',
  zonomi: 'ZONOMI_API_KEY=xxxxxxxxxxxxxxx',
  yandex: 'YANDEX_PDD_TOKEN=<your PDD Token>',
  iij: 'IIJ_API_ACCESS_KEY=xxxxxxxx\nIIJ_API_SECRET_KEY=yyyyyy\nIIJ_DO_SERVICE_CODE=zzzzzz',
  designate: 'OS_AUTH_URL=https://openstack.example.org\nOS_REGION_NAME=RegionOne\nOS_PROJECT_ID=23d4522a987d4ab529f722\nOS_USERNAME=myuser\nOS_PASSWORD=passw0rd',
  arvancloud: 'ARVANCLOUD_API_KEY="Apikey xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"',
}

function blankForm() {
  return {
    id: 0,
    name: '',
    type: 0,
    email: '',
    dns_challenge: true,
    dns_provider: '',
    dns_credential: '',
    domains: [''],
    crt: '',
    key: '',
  }
}

export default {
  components: { InfoTip },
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
    domesticProviders() {
      return DNS_PROVIDERS.filter((p) => p.group === '国内')
    },
    intlProviders() {
      return DNS_PROVIDERS.filter((p) => p.group === '国际')
    },
  },
  async mounted() {
    await this.load()
  },
  methods: {
    async load() {
      try {
        const r = await api.getCerts()
        this.rows = Array.isArray(r) ? r : []
      } catch (e) {
        this.$emit('flash', { text: '加载失败:' + e.message, type: 'err' })
      }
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
      return s.length > 64 ? s.slice(0, 64) + '…' : s
    },
    fmtDate(v) {
      if (!v) return '-'
      const d = new Date(v)
      if (isNaN(d.getTime())) return v
      return d.toLocaleDateString() + ' ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    },
    flashErr(text) {
      this.$emit('flash', { text, type: 'err' })
    },
    onProviderChange() {
      this.fillTemplate()
    },
    fillTemplate() {
      const tpl = DNS_CREDENTIALS[this.form.dns_provider]
      if (tpl) this.form.dns_credential = tpl
    },

    openAdd() {
      this.editing = false
      this.form = blankForm()
      this.show = true
    },
    openEdit(r) {
      this.editing = true
      const domains = this.parseArr(r.domains)
      this.form = {
        id: r.id,
        name: r.name || '',
        type: r.type,
        email: r.email || '',
        dns_challenge: !!r.dns_challenge,
        dns_provider: r.dns_provider || '',
        dns_credential: r.dns_credential || '',
        domains: domains.length ? domains.slice() : [''],
        crt: r.crt || '',
        key: r.key || '',
      }
      this.show = true
    },

    async save() {
      const name = (this.form.name || '').trim()
      if (!name) return this.flashErr('请填写证书名称')

      const payload = {
        id: this.form.id,
        name,
        type: this.form.type,
        crt: this.form.crt,
        key: this.form.key,
        email: (this.form.email || '').trim(),
        dns_challenge: this.form.dns_challenge,
        dns_provider: this.form.dns_provider,
        dns_credential: this.form.dns_credential,
        domains: '[]',
      }

      if (this.form.type === 0) {
        const domains = this.form.domains
          .map((d) => (d || '').trim().toLowerCase())
          .filter(Boolean)
        const uniq = Array.from(new Set(domains))
        if (!uniq.length) return this.flashErr('请至少填写一个域名')
        const dregx = /^(\*\.)?[0-9a-z]([0-9a-z-]{0,61}[0-9a-z])?(\.[0-9a-z]([0-9a-z-]{0,61}[0-9a-z])?)+$/
        for (const d of uniq) {
          if (!dregx.test(d)) return this.flashErr('域名格式不正确:' + d)
        }
        if (!payload.email) return this.flashErr('ACME 申请需要填写邮箱')
        if (this.form.dns_challenge) {
          if (!this.form.dns_provider) return this.flashErr('DNS-01 校验需要选择 DNS 服务商')
          if (!(this.form.dns_credential || '').trim()) return this.flashErr('请填写 DNS 凭据(环境变量)')
        }
        payload.domains = JSON.stringify(uniq)
      } else {
        if (!/-----BEGIN [A-Z ]*CERTIFICATE-----/.test(this.form.crt || '')) return this.flashErr('证书内容需为 PEM 格式(包含 -----BEGIN CERTIFICATE-----)')
        if (!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(this.form.key || '')) return this.flashErr('私钥需为 PEM 格式(包含 -----BEGIN ... PRIVATE KEY-----)')
      }

      this.saving = true
      try {
        if (this.editing) await api.setCert(payload)
        else await api.addCert(payload)
        this.show = false
        this.$emit('flash', { text: '已保存' + (this.form.type === 0 ? '(签发中,视 DNS/网络可能需数十秒)' : ''), type: 'ok' })
        await this.load()
      } catch (e) {
        this.$emit('flash', { text: '保存失败:' + e.message, type: 'err' })
      } finally {
        this.saving = false
      }
    },

    async del(r) {
      if (!confirm('确认删除证书「' + r.name + '」?被站点引用的证书无法删除。')) return
      try {
        await api.delCerts([r.id])
        this.$emit('flash', { text: '已删除', type: 'ok' })
        await this.load()
      } catch (e) {
        this.$emit('flash', { text: '删除失败:' + e.message, type: 'err' })
      }
    },
  },
}
</script>
