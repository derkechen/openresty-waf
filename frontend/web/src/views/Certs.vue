<template>
  <div class="certs-page">
    <div class="toolbar">
      <div class="muted">证书的唯一来源。ACME 申请支持 HTTP-01 / DNS-01 校验;签发后 OM 直接用于本地引擎站点,纳管独立引擎时才会把 PEM 同步到其证书目录。</div>
      <button class="btn" @click="openAdd">申请 / 上传证书</button>
    </div>

    <div class="card table-card">
      <table v-if="rows.length">
        <thead>
          <tr>
            <th style="width: 52px">#</th>
            <th style="width: 160px">名称</th>
            <th style="width: 90px">类型</th>
            <th>域名</th>
            <th style="width: 160px">到期</th>
            <th style="width: 132px">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="r in rows" :key="r.id">
            <td class="muted">{{ r.id }}</td>
            <td><b>{{ r.name }}</b></td>
            <td><span class="tag" :class="r.type === 1 ? 'off' : 'ok'">{{ r.type === 1 ? '上传' : 'ACME' }}</span></td>
            <td class="muted">{{ shortList(parseArr(r.domains)) }}</td>
            <td class="muted">{{ fmtDate(r.expires) }}</td>
            <td>
              <button class="btn ghost sm" @click="openEdit(r)">编辑</button>
              <button class="btn danger sm" @click="del(r)">删除</button>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">还没有证书。点击右上角「申请 / 上传证书」创建,或先手动上传一张已有证书。</p>
    </div>

    <div v-if="show" class="modal-mask" @click.self="show = false">
      <div class="modal cert-modal">
        <h3>{{ editing ? '编辑证书 · ' + (form.name || '#' + form.id) : '申请 / 上传证书' }}</h3>

        <!-- 基本信息 -->
        <section class="sec">
          <div class="sec-t">基本信息</div>
          <div class="grid-2">
            <div class="field">
              <label>证书名称</label>
              <input v-model="form.name" placeholder="如 boyu 通配符证书" />
            </div>
            <div class="field">
              <label>类型</label>
              <select v-model="form.type">
                <option :value="0">ACME 自动申请(Let's Encrypt)</option>
                <option :value="1">上传已有证书</option>
              </select>
            </div>
          </div>
        </section>

        <!-- ACME 申请 -->
        <template v-if="form.type === 0">
          <section class="sec">
            <div class="sec-t">域名<span class="sec-h">一行填一个,通配符用 *.example.com(通配符必须走 DNS-01)</span></div>
            <div v-for="(d, i) in form.domains" :key="'d' + i" class="dyn-row domain-row">
              <input v-model="form.domains[i]" placeholder="example.com" @keyup.enter="onDomainEnter(i)" />
              <button class="icon-btn" :disabled="form.domains.length <= 1" title="删除该域名" @click="removeDomain(i)">✕</button>
            </div>
            <button class="link-btn" @click="addDomain">＋ 添加域名</button>
          </section>

          <section class="sec">
            <div class="grid-2">
              <div class="field" style="margin-bottom: 0">
                <label>邮箱(ACME 注册用)</label>
                <input v-model="form.email" placeholder="you@example.com" />
              </div>
              <div class="field" style="margin-bottom: 0">
                <label>校验方式</label>
                <label class="ck" style="height: 38px">
                  <input type="checkbox" v-model="form.dns_challenge" style="width: auto" /> 使用 DNS-01 校验(推荐,支持通配符 / 内网)
                </label>
              </div>
            </div>
            <p v-if="!form.dns_challenge" class="hint-warn">
              HTTP-01 要求所有域名已解析到本机且 80 端口可从公网访问,不支持通配符。若不确定,请勾选 DNS-01。
            </p>
          </section>

          <section v-if="form.dns_challenge" class="sec">
            <div class="sec-t">DNS 服务商凭据</div>
            <div class="field">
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
            <div class="field">
              <label>DNS 凭据(环境变量)</label>
              <textarea
                v-model="form.dns_credential"
                rows="5"
                spellcheck="false"
                placeholder="每行一个环境变量 KEY=VALUE,选择服务商后会自动填入模板"
              ></textarea>
              <p class="cred-help">
                这里填写的是该 DNS 服务商的 <b>API 凭据</b>,格式为「每行一个环境变量 <code>KEY=VALUE</code>」。
                选择上面的服务商会自动填入官方模板,把 <code>xxx / yyy</code> 换成你自己的密钥即可。
                这些变量会传给内置的 lego 客户端,用于自动添加 TXT 记录完成 DNS-01 验证。
                <a @click="fillTemplate">↻ 重新填入模板</a>
              </p>
            </div>
          </section>
        </template>

        <!-- 上传已有 -->
        <template v-else>
          <section class="sec">
            <div class="field">
              <label>证书 PEM(完整链,含 BEGIN/END CERTIFICATE)</label>
              <textarea v-model="form.crt" rows="5" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"></textarea>
            </div>
            <div class="field" style="margin-bottom: 0">
              <label>私钥 PEM(BEGIN/END PRIVATE KEY)</label>
              <textarea v-model="form.key" rows="5" spellcheck="false" placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----"></textarea>
            </div>
          </section>
        </template>

        <div class="row modal-actions">
          <div class="spacer"></div>
          <button class="btn ghost" @click="show = false">取消</button>
          <button class="btn" :disabled="saving" @click="save">{{ saving ? '提交中…' : '提交' }}</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script>
import { api } from '../api'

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

// lego 支持的 DNS 服务商(与内置 lego 的 --dns 代码一致),分国内 / 国际
const DNS_PROVIDERS = [
  { group: '国内', label: '阿里云 Alibaba Cloud DNS', value: 'alidns' },
  { group: '国内', label: '腾讯云 DNSPod', value: 'tencentcloud' },
  { group: '国内', label: '华为云 Huawei Cloud', value: 'huaweicloud' },
  { group: '国内', label: '百度云 Baidu Cloud', value: 'baiducloud' },
  { group: '国内', label: '火山引擎 Volcano Engine', value: 'volcengine' },
  { group: '国内', label: '西部数码 West.cn', value: 'westcn' },
  { group: '国际', label: 'Cloudflare', value: 'cloudflare' },
  { group: '国际', label: 'Amazon Route 53', value: 'route53' },
  { group: '国际', label: 'Microsoft Azure DNS', value: 'azuredns' },
  { group: '国际', label: 'Google Domains', value: 'googledomains' },
  { group: '国际', label: 'DigitalOcean', value: 'digitalocean' },
  { group: '国际', label: 'Hetzner', value: 'hetzner' },
  { group: '国际', label: 'Linode', value: 'linode' },
  { group: '国际', label: 'Vultr', value: 'vultr' },
  { group: '国际', label: 'GoDaddy', value: 'godaddy' },
  { group: '国际', label: 'Namecheap', value: 'namecheap' },
  { group: '国际', label: 'Name.com', value: 'namedotcom' },
  { group: '国际', label: 'OVH', value: 'ovh' },
  { group: '国际', label: 'Gandi (v5)', value: 'gandiv5' },
  { group: '国际', label: 'Gandi', value: 'gandi' },
  { group: '国际', label: 'INWX', value: 'inwx' },
  { group: '国际', label: 'NS1', value: 'ns1' },
  { group: '国际', label: 'DNS Made Easy', value: 'dnsmadeeasy' },
  { group: '国际', label: 'DNSimple', value: 'dnsimple' },
  { group: '国际', label: 'ClouDNS', value: 'cloudns' },
  { group: '国际', label: 'Bunny', value: 'bunny' },
  { group: '国际', label: 'Oracle Cloud', value: 'oraclecloud' },
  { group: '国际', label: 'ConoHa', value: 'conoha' },
  { group: '国际', label: 'Exoscale', value: 'exoscale' },
  { group: '国际', label: 'PowerDNS', value: 'pdns' },
  { group: '国际', label: 'Rackspace', value: 'rackspace' },
  { group: '国际', label: 'Sakura Cloud', value: 'sakuracloud' },
  { group: '国际', label: 'Vercel', value: 'vercel' },
  { group: '国际', label: 'Akamai EdgeDNS', value: 'edgedns' },
  { group: '国际', label: 'Constellix', value: 'constellix' },
  { group: '国际', label: 'DreamHost', value: 'dreamhost' },
  { group: '国际', label: 'Duck DNS', value: 'duckdns' },
  { group: '国际', label: 'Dyn', value: 'dyn' },
  { group: '国际', label: 'EasyDNS', value: 'easydns' },
  { group: '国际', label: 'Hosting.de', value: 'hostingde' },
  { group: '国际', label: 'Liquid Web', value: 'liquidweb' },
  { group: '国际', label: 'MythicBeasts', value: 'mythicbeasts' },
  { group: '国际', label: 'NIFCloud', value: 'nifcloud' },
  { group: '国际', label: 'Plesk', value: 'plesk' },
  { group: '国际', label: 'reg.ru', value: 'regru' },
  { group: '国际', label: 'RFC2136 (标准 DNS 更新)', value: 'rfc2136' },
  { group: '国际', label: 'Sonic', value: 'sonic' },
  { group: '国际', label: 'Spaceship', value: 'spaceship' },
  { group: '国际', label: 'Stackpath', value: 'stackpath' },
  { group: '国际', label: 'Vscale', value: 'vscale' },
  { group: '国际', label: 'Yandex Cloud', value: 'yandexcloud' },
  { group: '国际', label: 'Yandex PDD', value: 'yandex' },
  { group: '国际', label: 'Zone.ee', value: 'zoneee' },
  { group: '国际', label: 'Zonomi', value: 'zonomi' },
  { group: '国际', label: 'Active24', value: 'active24' },
  { group: '国际', label: 'All-inkl', value: 'allinkl' },
  { group: '国际', label: 'ArvanCloud', value: 'arvancloud' },
  { group: '国际', label: 'Aurora DNS', value: 'auroradns' },
  { group: '国际', label: 'Autodns', value: 'autodns' },
  { group: '国际', label: 'Axelname', value: 'axelname' },
  { group: '国际', label: 'BookMyName', value: 'bookmyname' },
  { group: '国际', label: 'Checkdomain', value: 'checkdomain' },
  { group: '国际', label: 'Civo', value: 'civo' },
  { group: '国际', label: 'Cloud.ru', value: 'cloudru' },
  { group: '国际', label: 'CloudDNS', value: 'clouddns' },
  { group: '国际', label: 'Designate (OpenStack)', value: 'designate' },
  { group: '国际', label: 'Domain Offensive (do.de)', value: 'dode' },
  { group: '国际', label: 'F5 XC', value: 'f5xc' },
  { group: '国际', label: 'Glesys', value: 'glesys' },
  { group: '国际', label: 'IBM Cloud (SoftLayer)', value: 'ibmcloud' },
  { group: '国际', label: 'Internet Initiative Japan', value: 'iij' },
  { group: '国际', label: 'Mittwald', value: 'mittwald' },
  { group: '国际', label: 'MyDNS.jp', value: 'mydnsjp' },
  { group: '国际', label: 'Yandex 360', value: 'yandex360' },
]

// 每个服务商的凭据环境变量模板(换行分隔),选择后自动填入
const DNS_CREDENTIALS = {
  active24: 'ACTIVE24_API_KEY=xxx\nACTIVE24_SECRET=yyy',
  edgedns:
    'AKAMAI_HOST=akab-aaaa.luna.akamaiapis.net\nAKAMAI_ACCESS_TOKEN=akab-12345erty-asvtnu\nAKAMAI_CLIENT_TOKEN=akab-mnbvcxwq1234567\nAKAMAI_CLIENT_SECRET=abcdefghij567890ABCDEFG=',
  alidns: 'ALICLOUD_ACCESS_KEY=your-access-key\nALICLOUD_SECRET_KEY=your-secret-key',
  allinkl: 'ALL_INKL_LOGIN=xxxx\nALL_INKL_PASSWORD=yyyy',
  route53: 'AWS_ACCESS_KEY_ID=your_key_id\nAWS_SECRET_ACCESS_KEY=your_secret_access_key\nAWS_REGION=aws-region\nAWS_HOSTED_ZONE_ID=your_hosted_zone_id',
  arvancloud: 'ARVANCLOUD_API_KEY=your-api-key',
  auroradns: 'AURORA_API_KEY=xxxxx\nAURORA_SECRET=yyyyy',
  autodns: 'AUTODNS_API_USER=username\nAUTODNS_API_PASSWORD=supersecretpassword',
  axelname: 'AXELNAME_NICKNAME=yyy\nAXELNAME_TOKEN=xxx',
  azuredns: 'AZURE_ENVIRONMENT=AzurePublicCloud\nAZURE_CLIENT_ID=your-service-principal-client-id\nAZURE_TENANT_ID=your-service-principal-tenant-id\nAZURE_CLIENT_SECRET=your-service-principal-client-secret',
  baiducloud: 'BAIDUCLOUD_ACCESS_KEY_ID=xxx\nBAIDUCLOUD_SECRET_ACCESS_KEY=yyy',
  bookmyname: 'BOOKMYNAME_USERNAME=xxx\nBOOKMYNAME_PASSWORD=yyy',
  bunny: 'BUNNY_API_KEY=xxxxxxxx-xxxx-xxxx',
  checkdomain: 'CHECKDOMAIN_TOKEN=yoursecrettoken',
  civo: 'CIVO_TOKEN=xxxxxx',
  cloudru: 'CLOUDRU_SERVICE_INSTANCE_ID=ppp\nCLOUDRU_KEY_ID=xxx\nCLOUDRU_SECRET=yyy',
  clouddns: 'CLOUDDNS_CLIENT_ID=xxxx\nCLOUDDNS_EMAIL=you@example.com\nCLOUDDNS_PASSWORD=yyyy',
  cloudflare: 'CLOUDFLARE_DNS_API_TOKEN=1234567890abcdefghijklmnopqrstuvwxyz',
  cloudns: 'CLOUDNS_AUTH_ID=xxxx\nCLOUDNS_AUTH_PASSWORD=yyyy',
  conoha: 'CONOHA_TENANT_ID=xxxx\nCONOHA_API_USERNAME=xxxx\nCONOHA_API_PASSWORD=yyyy',
  constellix: 'CONSTELLIX_API_KEY=xxxx\nCONSTELLIX_SECRET_KEY=yyyy',
  designate: 'OS_AUTH_URL=https://openstack.example.org\nOS_REGION_NAME=RegionOne\nOS_PROJECT_ID=xxxx\nOS_USERNAME=myuser\nOS_PASSWORD=passw0rd',
  digitalocean: 'DO_AUTH_TOKEN=xxxxxx',
  dnsmadeeasy: 'DNSMADEEASY_API_KEY=xxxxxx\nDNSMADEEASY_API_SECRET=yyyyy',
  dnsimple: 'DNSIMPLE_OAUTH_TOKEN=1234567890abcdefghijklmnopqrstuvwxyz',
  dode: 'DODE_TOKEN=xxxxxx',
  dreamhost: 'DREAMHOST_API_KEY=YOURAPIKEY',
  duckdns: 'DUCKDNS_TOKEN=xxxxxx',
  dyn: 'DYN_CUSTOMER_NAME=xxxxxx\nDYN_USER_NAME=yyyyy\nDYN_PASSWORD=zzzz',
  easydns: 'EASYDNS_TOKEN=xxx\nEASYDNS_KEY=yyy',
  exoscale: 'EXOSCALE_API_KEY=xxxx\nEXOSCALE_API_SECRET=yyyy',
  f5xc: 'F5XC_API_TOKEN=xxx\nF5XC_TENANT_NAME=yyy\nF5XC_GROUP_NAME=zzz',
  gandi: 'GANDI_API_KEY=abcdefghijklmnopqrstuvwx',
  gandiv5: 'GANDIV5_PERSONAL_ACCESS_TOKEN=abcdefghijklmno',
  glesys: 'GLESYS_API_USER=xxxxx\nGLESYS_API_KEY=yyyyy',
  godaddy: 'GODADDY_API_KEY=xxxxxxxx\nGODADDY_API_SECRET=yyyyyyyy',
  googledomains: 'GOOGLE_DOMAINS_ACCESS_TOKEN=xxxxxxxxxx',
  hetzner: 'HETZNER_API_TOKEN=xxxxxxxx-xxxx-xxxx-xxxx',
  hostingde: 'HOSTINGDE_API_KEY=xxxxxxxx',
  huaweicloud: 'HUAWEICLOUD_ACCESS_KEY_ID=access-key-id\nHUAWEICLOUD_SECRET_ACCESS_KEY=secret-key\nHUAWEICLOUD_REGION=cn-north-4',
  ibmcloud: 'SOFTLAYER_USERNAME=xxxxx\nSOFTLAYER_API_KEY=yyyyy',
  iij: 'IIJ_API_ACCESS_KEY=xxxx\nIIJ_API_SECRET_KEY=yyyy\nIIJ_DO_SERVICE_CODE=zzzz',
  inwx: 'INWX_USERNAME=xxxx\nINWX_PASSWORD=yyyy',
  linode: 'LINODE_TOKEN=xxxxx',
  liquidweb: 'LWAPI_USERNAME=someuser\nLWAPI_PASSWORD=somepass',
  mittwald: 'MITTWALD_TOKEN=my-token',
  mydnsjp: 'MYDNSJP_MASTER_ID=xxxxx\nMYDNSJP_PASSWORD=xxxxx',
  mythicbeasts: 'MYTHICBEASTS_USERNAME=myuser\nMYTHICBEASTS_PASSWORD=mypass',
  namedotcom: 'NAMECOM_USERNAME=foo.bar\nNAMECOM_API_TOKEN=a379a6f6eeafb9a',
  namecheap: 'NAMECHEAP_API_USER=user\nNAMECHEAP_API_KEY=key',
  nifcloud: 'NIFCLOUD_ACCESS_KEY_ID=xxxx\nNIFCLOUD_SECRET_ACCESS_KEY=yyyy',
  ns1: 'NS1_API_KEY=xxxx',
  oraclecloud: 'OCI_PRIVKEY_FILE=~/.oci/oci_api_key.pem\nOCI_PRIVKEY_PASS=secret\nOCI_TENANCY_OCID=ocid1.tenancy.oc1..secret\nOCI_USER_OCID=ocid1.user.oc1..secret\nOCI_PUBKEY_FINGERPRINT=00:00:00:00:00:00:00\nOCI_REGION=us-phoenix-1\nOCI_COMPARTMENT_OCID=ocid1.tenancy.oc1..secret',
  ovh: 'OVH_ENDPOINT=ovh-eu\nOVH_APPLICATION_KEY=1234567898765432\nOVH_APPLICATION_SECRET=b9841238fe\nOVH_CONSUMER_KEY=256vfsd347245sdfg',
  plesk: 'PLESK_SERVER_BASE_URL=https://myserver.com:8443\nPLESK_USERNAME=xxxxxx\nPLESK_PASSWORD=yyyyyy',
  pdns: 'PDNS_API_URL=http://pdns-server:80/\nPDNS_API_KEY=xxxx',
  rackspace: 'RACKSPACE_USER=xxxx\nRACKSPACE_API_KEY=yyyy',
  regru: 'REGRU_USERNAME=xxxxxx\nREGRU_PASSWORD=yyyyyy',
  rfc2136: 'RFC2136_NAMESERVER=127.0.0.1\nRFC2136_TSIG_KEY=example.com\nRFC2136_TSIG_ALGORITHM=hmac-sha256\nRFC2136_TSIG_SECRET=YWJjZGVmZGdoaWprbG1=',
  sakuracloud: 'SAKURACLOUD_ACCESS_TOKEN=xxxxx\nSAKURACLOUD_ACCESS_TOKEN_SECRET=yyyyy',
  sonic: 'SONIC_USER_ID=12345\nSONIC_API_KEY=4d6fbf2f9ab0fa1169',
  spaceship: 'SPACESHIP_API_KEY=xxxxxxxxxxxxxxxxxxxxx\nSPACESHIP_API_SECRET=xxxxxxxxxxxxxxxxxxxxx',
  stackpath: 'STACKPATH_CLIENT_ID=xxxxx\nSTACKPATH_CLIENT_SECRET=yyyyy\nSTACKPATH_STACK_ID=zzzzz',
  tencentcloud: 'TENCENTCLOUD_SECRET_ID=your-secret-id\nTENCENTCLOUD_SECRET_KEY=your-secret-key',
  vercel: 'VERCEL_API_TOKEN=xxxxxx',
  volcengine: 'VOLC_ACCESSKEY=xxx\nVOLC_SECRETKEY=yyy',
  vscale: 'VSCALE_API_TOKEN=xxxxx',
  vultr: 'VULTR_API_KEY=xxxxx',
  westcn: 'WESTCN_USERNAME=xxx\nWESTCN_PASSWORD=yyy',
  yandex360: 'YANDEX360_OAUTH_TOKEN=your-oauth-token\nYANDEX360_ORG_ID=your-organization-id',
  yandexcloud: 'YANDEX_CLOUD_IAM_TOKEN=base64_iam_token\nYANDEX_CLOUD_FOLDER_ID=folder_id',
  yandex: 'YANDEX_PDD_TOKEN=your-pdd-token',
  zoneee: 'ZONEEE_API_USER=xxxxx\nZONEEE_API_KEY=yyyyy',
  zonomi: 'ZONOMI_API_KEY=xxxxxxxxxxxxxxx',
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
      return safeArr(v)
    },
    shortList(arr) {
      const s = (arr || []).join(', ')
      if (!s) return '-'
      return s.length > 56 ? s.slice(0, 56) + '…' : s
    },
    fmtDate(v) {
      if (!v) return '-'
      const d = new Date(v)
      if (isNaN(d.getTime())) return v
      const p = (n) => String(n).padStart(2, '0')
      return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`
    },
    flashErr(text) {
      this.$emit('flash', { text, type: 'err' })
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

    // ---- DNS 服务商 ----
    onProviderChange() {
      this.fillTemplate()
    },
    fillTemplate() {
      const tpl = DNS_CREDENTIALS[this.form.dns_provider]
      if (tpl) this.form.dns_credential = tpl
    },

    // ---- 打开表单 ----
    openAdd() {
      this.editing = false
      this.form = blankForm()
      this.show = true
    },
    openEdit(r) {
      this.editing = true
      this.form = {
        id: r.id,
        name: r.name || '',
        type: Number(r.type) || 0,
        email: r.email || '',
        dns_challenge: !!r.dns_challenge,
        dns_provider: r.dns_provider || '',
        dns_credential: r.dns_credential || '',
        domains: safeArr(r.domains).length ? safeArr(r.domains).slice() : [''],
        crt: r.crt || '',
        key: r.key || '',
      }
      this.show = true
    },

    // ---- 保存 ----
    async save() {
      const name = (this.form.name || '').trim()
      if (!name) return this.flashErr('请填写证书名称')

      const payload = {
        id: this.form.id,
        name,
        type: Number(this.form.type) || 0,
        dns_challenge: !!this.form.dns_challenge,
        dns_provider: (this.form.dns_provider || '').trim(),
        dns_credential: this.form.dns_credential || '',
        crt: this.form.crt || '',
        key: this.form.key || '',
      }

      if (payload.type === 0) {
        const domains = [...new Set(this.form.domains.map((d) => (d || '').trim().toLowerCase()).filter(Boolean))]
        if (!domains.length) return this.flashErr('至少填写一个域名')
        const bad = domains.find((d) => !/^(\*\.)?[0-9a-z]([0-9a-z-]*[0-9a-z])?(\.[0-9a-z]([0-9a-z-]*[0-9a-z])?)+$/.test(d))
        if (bad) return this.flashErr('域名格式不正确:' + bad)
        payload.domains = JSON.stringify(domains)

        if (!(this.form.email || '').trim()) return this.flashErr('请填写 ACME 注册邮箱')
        payload.email = this.form.email.trim()

        if (payload.dns_challenge) {
          if (!payload.dns_provider) return this.flashErr('请选择 DNS 服务商')
          if (!payload.dns_credential.trim()) return this.flashErr('请填写 DNS 凭据(环境变量)')
        } else {
          payload.dns_provider = ''
          payload.dns_credential = ''
        }
      } else {
        if (!payload.crt.includes('BEGIN CERTIFICATE')) return this.flashErr('证书 PEM 内容不正确')
        if (!payload.key.includes('PRIVATE KEY')) return this.flashErr('私钥 PEM 内容不正确')
        payload.email = this.form.email || ''
      }

      this.saving = true
      try {
        if (this.editing) await api.setCert(payload)
        else await api.addCert(payload)
        this.show = false
        this.$emit('flash', { text: '已提交,正在签发 / 保存证书…', type: 'ok' })
        await this.load()
      } catch (e) {
        this.$emit('flash', { text: '提交失败:' + e.message, type: 'err' })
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

.cert-modal {
  width: 760px;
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

.grid-2 {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
}
@media (max-width: 640px) {
  .grid-2 {
    grid-template-columns: 1fr;
  }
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

.ck {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  color: var(--text);
}

.cred-help {
  color: var(--muted);
  font-size: 12px;
  line-height: 1.6;
  margin: 8px 0 0;
  background: #f8fafc;
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 8px 10px;
}
.cred-help code {
  background: #eef2ff;
  padding: 1px 4px;
  border-radius: 4px;
  font-family: ui-monospace, Menlo, Consolas, monospace;
}
.cred-help a {
  cursor: pointer;
  color: var(--primary);
}

.hint-warn {
  color: var(--warn);
  font-size: 12px;
  margin: 10px 0 0;
}

.modal-actions {
  margin-top: 8px;
}
</style>
