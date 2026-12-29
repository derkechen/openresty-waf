# Anubis 人机验证集成方案

> 状态：**设计阶段（未开始编码）** ｜ 目标仓库：`openresty-waf` ｜ 引擎：TecharoHQ/anubis **v1.29.1**
>
> 配套文档：挑战页定制手册 `docs/anubis-challenge-page.md`（P2.5 产出）、运维手册 `docs/anubis-runbook.md`（P4 产出）。
> 测试产物全部落 `test/`：规范 `test/anubis-test-spec.md`（已备）、报告 `test/anubis-test-report.md`、改进计划 `test/anubis-improvement.md`（测试执行后产出）。
>
> 本文所有关于 Anubis 的行为结论都标注了 `_ref_anubis/` 内的源码证据，实现时不得凭印象改动。
> 开工前的唯一硬门禁：§十二 12.2 的 **G1（`openresty -V` 是否含 gunzip）**——它直接决定挑战页改写的实现路线（主方案 / Plan B / Plan C）。
> §十五 15.2 的 `.gitignore` 冲突**已解决**（`/docs/*` + `!/docs/anubis-*.md`，已实测）。

## 摘要

在 `openresty-waf` 中新增第 4 类防护能力「人机验证」，引擎为 [TecharoHQ/anubis v1.29.1](https://github.com/TecharoHQ/anubis)（Proof-of-Work 挑战，无验证码、不自建 LLM、纯静态单二进制）。

四条核心选型（均已核实源码，见下节证据）：

1. **运行形态**：Anubis 以 **subrequest 认证模式**（`--target=` 置空）运行，绑定 `127.0.0.1:8923`，由 **OM 监督为子进程**（与 `lego` 同构：二进制烘焙进单镜像，策略文件由同步器渲染）。
2. **数据面执行点**：**Lua 驱动**（新增 `nginx/lua/anubis.lua` + 同步器产出 `om_waf/rules/human-<site>.lua`），通过 `ngx.location.capture("/__anubis_check")` 调用 Anubis，而不是原生 `auth_request`。
3. **配置分层**：可按站点生效的参数进 **防护策略**（启停/难度/算法/豁免），只能进程级生效的参数进 **系统设置**（Cookie 属性、密钥、监听地址、fail-open）——严格区分，避免重复出现「UI 暴露但不生效」的字段。
4. **挑战页定制**：Anubis 开源版**不具备**任何挑战页定制能力（见 §一 新增契约行），因此「持久化 + 用户可改 + 实时生效」由 **OpenResty 侧的挑战页反代 + HTML 改写层**实现：挑战页存 SQLite → 同步器渲染到 `om_data` 卷的磁盘文件 → Lua 按 1s TTL 读盘改写。**改完 ≤1 秒生效，零 reload、零重启、容器重建不丢**（见 §6.6）。

改动全部落在既有链路上：`pkg/db` 加字段与两张表 → `pkg/waf/render.go` 加产物 → `pkg/waf/sync.go` 加两个 target 与重启钩子 → `pkg/web` 加路由 → 前端加分区与页面编辑器 → Dockerfile 加烘焙阶段。

---

## 一、Anubis 集成契约（源码核实结论，实现时必须遵守）

| 契约 | 结论 | 证据 |
|---|---|---|
| 进入 subrequest 模式 | `--target=`（空/空白）即 `SubrequestMode=true` | `_ref_anubis/cmd/anubis/main.go:369` |
| 认证端点 | `/.within.website/x/cmd/anubis/api/check`（`APIPrefix` 常量拼接） | `anubis.go:56`、`lib/config.go:214` |
| 需要挑战时 check 返回 | **401**（`PublicUrl` 为空时硬编码；设了 `--public-url` 则返回 307+Location） | `lib/http.go:291-305` |
| DENY 状态码 | 取 `status_codes.Deny`，**默认 200**——必须改为 403，否则被当成"认证通过" | `subrequest-auth.mdx:13-25`、`lib/anubis.go:474` |
| `status_codes` 必填 | `CHALLENGE`/`DENY` 为 0 即校验失败 | `lib/config/config.go:285-306` |
| `bots` 不能为空 | 无规则 → `ErrNoBotRulesDefined`，进程 `log.Fatalf` 直接退出 | `lib/config/config.go:326` |
| check 必需头 | 必须带合法 `X-Real-IP`，否则 500 | `lib/anubis.go` check 前置校验 |
| path 类规则依据 | subrequest 模式读 `X-Original-Uri` / `X-Forwarded-Uri`（缺失则退化 `URL.Path`） | `lib/policy/checker.go:109-125` |
| 未命中规则 | 直接放行（无顶层 `default` 字段）→ 天然支持多站点单实例 | `lib/config/config.go:308-321` |
| 挑战页与资源 | 浏览器可直达 `/.within.website/`（`/` handler 渲染挑战页）与 `/.within.website/x/cmd/anubis/api/pass-challenge` | `lib/config.go:213-215` |
| pass JWT | 含 `policyRule = rule.Hash()`；**改规则会让已通过客户端重新挑战** | `lib/anubis.go` JWT claims |
| 签名密钥 | 不传 `--ed25519-private-key-hex-file` 则每次启动随机 → **重启即作废全部 pass** | `main.go:61-62` |
| 热加载 | 无 fsnotify / 无 SIGHUP → **策略文件变更必须重启进程** | 全仓无相关代码 |
| 算法枚举 | `fast`/`slow`/`sha256`/`hashx`/`argon2id`/`metarefresh`/`preact`；wasm 类走 wazero（纯 Go，静态镜像可用，但 `argon2id` 在非 amd64/arm64 校验很慢） | `lib/challenge/wasm/wasm.go:20-24` |
| 规则可带挑战参数 | `challenge: {difficulty, algorithm}` | `lib/config/config.go:62,212-216` |
| 事件富化 | check 响应带 `X-Anubis-Rule` / `X-Anubis-Action` / `X-Anubis-Status` 头，可用于事件 detail | `lib/anubis.go:286-290` |
| 资源自足 | 全部前端资源 `go:embed`，单二进制无外部依赖 | `lib/config.go:194`（`web.Static`） |
| **挑战页可否定制（OSS）** | **不可**：资源唯一来源是 `//go:embed static`，无文件系统覆盖；`--extract-resources` 只是「导出后退出」的一次性动作，不改变服务来源；`OVERLAY_FOLDER`/`USE_TEMPLATES`/`CHALLENGE_TITLE`/`ERROR_TITLE`/`ASSET_LOOKUP_HEADER` 在文档里都带 `<EO />`（该组件在文件头定义为 `EnterpriseOnly`），且全 Go 源码 grep **零命中** → 属 BotStopper 商业版专有 | `web/embed.go`、`cmd/anubis/main.go:319-328`、`docs/docs/admin/installation.mdx:8-13,72-109`、`docs/docs/admin/botstopper.mdx:226-241` |
| 挑战页内部结构 | templ 渲染：挑战数据与 base_prefix/public_url 以 `templ.JSONScript` **内联在 `<head>`**，`<body id="top">`，另有内联 `<style>` 与绝对路径 `/.within.website/x/cmd/anubis/static/...` 引用 → **整段 head/body 原样搬移即可保持 PoW 流程可用** | `web/index_templ.go:116-136` |
| 解题后回跳语义 | `--public-url` 未设（OSS 默认 `""`）时 `getRedirectUrl()` 返回 `window.location.href` → 打 `pass-challenge?redir=<挑战页URL?redir=原URL>` → `ServeHTTPNext` 对 `redir` 做 302（两跳闭环）。**改写层必须原样透传 3xx 的 `Location`**，否则断链 | `web/js/main.ts:58-68,239-246`、`lib/http.go:510-528` |
| 无 gzip 时的随机拒绝 | `Accept-Encoding` 不含 `gzip` 时以 **1/64 概率**直接返回 DENY 页；而 Anubis 自带 gzip 中间件（含 `gzip` 才压缩）→ 改写链路必须「让上游看到 gzip + 自己解压响应体」 | `lib/http.go:311-315`、`internal/gzip.go:47-53` |
| CSP | OSS 版**不设置自己的 CSP**（仅测试代码注入）→ 注入 inline `<style>/<script>` 不会被响应头拦截 | 全仓 grep 仅 test fixture 命中 |
| 官方镜像 | `ghcr.io/techarohq/anubis`（ko 构建，`defaultBaseImage: cgr.dev/chainguard/static`，二进制在 `/ko-app/anubis`） | `.ko.yaml`、`.github/workflows/docker.yml` |

**Cookie Secure 陷阱（必须规避）**：`http.SetCookie` 无条件使用 `Secure: opts.CookieSecure`（`lib/http.go:175`），默认 `true`。若站点仅监听 HTTP，浏览器会丢弃该 Cookie → **无限挑战循环**。因此策略强制模式下遇到非 HTTPS 请求需按 `require_https` 短路（见 §5.3），并在 UI 说明「人机验证要求 HTTPS」。

---

## 二、架构与数据流

```
                    SQLite(唯一数据源)
                 WafPolicy(challenge_*)  AnubisConfig(全局,单行)
                          │                    │
                          ▼                    ▼
   pkg/waf.Sync(node)  ← Render ──────────────┘
        │
        ├─ ConfigDir(/opt/om/nginx/lua)/om_waf/rules/human-<site>.lua   ┐
        ├─ ConfigDir/om_waf/rules/cc-*.lua / custom-*.lua（既有）        ├ index.txt(字母序)
        ├─ ConfigDir/om_waf/index.txt                                    ┘
        └─ AnubisDir(/opt/om/data/anubis)/policy.yaml   ← 新增 target
        │
        ├─(指纹变化)→ reload openresty → worker init_worker 重新 load 规则
        └─(指纹变化)→ anubisFn() → pkg/anubis.Ensure():按 args+policy 哈希重启进程
                          │
 请求 → access_by_lua(require("waf").run())
        → cc-* → custom-* → human-<site>.lua → anubis.lua
             ├ host 限域/豁免/非 HTTPS/WebSocket → return false（放行）
             ├ capture /__anubis_check → Anubis:8923 /api/check
             │     2xx → 放行
             │     401 → enforce: 307 → /.om-challenge/?redir=<原 URL>（浏览器解 PoW）
             │           │        └ page_rewrite=off 时退回直连 /.within.website/?redir=...
             │           observe: 记事件后放行
             │     403 → 记事件 → RULE_BLOCK（走既有 ctx.block）
             │     其它/不可达 → fail_open 放行（默认）或阻断
             └ 事件写 waf_events.log（category=human，action=challenge|block）

挑战页请求（page_rewrite != off）：
  GET /.om-challenge/?redir=...  → content_by_lua_file challenge_page.lua
       ├─ capture /__anubis_page（内部反代 Anubis `/`，Accept-Encoding: gzip + gunzip）
       ├─ 3xx → 同源校验后透传 Location（完成 redir 闭环 + 关闭开放重定向）
       ├─ 200 → 提取 <head>/<body> 两段 → 填入用户模板（SQLite 真相 → 磁盘文件 → 1s TTL 缓存）
       └─ 任一步异常 → 原样输出 Anubis HTML（定制失败绝不影响可用性）
  GET /.om-challenge/assets/*    → alias /opt/om/data/human/assets/（文件系统直读，改完即时生效）
```

浏览器解完挑战 → `/.within.website/x/cmd/anubis/api/pass-challenge`（经 `location ^~ /.within.website/` 直达 Anubis，**不改写**——它是 API 而非页面）→ 下发 pass Cookie → 302 回 `redir` 原 URL → 后续请求 check 返回 200。

---

## 三、为什么选这套（已否决方案）

| 备选 | 否决理由 |
|---|---|
| 原生 `auth_request` + `error_page 401` | 启停/绑定变更需要重渲染全部站点 conf 并 reload；无法 fail-open（Anubis 挂 = 整站 500）；无法做「观察模式」；不产生 `waf_events.log`，态势页看不到人机验证；绕开 `index.txt` 热加载体系 |
| Anubis 作全站前置反代（`--target` 指向真实上游） | 与 OM 的 site/upstream/location 模型重复且冲突（静态站、SPA try_files、WebSocket、缓存、HSTS 都要在 Anubis 侧重做），破坏「OM 是唯一数据源」 |
| 每站点一个 Anubis 实例 | 进程数随站点线性增长，端口/生命周期管理成本远超收益；官方文档明确同一实例可服务多站点（策略与 Host 无关） |
| 纯 Lua 自研 PoW | 重造轮子，失去 Anubis 的 bot 规则生态（`(data)/bots/*` 导入、WEIGH、honeypot、CEL）；OpenResty 无内置 sha256/argon2，需额外引依赖 |
| 用 Anubis 策略表达豁免（CEL） | 难度/算法可按 host 写在策略里，但「观察模式」「非 HTTPS 短路」「WebSocket/OPTIONS 跳过」「fail-open」是 nginx 侧行为，CEL 表达不了；豁免放 Lua 才闭环 |
| fork Anubis 改 templ 模板实现挑战页定制 | 破坏「单镜像 + 上游可跟进」策略：templ 需代码生成、每次升级需 rebase；而定制挑战页本质是表现层关注点，放在 OpenResty 侧改写层零上游分叉、可整体关掉回滚 |
| 用 `--extract-resources` 让 Anubis 从磁盘 serve 自定义页 | 该 flag 只是「导出后 return」的一次性动作（`main.go:319-328`），服务来源仍是 embed.FS，**不成立** |
| 挑战页用 `sub_filter` 做 nginx 层替换 | `sub_filter` 只能替换字面量、无法搬移 `<head>`/`<body>` 整段结构，且与 Anubis 的 gzip 响应冲突（需 `proxy_set_header Accept-Encoding ""`，进而触发 1/64 随机 DENY）；Lua 改写可精确控制且能回退 |
| 挑战页 HTML 直接进 SQLite 由 Lua 读库 | Lua 侧无 SQLite 驱动（项目只用共享内存与文件），必须走「Go 渲染到磁盘 + Lua 读盘」这一既有范式 |

---

## 四、数据模型变更

### 4.1 `pkg/db/waf.go` — `WafPolicy` 新增字段

```go
// 人机验证(Anubis PoW 挑战)。Mode 为三态而非 bool,把"观察不改行为"作为一等公民,
// 避免"enabled 但参数为空"的歧义组合。
ChallengeMode      string `gorm:"type:varchar(16);default:off" json:"challenge_mode"`      // off|observe|enforce
ChallengeDifficulty int   `json:"challenge_difficulty"`                                     // 0 = 沿用全局默认
ChallengeAlgorithm string `gorm:"type:varchar(16)" json:"challenge_algorithm"`             // "" = 沿用全局默认
ChallengeExemptPaths string `gorm:"type:text" json:"challenge_exempt_paths"`               // 每行一条,前缀匹配,末尾 * 为通配
ChallengeExemptUA    string `gorm:"type:text" json:"challenge_exempt_ua"`                  // 每行一条正则(忽略大小写)
ChallengeExemptIP    string `gorm:"type:text" json:"challenge_exempt_ip"`                  // 每行一条 IP 或 CIDR
```

GORM `AutoMigrate` 自动加列，无需手写迁移。

### 4.2 `pkg/db/anubis.go`（新文件）— 全局单行配置

```go
// AnubisConfig 是人机验证引擎的进程级配置。只有 SQLite 里存不下的东西才留常量:
// Anubis 的监听地址必须与 nginx upstream 一致,故由本表渲染 conf/anubis.conf 而非写死。
type AnubisConfig struct {
    Model                 // 约定只有一行(ID=1)
    Enabled          bool   `json:"enabled"`            // 是否由 OM 托管启动进程
    Managed          string `gorm:"type:varchar(16);default:managed" json:"managed"` // managed|external|disabled
    Binary           string `gorm:"type:varchar(256)" json:"binary"`      // 默认 /opt/om/bin/anubis
    Bind             string `gorm:"type:varchar(64)" json:"bind"`         // 默认 127.0.0.1:8923
    MetricsBind      string `gorm:"type:varchar(64)" json:"metrics_bind"` // 默认 127.0.0.1:9091,避免与 OM 冲突
    PolicyPreset     string `gorm:"type:varchar(16);default:minimal" json:"policy_preset"` // minimal|default
    DefaultDifficulty int   `json:"default_difficulty"` // 默认 4(Anubis 官方默认)
    DefaultAlgorithm string `gorm:"type:varchar(16)" json:"default_algorithm"` // 默认 fast
    CookieExpiration string `gorm:"type:varchar(16)" json:"cookie_expiration"` // 默认 168h(Go duration)
    CookieSecure     bool   `json:"cookie_secure"`      // 默认 true
    CookieSameSite   string `gorm:"type:varchar(16)" json:"cookie_same_site"` // None|Lax|Strict|Default,默认 None
    CookieHttpOnly   bool   `json:"cookie_http_only"`   // 默认 false(挑战页 JS 需要)
    RequireHttps     bool   `json:"require_https"`      // 默认 true:非 HTTPS 不下发挑战,防无限循环
    FailOpen         bool   `json:"fail_open"`          // 默认 true:Anubis 不可达时放行
    LogLevel         string `gorm:"type:varchar(16)" json:"log_level"`    // 默认 INFO
    KeyPath          string `gorm:"type:varchar(256)" json:"key_path"`    // 默认 /opt/om/data/anubis_ed25519.hex

    // 挑战页定制(见 §6.6)。这三项只影响 OpenResty 侧的改写层,**不进入 Anubis 启动参数
    // 也不影响 policy.yaml**,故 pkg/anubis 的 desired 指纹不变 → 改它们不会重启 Anubis。
    PageRewrite      string `gorm:"type:varchar(16);default:native" json:"page_rewrite"` // off|native|custom
    PageSync         string `gorm:"type:varchar(8);default:db" json:"page_sync"`         // db|disk:挑战页内容的真相源
    PageCacheTtl     int    `json:"page_cache_ttl"`                        // 默认 1(秒),worker 本地缓存 TTL
}

// Get 读取单行配置,不存在则按上述默认值创建(幂等,供 render/proc 两侧调用)。
func (t *AnubisConfig) Get() error
func (t *AnubisConfig) Save() error
```

注册到 `db.InitDB` 的 AutoMigrate 列表（`pkg/db/db.go`）。

### 4.3 `pkg/db/waf.go` — `WafEvent` 复用

`Category`/`Action`/`SourceKey` 已够用，无需加列。人机验证事件：`category=human`、`level=medium`、`action=challenge`（下发挑战）/`block`（DENY）/`observe`（观察模式记录，用 detail 区分）。

### 4.4 `pkg/db/anubis.go` — 新表 `WafChallengePage`（挑战页持久化）

```go
// WafChallengePage 是人机挑战页的用户可编辑内容。SiteId=0 表示全局默认页,
// 站点未单独配置时回落到它——避免每个站点都要重复定制。
// SQLite 是唯一真相源,磁盘文件与 Lua 缓存都是派生态(见 §6.6):
// 因此误删文件、容器重建、甚至换机器都能由 SyncPages() 完整还原。
type WafChallengePage struct {
    Model
    SiteId   uint   `gorm:"uniqueIndex:idx_page_site" json:"site_id"` // 0 = 全局默认页
    Enabled  bool   `json:"enabled"`                 // false = 该站点不定制,回落全局页
    Mode     string `gorm:"type:varchar(16);default:native" json:"mode"` // native|custom
    Title    string `gorm:"type:varchar(128)" json:"title"`    // native:替换 <title>
    HeadHtml string `gorm:"type:text" json:"head_html"`       // native:注入 </head> 前(link/style/meta)
    BodyTop  string `gorm:"type:text" json:"body_top"`        // native:注入 Anubis 原始主体之前
    BodyFoot string `gorm:"type:text" json:"body_foot"`       // native:注入 </body> 前(版权/备案号)
    Css      string `gorm:"type:text" json:"css"`             // 内联 <style>,置于 Anubis 自带样式之后以能覆盖
    Template string `gorm:"type:text" json:"template"`        // custom:整页 HTML,含 {{ANUBIS_HEAD}}/{{ANUBIS_BODY}}
    Remark   string `gorm:"type:varchar(256)" json:"remark"`
}

func (t *WafChallengePage) List() error                 // 全部页面(供 SyncPages)
func (t *WafChallengePage) GetBySite(siteId uint) error // 不存在返回 gorm.ErrRecordNotFound
func (t *WafChallengePage) Save() error                 // upsert by site_id
func (t *WafChallengePage) DeleteBySite(siteId uint) error
```

注册到 `db.InitDB` 的 AutoMigrate 列表。**字段与生效路径严格对应**：`Mode=custom` 时 `Title/HeadHtml/BodyTop/BodyFoot/Css` 均不参与渲染（前端隐藏而非“存了不生效”）；`Mode=native` 时 `Template` 不参与渲染。

---

## 五、渲染产物

### 5.1 `pkg/waf/render.go` 改动

`Render` 签名增加 `acfg db.AnubisConfig`（`Sync` 里 `(&db.AnubisConfig{}).Get()` 后传入）。`renderedFile` 增加 `Anubis bool`（与既有 `Cert bool` 同构，指向 `AnubisDir`）。

> **挑战页故意不进 `Render`/`Fingerprint`**：指纹变会触发 `reload openresty`，而挑战页只是磁盘 HTML，不需要 reload 就能生效。把它纳进指纹会让「改一下文案 → 全量 nginx reload」，直接违背实时生效要求。因此页文件由独立的 `pkg/waf/pages.go`（见 §5.4）写，不入 `index.txt`、不参与 `cleanup` 的 lua prune 范围。

在既有 `for _, b := range bindings` 循环内（`pol.Enabled` 且 `b.Enabled` 且站点有域名）追加：

```go
if mode := normalizeChallengeMode(pol.ChallengeMode); mode != "off" {
    files = append(files, renderedFile{
        Rel:  "om_waf/rules/human-" + itoa(site.ID) + ".lua",
        Data: []byte(renderHumanRule(site.ID, domains, pol, acfg)),
    })
}
```

循环外，用 `challengeSpecs`（下面 5.2 的输入）渲染策略文件；`bots` 至少含一条兜底 `ALLOW`，保证 Anubis 不因空规则集退出：

```go
files = append(files, renderedFile{Rel: "policy.yaml", Data: renderAnubisPolicy(specs, acfg), Anubis: true})
```

`index.txt` 生成逻辑不变（仍只收集 `om_waf/rules/*.lua`）；**字母序 `cc-` < `custom-` < `human-` 恰好实现「CC → 自定义规则 → 人机验证」的执行次序**，这是有意依赖的既有性质，需在 `index.txt` 注释与 `render.go` 注释中写明，避免日后改名破坏。

`Fingerprint` 无需改逻辑，但要给 `Anubis` 分支加 key 前缀（`anubis:` + rel），与 `acme:` 同构，防止相对路径碰撞。`cleanup` 增加 `pruneDir(anubisTarget, ".", keepAnubis, false)`——只 prune 同步器管理的文件名（`policy.yaml`、`policy.yaml.lastgood` 不在 prune 范围内，需让 `pruneDir` 接受白名单或仅 prune `policy.yaml*`；采用**白名单**：同步器只允许删除自己声明过的 `policy.yaml`）。

> **实施纠正（比原稿更安全）**：最终**不对 anubis/nginx 两个 target 做 prune**（`pkg/waf/sync.go` 的 `cleanup` 里显式注释掉并写了理由）：
> 两者各自只有一份固定名产物（`policy.yaml` / `anubis.conf`），**每次本地引擎同步都全量重写**，不存在“声明过但已不再下发”的漂移；
> 而一旦 prune，就会连带误删同目录的 `policy.yaml.lastgood`（keep-last-good 依赖它），
> 更严的是 `anubis.conf` 被删后 `nginx.conf` 的 `include anubis.conf;` 会直接让 `nginx -t` 失败——
> **一个收敛旧文件的动作能把 nginx 拒之门外**。原稿的白名单本意（“只删自己声明过的”）仍成立，只是它
> 在当前产物集下等价于“什么都不删”；若将来 AnubisDir 出现可变数量产物（如每站点一份），必须回来重评本句。

### 5.2 新文件 `pkg/waf/anubis_render.go`

单一真源：策略文件与 Lua 规则都从这里派生。

```go
type challengeSpec struct {
    SiteId     uint
    Domains    []string  // 已归一化:去掉 "*." 前缀,记 wildcard 标记
    Wildcard   map[string]bool
    Mode       string    // observe|enforce
    Difficulty int       // 已回落全局值
    Algorithm  string    // 已回落全局值,且白名单校验
    ExemptPaths []string
    ExemptUA    []string
    ExemptIP    []string
}

func challengeSpecs(bindings []db.WafSiteBinding, siteList []db.Site,
    policies map[uint]db.WafPolicy, acfg db.AnubisConfig, node db.WafNode) []challengeSpec
```

- 排序 `SiteId` 升序，保证指纹稳定。
- 难度回落顺序：`pol.ChallengeDifficulty` → `acfg.DefaultDifficulty` → `4`；范围裁剪到 `[1,12]`。
- 算法回落：`pol.ChallengeAlgorithm` → `acfg.DefaultAlgorithm` → `fast`；必须命中白名单 `{fast,slow,sha256,hashx,argon2id,metarefresh,preact}`，否则回落 `fast` 并 `log.Warnf`（前端 select 已限制，这里是后端二次防线）。

`renderAnubisPolicy(specs, acfg)` 输出（YAML 用 `json.Marshal` 生成的双引号字符串做值转义，站点域名来自用户输入，必须转义）：

```yaml
# 由 openresty-manager 同步器生成,请勿手工编辑;修改在后台「防护策略」页。
status_codes:
  CHALLENGE: 401
  DENY: 403
bots:
  # (可选) acfg.PolicyPreset == "default" 时输出,必须排在最前:
  #   官方默认策略含搜索引擎 ALLOW 与恶意 bot DENY,先于本站 CHALLENGE 命中。
  - import: (data)/meta/default-config.yaml
  - name: "om-challenge-site-7"
    description: "managed by openresty-manager (site 7)"
    expression: 'host == "www.example.com" || host.endsWith(".example.com")'
    action: CHALLENGE
    challenge:
      difficulty: 4
      algorithm: "fast"
  - name: "om-default-allow"
    description: "fallback; Anubis requires a non-empty bots list"
    expression: 'true'
    action: ALLOW
```

- 域名 → CEL：精确域 `host == "d"`；通配 `*.d` → `host.endsWith(".d")`；同站点多域名用 `||` 连接，全部走 `jsonQuote`。
- `observe` 与 `enforce` 在策略文件里**产出相同规则**（观察模式的差异只体现在 Lua 是否下发 307）。
- 若 `specs` 为空：只输出 `status_codes` + `om-default-allow`（保证 `bots` 非空），进程仍可运行但不挑战任何人。

### 5.3 `renderHumanRule` 产物（`om_waf/rules/human-<site>.lua`）

```lua
-- [openresty-manager] 人机验证(Anubis)站点规则,请勿直接编辑;修改在后台「防护策略」页。
local anubis = require("anubis")
return anubis.check({
    source        = "om_waf/rules/human-7.lua",
    site_id       = 7,
    mode          = "enforce",          -- observe | enforce
    domains       = { "www.example.com", ".example.com" },  -- 前导点表示通配
    require_https = true,
    challenge_uri = "/.om-challenge/", -- 由 renderHumanRule 依 acfg.PageRewrite 内联:
                                        --   off → "/.within.website/"(不接管页面)
                                        --   native/custom → "/.om-challenge/"
    page_key      = "global",          -- 对应磁盘页文件名: 站点有定制则 "site-7",否则 "global"
    fail_open     = true,
    exempt_paths  = { "/.well-known/", "/robots.txt", "/api/webhook*" },
    exempt_ua     = { "googlebot", "bingbot" },
    exempt_ip     = { "10.0.0.0/8" },
})
```

`domains` 自限域沿用 `renderCCRule` 的匹配写法（等价 `wrapCustomRule` 的 guard），使 `human-*.lua` 在多站点共用引擎时互不干扰。

`challenge_uri` / `page_key` 都是**渲染期内联字面量**（非运行时查表），保持 Lua 侧零额外 IO；`PageRewrite` 变更会改变 `human-*.lua` 内容 → 指纹变 → 正常 reload（低频运维动作，可接受）。

### 5.4 新文件 `pkg/waf/pages.go` — 挑战页落盘（幂等、零 reload）

```go
// SyncPages 把 SQLite 里的挑战页渲染到磁盘。与规则同步解耦:不算指纹、不 reload、不重启 Anubis。
// 调用点:保存/删除页面的 API(同步调用,返前置生效保证)、启动 RebuildAll、cron 兜底还原。
func SyncPages() error
```

产物布局（均在 `om_data` 卷内，容器重建不丢）：

```
/opt/om/data/human/pages/global.html     -- 全局默认页
/opt/om/data/human/pages/site-<id>.html  -- 站点定制页
/opt/om/data/human/pages/index.lua       -- { ["site-7"]=1, global=1 } 存在位表,供 Lua 一次 read 完成回退判定
/opt/om/data/human/assets/               -- 用户自己的 logo/css/字体(alias 直接静态服务,无需同步)
```

- 写入采“内容不变则不写盘”（先读旧文件比字节）→ 重复保存/cron 空转不产生 IO，也不刷新 mtime。
- 临时文件 + `os.Rename` 原子替换，避免 Lua 读到半截 HTML。
- `PageSync == "disk"` 时：**仅在目标文件不存在时播种**（写一份当前 DB 内容），已存在则跳过——用户可直接挂卷编辑 HTML 而不被覆盖。
- `PageSync == "db"` 时（默认）：DB 内容总是覆盖磁盘，UI 是唯一编辑入口。
- 删除站点定制页后必须同步删除对应 `.html`（否则旧页仍会被命中），从 `List()` 结果取并集做差集 prune（只 prune `pages/` 下的 `*.html` 与 `index.lua`）。
- `acfg.PageRewrite == "off"` 时 `SyncPages` 直接返回 nil（不产出任何文件），与 §6.1 的 `challenge_uri` 回落一致。

---

## 六、数据面改动

### 6.1 新文件 `nginx/lua/anubis.lua`

对外只有 `check(opts)`，返回 `false`（放行/继续）或 `waf.RULE_BLOCK, detail`。

```lua
local waf = require("waf")     -- 复用 ctx 与事件写入
local CHECK_URI  = "/__anubis_check"
local _M = {}
```

> 不再有 `CHALLENGE` 常量——跳转目标改为 `opts.challenge_uri`（由 §5.3 渲染期内联），`page_rewrite=off` 时它是 `/.within.website/`，否则是 `/.om-challenge/`。

执行顺序（任一短路即 `return false`，且短路原因写 `detail` 便于排障）：

1. **限域**：`waf.toLower(ngx.var.host)` 未命中 `opts.domains` → `return false`。
2. **模式**：`mode` 非 `observe`/`enforce` → `return false`。
3. **HTTPS**：`opts.require_https and ngx.var.scheme ~= "https"` → `waf.log_event("skip_insecure_scheme")` 一次（受单请求闸门约束）→ `return false`。*理由见 §1 Cookie Secure 陷阱。*
4. **协议类豁免（内置，不可配）**：`ngx.var.http_upgrade` 非空（WebSocket/grpc-web 握手）、`ngx.var.request_method == "OPTIONS"`（CORS 预检，浏览器无法解 PoW）→ `return false`。
5. **豁免表**：`exempt_paths`（前缀，末尾 `*` 去星当前缀）、`exempt_ua`（`ngx.re.find(ua, pat, "io")`，`pcall` 包裹非法正则并 `ngx.log(ngx.WARN)` 一次）、`exempt_ip`（内置 `ip_in_cidr`：IPv4 转 32 位整数按掩码比较；IPv6 用十六进制前缀比较）。
6. **子请求**：
   ```lua
   local res = ngx.location.capture(CHECK_URI, {
       method = ngx.GET,
       vars   = { anubis_orig_uri = ngx.var.request_uri or ngx.var.uri },
   })
   ```
   `res` 为 `nil` 或 `res.status` 为假 → 视为不可达。
7. **判定**：
   - `200..299` → `return false`（Anubis 已放行）。
   - `401` → `mode == "observe"`：`waf.log_event(detailOf(res, "observe"), "challenge")`；`return false`。
     `mode == "enforce"`：`waf.log_event(detailOf(res, "challenge"), "challenge")`，然后
     ```lua
     local redir = ngx.var.scheme .. "://" .. (ngx.var.http_host or ngx.var.host)
                 .. (ngx.var.request_uri or ngx.var.uri)
     return ngx.redirect((opts.challenge_uri or "/.within.website/")
                        .. "?redir=" .. ngx.escape_uri(redir), 307)
     ```
     307 保留方法与请求体（表单 POST 解完挑战能原样重放）。
   - `403`（或其它 `>=400` 且非 401 且 Anubis 明确返回）→ `return _M.RULE_BLOCK, detailOf(res, "deny")`；由 `waf.run()` 统一写事件并 `ctx.block()`。
   - **不可达 / 5xx / 超时** → `fail_open`：`waf.log_event("anubis_unavailable:" .. tostring(st), "challenge")` 后 `return false`；`fail_open == false` 时 `return _M.RULE_BLOCK, "anubis_unavailable"`。`fail_open` 由 `renderHumanRule` 从全局配置内联为字面量（保持 Lua 侧无额外 IO）。
8. `detailOf(res, kind)`：拼 `kind .. ":" .. (res.header["X-Anubis-Rule"] or "") .. "/" .. (res.header["X-Anubis-Action"] or "")`，截断到 512（`write_event` 内已截断，这里再保底）。

**注意**：`check` 内的 `ngx.redirect` 在 `access_by_lua` 合法（`_M.run` 特意不用 `pcall`，`ngx.exit` 类错误会正常终止请求，与既有 `ctx.block` 语义一致）。

### 6.2 新文件 `nginx/conf/anubis_locations.conf`（静态，镜像内烘焙）

```nginx
# 人机验证(Anubis)接缝。静态包含于每个站点 server,不随策略启停变化,
# 因此调整策略只需 nginx reload 之外的 worker 重载(见 om_waf/index.txt)。

location = /__anubis_check {
    internal;
    set $anubis_orig_uri "";
    proxy_pass http://anubis_backend/.within.website/x/cmd/anubis/api/check;
    proxy_http_version 1.1;
    proxy_set_header Host              $http_host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Original-Uri    $anubis_orig_uri;
    proxy_set_header Content-Length    "";
    proxy_pass_request_body            off;
    proxy_connect_timeout 500ms;
    proxy_read_timeout    2s;
    proxy_send_timeout    2s;
    proxy_next_upstream   off;
    access_log off;
}

# 挑战页 / JS / wasm / pass-challenge 回调,必须对浏览器开放。
# 注意:此处必须直通 Anubis,不能改写——它同时提供静态资源与 pass-challenge API。
location ^~ /.within.website/ {
    proxy_pass http://anubis_backend;
    proxy_http_version 1.1;
    proxy_set_header Host              $http_host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Content-Length    "";
    proxy_pass_request_body            off;
    proxy_read_timeout    30s;
    access_log off;
}

# ---- 以下为挑战页定制层(§6.6)。page_rewrite=off 时没有任何入口指向它们,零开销 ----

# 取原始挑战页。单独一个 internal location 而非直接 proxy_pass,是为了让
# “让上游看到 gzip”与“给下游返解压后的明文”两个矛盾需求同时成立。
location = /__anubis_page {
    internal;
    proxy_pass http://anubis_backend/;
    proxy_http_version 1.1;
    proxy_set_header Host              $http_host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Accept-Encoding   "gzip";   # 避开 1/64 随机 DENY(§一 gzip 行)
    proxy_pass_request_body             off;
    proxy_set_header Content-Length     "";
    gunzip on;                                     # 解压给 Lua 改写;需 P0 验证模块存在
    proxy_connect_timeout 500ms;
    proxy_read_timeout    5s;
    proxy_next_upstream   off;
    access_log off;
}

# 对外可见的挑战页入口。不 include waf_access.conf → 不会递归触发人机验证。
location ^~ /.om-challenge/ {
    content_by_lua_file /opt/om/nginx/lua/challenge_page.lua;
}

# 用户自己的 logo/字体/额外 CSS:文件系统直读,放上去就能引用,无需同步。
location ^~ /.om-challenge/assets/ {
    alias /opt/om/data/human/assets/;
    access_log off;
}
```

这些 location 都**不** `include waf_access.conf` → 子请求与挑战资源不会再次触发 WAF，天然无递归。`^~` 保证优先于站点自身 `location /`；nginx 前缀匹配取最长串，`/.om-challenge/assets/` 因此自然优先于 `/.om-challenge/`，书写顺序无关。

### 6.3 `nginx/conf/nginx.conf`

在 `include upstreams/*.conf;` 之后加一行：

```nginx
include anubis.conf;
```

`anubis.conf` 由 **Go 渲染**（`util.NginxDir + "conf/anubis.conf"`）：

```nginx
upstream anubis_backend {
    server 127.0.0.1:8923 max_fails=0;
    keepalive 32;
}
```

- 由 `Managed == "external"` 时把 `server` 换成用户填写的外部地址，`Enabled == false` 时输出 `server 127.0.0.1:8923 down;`（保持 upstream 名存在，`nginx -t` 不会因未知 upstream 失败）。
- `pkg/ngx/template.go` 的 `srv_tpl` 在 `include acme_challenge.conf;` 后加 `include anubis_locations.conf;`。该改动由启动时 `RebuildAll()` 自动重渲染全部站点 conf 并 reload，无需迁移脚本。
- `getOmConfig/setOmConfig` 的 `readConfig/saveConfig` 增加 `Anubis` 字段？ **不做**——全局参数走 §7 的结构化接口（避免把 YAML/upstream 文本编辑暴露给用户造成 `nginx -t` 失败）。

### 6.4 `nginx/lua/waf.lua` 三处改动

1. `write_event(source, detail, action)` 增加第三参（默认 `"block"`），JSON 里 `action = action or "block"`。
2. 导出事件入口，供派生规则在中途记录（`_M.run` 已在执行每条规则前设好 `ctx._current_source`，无需规则自己传 source）：
   ```lua
   -- 供派生规则(如人机验证)在返回 RULE_BLOCK 之前记录事件。
   -- 沿用 ctx._current_source 与单请求一次写闸门(ctx._event_written)。
   function _M.log_event(detail, action)
       write_event(ctx and ctx._current_source or "waf.lua", detail, action)
   end
   ```
3. **`_M.on_log()` 增加子请求守卫**（见 §8 必须修复项）。

### 6.5 `nginx/lua/om.lua`

`_M.log()` 首行增加 `if ngx.var.is_subrequest == "1" then return end`（§8）。

### 6.6 挑战页持久化、用户自定义与实时生效

对应需求：“部署后要允许持久化人机挑战的挑战页，用户自行修改挑战页后可以实时生效”。三层满足：

| 要求 | 手段 |
|---|---|
| 持久化 | 内容存 `WafChallengePage`（SQLite，随 `om_data` 卷）+ 派生态落 `<data>/human/pages/`；镜像重建、容器升级、文件误删均能还原 |
| 用户自改 | UI 编辑器（§10.4）为唯一常规入口；`page_sync=disk` 时可直接编辑挂载卷里的 HTML（只播种不覆盖） |
| 实时生效 | 磁盘文件 + worker-local 缓存 TTL（默认 1s）→ **零 reload、零重启、零等待 Anubis** |

**生效延迟的确切语义**：上界 = `page_cache_ttl`（默认 1 秒）。OpenResty 各 worker 独立，没有跳 worker 广播原语；1s TTL 是“实时”与“每请求读盘”的折中（页体只几 KB，实际 IO 开销极低）。`page_cache_ttl=0` 表示每请求读盘，仅供排障。UI 必须明写“保存后约 1 秒内全面生效”，避免“不生效”误解。

**新文件 `nginx/lua/challenge_page.lua`**（仅 `/.om-challenge/` 引用，`content_by_lua_file`）：

1. 取 `ngx.var.arg_redir`，仅接受同源绝对 URL 或以 `/` 开头的相对路径，否则丢弃——**顺带关闭 Anubis `redir` 参数的开放重定向面**。
2. `ngx.location.capture("/__anubis_page", { headers = { ["Accept-Encoding"] = "identity" }, vars = { anubis_page_args = ... } })`，透传 `?redir=` 等原始 query。该 `headers` 是告诉 **nginx 自己**“给我解压后的”；而 conf 里的 `proxy_set_header Accept-Encoding "gzip"` 保证 **Anubis 看到的是 gzip** → 两个矛盾需求同时成立。
3. `res.status` 为 3xx → 取 `res.header.Location`，同源校验后 `ngx.redirect(loc, res.status)` 透传。**必须透传**：`pass-challenge` 的两跳闭环依赖它（§一「解题后回跳语义」），吞掉就是挑战略死循环。
4. 非 200 → 原样输出 `res.body` 与状态码（Anubis 的 DENY/错误页不在 v1 定制范围）。
5. 选页：先 `site-<id>.html`，不存在则 `global.html`（靠 `index.lua` 存在位表一次 read 判定，避免每请求多次 `stat`），两者都无 → 原样输出。
6. 改写（两种模式）：
   - `native`（默认，稳健）：**只插入，不删除**——在 `</head>` 前依次插入用户 `head_html` 与 `<style>css</style>`，替换 `<head>` 里的 `<title>` 文本，在 `<body ...>` 开标签后插 `body_top`，在 `</body>` 前插 `body_foot`。**必须保留原 `<head>` 内的全部 `templ.JSONScript`**（`anubis_challenge`/`anubis_version`/`anubis_base_prefix`/`anubis_public_url`）与 PoW 入口脚本 `main.mjs` 引用——这是 PoW 能跑的唯一前提。
     > **实测纠正（原稿写 `bench.mjs`）**：挑战页的入口是 `lib/challenge/proofofwork/proofofwork.templ:15` 的 `<script id="anubis-main" defer type="module" src="…/static/js/main.mjs?cacheBuster=…">`；`bench.mjs` 只出现在 `web/index.templ:152`（`/~benchmark` 调试页），不在这条链路上。
     > **实测纠正（`title` 语义）**：页面里**可见**的大标题 `<h1 id="title">` 归 Anubis JS 所有（`web/js/main.ts:114,131` 做 `title.innerHTML = titleMsg` 反复改写），因此 `title` 字段只能改浏览器标签页标题；静态改那个 `<h1>` 会被运行时覆盖。要换可见标题请用 `custom` 模式，或 `css` 里 `#title{display:none}` + `body_top` 自带标题。该 `<h1>` 节点本身**不可删**（删了 JS 报错）。
   - `custom`（整页模板）：提取 Anubis 原 `<head>` 内层与 `<body>` 内层，分别填入模板的 `{{ANUBIS_HEAD}}` / `{{ANUBIS_BODY}}`；另支持 `{{TITLE}}`、`{{REDIR}}`、`{{HOST}}`。正则用 `html:match("(<head[%s%>].-</head>)")` / `html:match("(<body[^>]*>)")` 非懒匹配到首个闭合标签，解析失败立即回退（第 8 步）。
7. 输出头：`Content-Type: text/html; charset=utf-8`、`Cache-Control: no-store`（挑战页绝不能缓存，否则第 2 次拿到过期 challenge）；**必须保留 `Set-Cookie`**（Anubis 在此响应下发 `TestCookieName`，丢了会被判定为“无 Cookie 能力”而永不可解）——用 `res.header["Set-Cookie"]` 数组逐条写回。
8. **任何一步异常（capture 失败、解析不出 head/body、模板缺占位符、读盘失败）→ 直接原样输出 Anubis 的 HTML**，并 `ngx.log(ngx.WARN, "[challenge_page] fallback: ", err)` 限次一条。宁可不定制，也不能把站点白屏。
   > **实施时补强（原稿描述不够）**：「模板缺占位符」必须在 `rewrite_custom` **开头前置校验**（空模板 / 缺 `{{ANUBIS_HEAD}}` / 缺 `{{ANUBIS_BODY}}` 一律 `return nil, err`）。只检查「替换后是否残留占位符字面量」是不够的——模板本来就没写占位符时替换是 no-op，校验永不命中，会输出一张不含任何挑战数据的死页（挑战永不可解）。`page_sync=disk` 时磁盘 HTML 完全绕过 API 校验，运行期是最后一道关。见 `test/anubis-improvement.md` I-1。

**gzip 依赖与降级（P0 首个验证项）**

```bash
openresty -V 2>&1 | grep -o http_gunzip_module   # 官方 openresty 发行包默认包含
```

| 方案 | 做法 | 适用 |
|---|---|---|
| 主方案 | `proxy_set_header Accept-Encoding "gzip"` + `gunzip on` | ~~镜像含 gunzip 模块（预期如此）~~ **L2 实测不成立：`gunzip` 对子请求无效，见下方纠正** |
| Plan B | Lua + FFI zlib 自行解压（不依赖 gunzip） | **← 实际采用**；gunzip 缺失或不愿接受随机 DENY |
| Plan C | `Accept-Encoding ""` + `proxy_intercept_errors on; error_page 403 = @anubis_page_retry;` 重试 2 次 | 不可行（见下：与压缩开关同谓词，必然触发随机 DENY） |

> **G1b 已定案（写在前面，免得下轮重新验证）**：在真机容器（`openresty-waf`）实测
> `openresty -V` 含 `--with-http_gunzip_module` → 模块存在。
> 同时实测：`/usr/lib/libz.so.1` 存在且 `ffi.load("/usr/lib/libz.so.1")` 成功，但
> **`ffi.load("z")` 失败**（镜像无 `libz.so` 这个名字）→ zlib 候选路径必须写
> **绝对路径列表**，不得用裸名 `"z"`。原始输出见 `test/anubis-local-result.md` §二。

> **⚠ L2 实测推翻主方案前提（已按 Plan B 落地）**：模块在，但 **`gunzip on` 对
> `ngx.location.capture` 发起的子请求不生效** —— 子请求拿回的 body 首四字节实测恒为
> `1f 8b 08 00`，`gunzip -c` 可解出 7078 字节明文。所以本功能**真正在解压的是 Lua 侧的
> FFI zlib（Plan B）**，`gunzip on` 只是对外部真实请求的无害兜底，不能作为依赖。
> 隔离验证（容器内 `luajit`）：`load /usr/lib/libz.so.1 → OK`、`zlibVersion = 1.4`、
> `sizeof(om_z_stream) = 112`、`inflateInit2_(15+16) → 0`、`inflate(Z_FINISH) → 1`。
>
> **Plan C 被源码判死，不得回退到它**：`_ref_anubis/lib/http.go:311`（1/64 随机 DENY 门）
> 与 `_ref_anubis/internal/gzip.go:47`（压缩开关）用的是**完全相同的谓词**
> `strings.Contains(r.Header.Get("Accept-Encoding"), "gzip")` —— 不存在「既能避开随机 DENY、
> 又能让响应不压缩」的头取值，二者互斥。
>
> **两条新增的 Anubis 运行时契约（原稿未记载，实现必须遵守）**：
> 1. **挑战页本身以 401 呈现**（不是 200）：直连 Anubis `:8923/` 与经 nginx 的
>    `/.within.website/?redir=` 都返回 `401 + 完整挑战 HTML`。改写层若只认 200，整张挑战页
>    会落进透传分支 —— gzip 不解、模板不套。故可改写集合是 `{200, status_codes.CHALLENGE}`，
>    而 `403`（DENY）仍原样透传。
> 2. **降级路径也必须解压**。透传分支若把子请求强行要来的 gzip 连同 `Content-Encoding: gzip`
>    一起转给「没声明能收 gzip」的客户端，对方拿到的是解不开的字节流：不白屏，但挑战同样不可解，
>    等于降级失效。因此 `passthrough()` 内同样先本地解压、成功则摘掉 `Content-Encoding`，
>    只有真解不动时才连同原头一起透传。

**为何新增 `/.om-challenge/` 前缀而不是复用 `/.within.website/`**：后者必须原样直通 Anubis 以提供 JS/wasm/图片与 `pass-challenge` API，一旦介入改写就会破坏 PoW；新前缀让“要改写的页面”与“必须直通的资源”在 location 层就分家，`page_rewrite=off` 时无任何入口引用它 → 回滚干净。

**安全**：`/.om-challenge/` 不 `include waf_access.conf`（否则挑战略被自己拦截形成循环）；注入的用户 HTML 仅对管理员开放（`isAdmin`），与现有拦截页定制同权限模型；`assets` alias 目录不可执行、关闭目录列表。

**preview（可选，低成本高价值）**：`POST /anubis/page/preview` 用内置示例骨架 HTML（不依赖 Anubis 进程）套用当前编辑内容返回 HTML，前端 iframe `srcdoc` 渲染。预览里的进度条不会真的跑（无真 challenge 数据），面板必须注明“预览仅供样式参考”。

**不做**：不定制 DENY/错误页（DENY 走 check 403 → 既有 `ctx.block()` 拦截页，项目本来就有可配拦截页能力，语义已覆盖）；不做上传 UI（v1 仅挂卷/`docker cp` 说明）。

---

## 七、控制面

### 7.1 新文件 `pkg/anubis/proc.go` + `key.go`

```go
// Ensure 保证 Anubis 进程处于期望态。由 waf 同步器在文件落盘后调用,
// 也被 cron 每分钟兜底调用;内部按 args+policy 指纹幂等。
func Ensure() error
func Status() StatusInfo
func Stop()
```

- `desired := sha256(strings.Join(args, "\x00") + "\x00" + policyFileBytes + "\x00" + keyFingerprint)`；与内存 `lastDesired` 相同且进程存活 → 立即返回（幂等，零重启）。
- 期望态判定：`acfg.Enabled && acfg.Managed == "managed" && 至少一条 policy.ChallengeMode != off`（直接查 DB）且 `binary` 可 `os.Stat`。不满足 → 停止进程（若运行中），`lastDesired = ""`。
- 启动参数：
  ```
  <binary> --target= --bind=<Bind> --metrics-bind=<MetricsBind>
           --policy-fname=<AnubisDir>/policy.yaml
           --difficulty=<DefaultDifficulty>
           --ed25519-private-key-hex-file=<KeyPath>
           --cookie-expiration-time=<CookieExpiration>
           --cookie-secure=<t|f> --cookie-same-site=<CookieSameSite>
           --cookie-http-only=<..> --cookie-dynamic-domain=true
           --slog-level=<LogLevel>
  ```
  `--target=`（空串）触发 subrequest 模式；`--use-remote-address` 保持 false（用 `X-Real-IP`）；不设 `--public-url`（check 返回 401，重定向由 Lua 构造）。
- 重启流程：`SIGTERM` → 最多等 5s → `SIGKILL` → 启新进程。
- **keep-last-good**：新进程 1.5s 内退出（多为策略文件非法导致 `log.Fatalf`）→ 用 `<AnubisDir>/policy.yaml.lastgood` 覆盖回滚并重启，返回 error（写入 `WafSyncState.Error`，前端下发结果可见）。写新 policy 前把上一份复制为 `.lastgood`。
- 日志：进程 stderr 环形缓冲（64KB 尾部）供 `Status().LogTail`；`Ensure` 成功/失败记 logrus。
- 崩溃自愈：连续重启失败按 `1m → 5m` 退避，`Status()` 上报 `state=error`。
- `key.go`：`EnsureKey(path)` 不存在则 `ed25519.GenerateKey` → `hex(seed)` 写 0600；`ResetKey()` 重新生成。密钥落在 `util.DataDir`（`om_data` 卷）→ 容器升级后 pass Cookie 仍有效。

`main.go`：`waf.SetReload(ngx.ReloadOpenresty)` 之后加 `waf.SetAnubis(anubis.Ensure)`；`OMStop()` 中在停止 openresty 前调 `anubis.Stop()`（避免留下孤儿进程，尤其 `-s run` 之外的服务模式）。

### 7.2 `pkg/waf/sync.go`

```go
var anubisFn func() error
func SetAnubis(fn func() error) { anubisFn = fn }
```

- `Sync` 里 `acmeTarget` 旁增加 `anubisTarget := NewFileTarget(util.DataDir+"anubis", "")`，写文件循环按 `f.Anubis` 选 target。
- reload 成功后调用 `anubisFn()`；其错误与 `reloadErr` 同等处理（`newState.Result="error"` + `Error` 落库）。
- 指纹未变的早退分支（`state.Fingerprint == fp && state.Result == "ok"`）**也必须调 `anubisFn()`**——因为 `Ensure` 自身幂等，这样进程被外部 kill 后任意一次触发都能自愈。
- **实测纠正（I-28，P0）**：上面这条补丁只盖住了**进程层**，没盖住**文件层**。`nginx/conf` 与 `nginx/lua/om_waf` 烘在**镜像层**（`deploy/Dockerfile` 的 `COPY nginx /opt/om/nginx`），而 `waf_sync_state` 存在 `om_data` 卷的 `data.db` 里、**跨重建存活** ⇒ 换新镜像后「指纹匹配 + `result=ok`」完全不代表磁盘上就是这套内容（实测：28 条规则 + `human-1.lua` 归零、`anubis.conf` 退回 `down` 版致入口 502，`enforce` 下因 fail-open 而**静默放行**）。已改为：早退前用 `hasDeployDrift(files, targets)` 逐文件把渲染结果与磁盘字节比对，有漂移就不早退、照常下发；落点收敛为 `deployTargets`/`nodeTargets`/`pick`，并由 `pkg/waf/sync_test.go` 锁死（篡改磁盘内容后必须收敛回渲染版）。**验收姿势**见 §12.3 用例 19b 与 runbook §5.8 的只读探针 `anubis-l2-drift.sh`。
- **已现场验收（I-28 闭环）**：升到含修复的镜像后执行 `docker compose up -d --force-recreate`（保留
  `om_data` 卷），**全程不改配置、不调 forcesync**，等一个启动周期后只跑只读探针：
  `PASS=5 FAIL=0 / DRIFT_CLEAN`。决定性读数是 `mtime-start=1s` —— `anubis.conf` 是本次 boot 后 1 秒
  被写入的，即 `RebuildAll` 当场发现磁盘与渲染内容不一致并重新下发；同时 `upstream` 回到第 3 行
  （渲染版，出厂版在第 9 行）、`down=0`、`om_waf/rules` 计 30 个文件。而旧镜像同姿势下是
  `line 9 + count=0`，必须靠应急口子人工收敛。行为面同步取证：28 条安全集在新容器上 baseline
  两条 **200**、10 条载荷全 **403**（归因 `custom-1-*` 命中 38 次）—— 证明不只是“文件回来了”，
  而是“规则真的还在拦”；A/B/C `PASS=18 FAIL=0 SKIP=7`、D 组 `PASS=29 FAIL=0 SKIP=2`、
  I-21 专项 `PASS=8 FAIL=0` 均与旧镜像基线同值，无退化。

### 7.3 `pkg/waf/events.go`

```go
case strings.HasPrefix(base, "human-"):
    return "人机验证", "human", "medium", true
```

### 7.4 `pkg/web/anubis.go`（新文件）+ 路由（`pkg/web/web.go`）

沿用既有约定：`HTTP 200 + error 字段`、`isAdmin` 校验、写操作 `go triggerWafSync()`。

```go
ag.GET("/anubis/config", getAnubisConfig)     // 全局配置(含只读派生态)
ag.PUT("/anubis/config", setAnubisConfig)     // 保存 → triggerWafSync()(重渲染 human-*/policy.yaml/upstream 并 Ensure)
ag.GET("/anubis/status", getAnubisStatus)     // installed/running/version/bind/protected_hosts/last_error/log_tail
ag.POST("/anubis/restart", restartAnubis)     // 运维兜底:强制 Ensure(force)
ag.POST("/anubis/key/reset", resetAnubisKey)  // 重新生成 ED25519 → 所有 pass 失效,需前端二次确认

// 挑战页(§6.6)——注意这些路由**只调 SyncPages(),不 triggerWafSync()**:
// 不走指纹、不 reload nginx、不重启 Anubis,这正是“实时生效”的实现前提。
ag.GET("/anubis/pages", listChallengePages)   // 全局页 + 全部站点定制页
ag.GET("/anubis/page", getChallengePage)      // ?site_id=0|N
ag.PUT("/anubis/page", setChallengePage)      // 保存 → 写库 → 同步 SyncPages() → 返 {ok, path}
ag.DELETE("/anubis/page", delChallengePage)   // 删除定制页 → 同步删磁盘文件
ag.POST("/anubis/page/preview", previewChallengePage) // 可选,见 §6.6
```

`setAnubisConfig` 校验：`managed ∈ {managed,external,disabled}`、`policy_preset ∈ {minimal,default}`、`default_difficulty ∈ [1,12]`、`default_algorithm` 白名单、`cookie_expiration` 必须 `time.ParseDuration` 成功、`cookie_same_site ∈ {None,Lax,Strict,Default}`、`bind/metrics_bind` 必须是 `host:port` 且非 `0.0.0.0`（防止把 Anubis 直接暴露到公网——它自带 `/` 挑战页与静态资源，不需要对外）、`page_rewrite ∈ {off,native,custom}`、`page_sync ∈ {db,disk}`、`page_cache_ttl ∈ [0,60]`。

`setChallengePage` 校验：`mode ∈ {native,custom}`；`mode==custom` 时 `Template` **必须同时含 `{{ANUBIS_HEAD}}` 与 `{{ANUBIS_BODY}}`**，否则返回 `error` 拒存（存了不生效的字段是本项目严禁的历史缺陷）；单页体量上限（Template ≤ 256KB，各字段合计 ≤ 512KB）；`site_id` 必须存在或为 0。

`pkg/web/waf.go` 的 `addWafPolicy/setWafPolicy` 增加校验：`challenge_mode ∈ {off,observe,enforce}`、难度范围、算法白名单、豁免行数上限（各 ≤ 64 条，单条 ≤ 256 字符）——超限返回 `wafErr`，避免渲染出巨大 Lua 文件拖慢每请求执行。

`pkg/task/task.go` 增加 `c.Add("anubis_ensure", "* * * * *", ensureAnubis)`（调 `anubis.Ensure()`，与 `ingestWafEvents` 同款静默包装）；同一钩子内顺带 `waf.SyncPages()` 兜底（覆盖“用户手动删了磁盘文件”场景，内容不变时零 IO）。`pkg/web/rebuild.go` 的 `RebuildAll()` 在 `waf.SyncAll()` 后加一次 `waf.SyncPages()`（启动即还原）。

`pkg/util/util.go` 增加 `AnubisDir = DataDir + "anubis/"` 与 `HumanPageDir = DataDir + "human/pages/"`、`HumanAssetDir = DataDir + "human/assets/"`，均加入现有 `MkdirAll` 列表（后两者是挑战页持久化与 assets 直读的落点，见 §5.4）。

---

## 八、必须一并修复的既有缺陷（否则集成会引入回归）

1. **`waf.lua:_M.on_log()` 无 `is_subrequest` 守卫**：401/403 子请求同样触发 `log_by_lua`，会把人机验证的探测计数误累进 `e-<ip>`，导致「高频错误防护」把正常用户误封。
   ```lua
   function _M.on_log()
       -- 子请求(如 /__anubis_check)的 401/403 属正常协议握手,不得计入客户端错误频率。
       if ngx.var.is_subrequest == "1" then return end
   ```
2. **`om.lua:_M.log()` 同样问题**：会让 `req`/`reqm`/`geo`/独立访客对每个受检请求重复计数（访问总数虚高）。同上加同一行守卫。
3. **站点 `location` 覆盖不全**：`buildLocations` 只在用户声明的 location 上 `include waf_access.conf`。若站点配了 `/static` 之类前缀 location，其它路径可能落到 `location /`（正常）；但需确认站点模板没有绕过 `waf_access.conf` 的内置 location。实现时补一条 `nginx -T` 冒烟断言：任一天启用 `enforce` 的站点，其每个 `location` 都应能命中 `human-*.lua` 逻辑。

---

## 九、构建与部署

### 9.1 `deploy/Dockerfile`

新增独立阶段（对齐 `lego` 写法，锁版本便于复现）：

```dockerfile
# ---- anubis:人机验证引擎(PoW 挑战,subrequest 模式) ----
FROM alpine:3.21 AS anubis
ARG TARGETARCH
ARG ANUBIS_VER=v1.29.1
RUN apk add --no-cache curl ca-certificates && \
    curl -sSL "https://github.com/TecharoHQ/anubis/releases/download/${ANUBIS_VER}/anubis-${ANUBIS_VER}-linux-${TARGETARCH}.tar.gz" \
    | tar xz -C /tmp && mv /tmp/anubis /anubis-bin
```

运行期：`COPY --from=anubis /anubis-bin /opt/om/bin/anubis`。

**构建兜底（按优先级实现）**：a) `COPY --from=ghcr.io/techarohq/anubis:${ANUBIS_VER} /ko-app/anubis /opt/om/bin/anubis`（ko 构建，路径已核实，最稳）；b) 上面的 release tarball（**落地前必须核对 release 资产名**）；c) `golang:1.25-alpine` 内 `go install github.com/TecharoHQ/anubis/cmd/anubis@v1.29.1`。
采用 **a) 为主 + c) 为 fallback**，并在 Dockerfile 注释写明「二进制缺失不阻断镜像构建，运行期 `Status().Installed=false`，UI 提示人机验证不可用」——与 `libmaxminddb` 的 best-effort 先例一致。

> **实施纠正（已按实测资产结构落地，与原稿选定的路线不同）**：
> 1. 方案里的资产名与目录结构**两处都错**。实测解包（`go run build/tartool.go`）：release 文件名里的版本号**不带 `v`**
>    （`anubis-1.29.1-linux-amd64.tar.gz`），184 个成员全部裹在顶层目录 `anubis-1.29.1-linux-amd64/` 内，
>    二进制在 **`bin/anubis`**（47,300,768 字节），同目录还带 `bin/anubis-robots2policy` 与 `doc/data/**`。
>    原稿的 `tar xz -C /tmp && mv /tmp/anubis` 会**静默产出空目录**（构建不失败，但功能不可用）。
> 2. 最终采用 **b) release tarball 为主 + c) `go install` 兜底**，而非 a) 为主。理由：a) 的
>    `COPY --from=<外部镜像>` 需要 BuildKit 先拉 GHCR 并做匿名 token 交换，且跨架构时与 `TARGETARCH`
>    不同步就会静默拿到错架构二进制；b) 直接用 `ARG TARGETARCH` 拼 URL，与现有 `lego` 阶段同构、可预测。
>    a) 的路径仍写在 Dockerfile 注释里作手动备选。
> 3. 两条都失败只 `echo WARNING`，不阻断镜像构建（best-effort 与 `libmaxminddb` 先例一致）。
>    **烘焙本身仍属 G1 待验项**（本轮无 Docker），见 §12.2 实跑结果与 `test/anubis-improvement.md` I-2。

### 9.2 `deploy/docker-compose.yml` / `.env.example`

host 网络下 `127.0.0.1:8923` 不对外暴露，**无需新增端口**。补注释与卷说明：

- `om_data` 已覆盖 `/opt/om/data` → `anubis/policy.yaml` 与 `anubis_ed25519.hex` 自动持久化，容器重建后 pass 不失效。
- 同卷下的 `human/pages/*.html`（挑战页派生态）与 `human/assets/`（用户图片/CSS）也随之持久化 → **挑战页定制跨升级存活**；`human/` 目录需加入 `util.AnubisDir` 同批 `MkdirAll` 列表（`pages/` 与 `assets/`）。
- 若改用非 host 网络（bridge），需把 Anubis 与 nginx 同置一个 network 并把 `bind` 改为服务名地址；文档中列为「不推荐，超出 v1 支持范围」。

### 9.3 `PUBLISH.md` / `README_CN.md`

新增「人机验证（Anubis）」小节：能力边界、HTTPS 前提、WebSocket/API 需豁免、difficulty 与服务器负载关系（`argon2id` 校验明显更吃 CPU，非 amd64/arm64 慎用）。

另加「定制挑战页」小节：两种模式差别与选型建议（优先 `native`）；`custom` 模板必预两个占位符及其**为何不可省**（删掉 JSONScript 会导致 PoW 永远解不完）；完整可运行的示例模板（保留原生进度 DOM + 换品牌头部）；磁盘直改方式（`page_sync=disk` 与 `/opt/om/data/human/pages/`）；assets 目录上传说明；“保存后约 1 秒生效，无需重启”的明确声明。

> 面向用户的发布文档进 `README_CN.md` / `PUBLISH.md`（随镜像发布）；**方案本体与测试产物进 `docs/` 与 `test/`**（见 §十五）。

---

## 十、前端

### 10.1 `frontend/web/src/views/waf/Policies.vue`

`defaults` 增加 `challenge_mode: 'off'`；`fields` 在「CC 防护」之后插入分区「人机验证」：

| key | label | type | 说明（`help` → InfoTip） |
|---|---|---|---|
| `challenge_mode` | 人机验证 | select(`off 关闭` / `observe 观察` / `enforce 强制`) | 解释 PoW 挑战原理；**观察模式**=只记录不拦截，用于上线前评估误伤；强制模式要求站点已启用 HTTPS，否则系统自动不下发挑战 |
| `challenge_difficulty` | 挑战难度 | number 0–12 | 0 = 用全局默认 4。SHA-256 前导零个数，+1 客户端计算量约 ×16、服务端校验成本基本不变；>6 会明显拖慢低端设备 |
| `challenge_algorithm` | 挑战算法 | select 默认/fast/slow/sha256/hashx/argon2id/metarefresh/preact | `fast` 兼容最好；`metarefresh` 为无 JS 环境的降级；`preact` 页面更美观但体积更大；`hashx/argon2id` 抗 GPU 更强 |
| `challenge_exempt_paths` | 豁免路径 | textarea 3 行 | 每行一条，前缀匹配，末尾 `*` 通配。示例：`/.well-known/`、`/robots.txt`、`/api/webhook*` |
| `challenge_exempt_ua` | 豁免 User-Agent | textarea 3 行 | 每行一条正则（忽略大小写），例：`(google\|bing)bot`、`curl/\d`。用于放行必须直连的合法爬虫与监控 |
| `challenge_exempt_ip` | 豁免来源 IP | textarea 3 行 | 每行一条 IP 或 CIDR，例：`203.0.113.5`、`10.0.0.0/8`。用于内部服务、支付回调 |

`columns` 增加 `{ key: 'challenge_mode', label: '人机验证', format: modeLabel }`（`off → "—"`，`observe → "观察"`，`enforce → "强制"`）。

### 10.2 `frontend/web/src/views/Settings.vue`

新增卡片「人机验证（Anubis）」，`v-if="isAdmin"`：启停开关、运行形态（托管/外部/停用）、监听地址、默认难度、默认算法、Cookie 有效期与 SameSite/Secure、HTTPS 前提开关、fail-open 开关、策略预设；**挑战页区**：`page_rewrite`（off/native/custom）、`page_sync`（db/disk）、`page_cache_ttl`；右侧只读状态条：`已安装/运行中/PID/受保护站点数/最近错误`，配「重启」「重置签名密钥」（`confirm()` 二次确认，提示会使所有已通过的浏览器重新挑战）与 `log_tail` 折叠面板。

InfoTip 必写两点：① 「挑战页的修改**不需要重启也不需 reload**，约 1 秒内全面生效」；② `page_sync=disk` 时提示「磁盘文件为准，后台保存不会覆盖已存在的 HTML，请编辑 `/opt/om/data/human/pages/`」——避免“保存了怎么没变”的误报。

### 10.3 新页 `frontend/web/src/views/waf/ChallengePage.vue`（挑战页编辑器）

菜单入口：「WAF → 挑战页」（`v-if="isAdmin"`）。布局：左侧站点选择器（“全局默认” + 各站点），右侧表单 + 实时预览。

| 字段 | 控件 | 说明（`help` → InfoTip） |
|---|---|---|
| `enabled` | switch | 关闭时使用全局页（站点选择为“全局默认”时此控件隐藏） |
| `mode` | select native/custom | `native` = 在官方页上叠加自己的标题/样式/文案（安全，升级不易坏）；`custom` = 整页接管（自由度最高） |
| `title` / `head_html` / `body_top` / `body_foot` / `css` | 输入框 + 多行编辑器 | 仅 `native` 显示 |
| `template` | 代码编辑器（等宽、行号、全屏弹层） | 仅 `custom` 显示；顶部固定提示条列出可用占位符 `{{ANUBIS_HEAD}}`、`{{ANUBIS_BODY}}`、`{{TITLE}}`、`{{REDIR}}`、`{{HOST}}`，并标红“前两个必须同时存在” |

按钮：「保存」（成功 toast：“已保存，约 1 秒内生效”，并显示磁盘目标路径）、「预览」（iframe）、「恢复官方页」（= 删除定制页，不删全局页）、`custom` 模式下附「下载当前原始页」（取一次 Anubis 未改写 HTML 作为编写模板的起点，降低上手成本）。

> 编辑器不暴露任何不生效字段；Anubis 原始 DOM 锚点（`#status`、`#progress`、`.bar-inner`）写进占位符提示表，便于用户写 CSS 时对齐。

### 10.4 其它

- `frontend/web/src/api.js`：`getAnubisConfig/setAnubisConfig/getAnubisStatus/restartAnubis/resetAnubisKey` + `listChallengePages/getChallengePage/setChallengePage/delChallengePage/previewChallengePage`。
- `frontend/web/src/views/SecurityPosture.vue`：`category` 直接透传渲染，只需补样式 `.tag.cat-human { background: #ece7fb; color: #5a3fa0; }`。

---

## 十一、分阶段实施

| 阶段 | 内容 | 涉及文件 | 验收 |
|---|---|---|---|
| **P0 地基修复** | `is_subrequest` 守卫、`write_event` 支持 `action`、导出 `_M.log_event`；**并验证镜像能力：`openresty -V \| grep http_gunzip_module`（决定 §6.6 gzip 主/Plan B/Plan C 路线）** | `nginx/lua/waf.lua`、`nginx/lua/om.lua`、`deploy/Dockerfile` | `curl /om_stats` 计数不因子请求增长；现有 Go 测试全绿；gzip 路线已定并写回本节 |
| **P1 进程与渲染** | `db.AnubisConfig`、`pkg/waf/anubis_render.go`（spec + policy.yaml + upstream conf）、`pkg/anubis`（key + proc）、`sync.go` target/hook、`util.AnubisDir/HumanPageDir/HumanAssetDir`、Dockerfile 烘焙 | 上表所列 + `pkg/db/db.go` | `go test ./pkg/waf/...` 断言 policy.yaml 含 `status_codes: DENY 403`、host 限域 CEL、难度回落；`Ensure()` 幂等（二次调用零重启） |
| **P2 数据面接缝** | `nginx/conf/anubis_locations.conf`（含 `/__anubis_page`）、`nginx/conf/nginx.conf` include、`pkg/ngx/template.go` server 级 include、`nginx/lua/anubis.lua`、`renderHumanRule`（`challenge_uri`/`page_key`） | 上表所列 | `openresty -t` 通过；单测断言 `human-<id>.lua` 文本含 mode/豁免表与限域 |
| **P2.5 挑战页定制** | `db.WafChallengePage`、`pkg/waf/pages.go`（`SyncPages`）、`nginx/lua/challenge_page.lua`、`/.om-challenge/` 与 assets location、页面 CRUD/preview 路由 | 上表所列 | 不重启、不 reload 的前提下：改一句文案 → ≤1s 浏览器看到新页；`docker rm` 重建容器后定制页仍在；手动删磁盘 HTML 后一分钟内自动还原 |
| **P3 控制面与前端** | `pkg/web/anubis.go` + 路由 + 校验、`Policies.vue` 分区、`Settings.vue` 卡片、`api.js`、`events.go` human 映射 | 上表所列 | 后台能开/关/切观察，事件出现在态势页且 `category=human` |
| **P4 测试与文档** | 按 §12.2 跑 L0/L1（含门禁 G1）→ 按 §12.3 跑 L2 用例 1–29 → 产出报告与改进计划；README/PUBLISH；（可选）`policy_preset: default` 导入官方规则 | `test/**`、`docs/**`、`README*.md` | `test/anubis-test-report.md` 满足 §12.4 发布门禁；`test/anubis-improvement.md` 已分级 |

建议按 P0→P2 先合一次（可先只在测试站点开 `observe`，且 `page_rewrite=off` 跑纯官方页），P2.5 单独一次（只影响挑战页，风险面窄），P3/P4 再合一次。

---

## 十二、完整测试方案

> 本节产物**落盘 `test/`**（该目录已存在 `waf-test-spec.md`、`server-info.md`、`ssh-access.md`、`scripts/`），新文件命名与入口与现有风格对齐，不另起一套。

### 12.0 落盘目录结构

```
test/
├─ waf-test-spec.md            （已有）末尾补一行指向本方案测试规范的引用
├─ anubis-test-spec.md         （新）人机验证测试规范:环境矩阵/用例矩阵/判定标准/红线/脚本用法
├─ anubis-local-result.md      （新）本地 L0/L1 原始输出摘要（测试期间写）
├─ anubis-test-report.md       （新）测试报告:逐用例实际值 + 证据 + 结论
├─ anubis-improvement.md       （新）根据结果产生的改进计划
├─ scripts/
│  ├─ anubis-env-check.sh      （新）能力/模块/端口/烘焙自检
│  ├─ anubis-run-g1.sh         （新，实施时补）G1b 镜像能力 + 离线改写断言的一键只读入口
│  ├─ anubis-config-audit.py   （新）§8.3 的 `nginx -T` location 覆盖冒烟断言（已实跑验收，见下）
│  ├─ anubis-setup.py          （新）建策略+绑定+写 challenge_*+sync+回执
│  ├─ anubis-verify.sh         （新）端到端用例逐条 PASS/FAIL
│  ├─ anubis-page-verify.py    （新）挑战页定制专项（实时性/持久化/PID 不变）
│  ├─ anubis-teardown.py       （新）复位与清理（按回执原值还原，不猜默认值）
│  └─ anubis-rewrite-test.lua  （新）离线 HTML 改写断言（不依赖 Anubis 进程）
└─ fixtures/anubis-page.html    （新）原始挑战页存档,作为离线改写测试基线
```

这些均落在已被 `.gitignore` 忽略的 `/test/` 内，含真实 IP/口令，**严禁入库**（沿用现有约定）。

> **实施现状（P4）**：上表已全部落盘，另加两个脚本（`anubis-run-g1.sh`、`anubis-config-audit.py`）——
> 前者是为了把 G1b 与离线断言固定成一键、可重复的只读取证入口（避开手拼 `docker exec` 的转义坑）；
> 后者是 §8.3 要求的那条冒烟断言（“任一天启用 `enforce` 的站点，其每个 location 都应能命中
> `human-*.lua`”）的实现形式：用 `nginx -T` 静态切分而非运行时探测，不依赖任何行为假设。
> `anubis-local-result.md` / `anubis-test-report.md` / `anubis-improvement.md` 三份结果文档已产出，
> 其中 L2 当时因镜像未上线全记 BLOCKED（非 PASS）。**该状态已解除**：干净镜像上线后 29 条
> 用例已全部执行（含用例 19 的容器重启持久化与 27–29 的性能腿），实测值逐条回填在报告
> §6.1 / §6.7 / §6.9 / §6.10，并被推翻的早期结论在 §6.10.1 显式作废。
>
> **第七轮又补了三节，且其中两条推翻本轮自己先前写下的结论**：§6.12（用例 29 持 pass 腿的真值 +
> I-23 闭合 + 取证窗口规范）、§6.13（D 组工况与 I-21 上线后的新耦合）、§6.14（**P0 改进项 I-28**：
> 同步器按指纹早退 ⇒ 容器重建后整节点 WAF 规则静默归零而面板仍显示 `result=ok`，以及由此推翻的
> “用例 19 已跑过就算验过持久化”这一口径）。另 I-21（挑战入口按源 IP 限流回 429）已实施并端到端
> 验收（`anubis-l2-rl429.sh` 八条断言全绿）。
>
> **第八轮：§8.3 那条断言本身被推翻重写了一次**。上一轮写“上表已全部落盘”时，
> `anubis-config-audit.py` 的文件确实存在，但它**从未能成功跑过一次**：`split_servers` 里
> `name` 只在 `if name is not None:` 自己包的分支内被赋值（永远为 `None`），而 `walk` 开头
> `if item[0]=="stmt": continue` 又把 `include X;` 全部跳过。更根本的是思路错：`nginx -T` 是**按文件分段**打印、`include`
> 不内联展开，所以“按花括号深度切 server”结构性地看不到接缝 location。现行版本先切段、
> 再递归展开 server 级 `include`、并按 nginx 指令继承区分 `GUARD` / `GUARD*`，额外校验第二跳
> `human-<id>.lua` 在 `index.txt` 内。
>
> 而且它带 `--self-test`（5 条 fixture，其中两条是故意埋的漏洞）。这一条是本轮最重要的
> 方法论修正：**现场跑出 `unguarded_locations=0` 本身不构成证据**，豁免表调到够宽或解析链
> 断掉，得到的同样是 0。只有在负样本如期报红的前提下，那个 0 才能写进报告。
> 实测（新镜像 `sha256:11518137649…`）：`self-test: GREEN` 5/5、`servers=2 unguarded_locations=0`、
> `STRICT_EXIT=0` → 逐字节证据 `test/artifacts/l2_config_audit.txt`，过程与误判归因见报告 §6.16。

### 12.1 环境矩阵

| 层 | 环境 | 用途 | 前置 |
|---|---|---|---|
| **L0** | Windows 本机 `go test` | 渲染/指纹/回落/幂等单测 | Go 1.24.1，`CGO_ENABLED=0`（纯 Go sqlite） |
| **L1** | 本机 Docker（`deploy/docker-compose.yml`） | 镜像可构建、`openresty -t`、**gunzip 模块存在性**、Anubis 进镜像 | Docker Desktop；GHCR 拉取慢时以 L2 为准，但 `openresty -V` 必须在 L1 先跑 |
| **L2** | 远程测试服务器 `123.57.29.141`（容器 `openresty-waf`，域名 `waf.boyu.site`，host 网络） | 端到端、真实浏览器解 PoW、持久化/重启、负载 | 代码已推 main 并由 Actions 出镜像；严格按 `ssh-access.md` 姿势 |

远程环境两条必须知道的现状：
- 控制面监听 `:34567`，登录 `admin/Passw0rd!`；`/opt/om` 只在容器内，读写要 `docker exec openresty-waf sh -c '...'`。
- 该现网**已常驻启用 28 条安全集**（`waf-test-spec.md §6/§10`），人机验证测试在其之上叠加，不得因测试把现网拦死。

> ⚠️ **上一条本段原文写的是「`127.0.0.1:34567`（仅回环）」，L2 实测证明这是错的**，已纠。实际：
> `ss -lntp` 显示 `*:34567`、`iptables -S` 无相关规则、`config.json` 为 `"listen": ":34567"`、
> 容器 `network_mode: host`，从外网 `Invoke-WebRequest http://<pub>:34567/` 拿到 **HTTP 200**。
> 即管理面板在公网上以明文 HTTP 直接可达，且登录页会把默认账号口令印在屏幕上
> （`frontend/web/src/views/Login.vue:38`）、`login` 无速率限制（`pkg/web/users.go:21-49`）。
> 这是与本需求无关、但早于本需求就存在的问题，优先级最高——自检与收敛手法见 `anubis-runbook.md` 第十节，
> 登记为改进项 I-20（P0）。它也给本方案留了一条方法论：**“只能从回环访问”必须用 `ss -lntp`
> 取证，不能靠“脚本能跑”推定。**

### 12.2 L0/L1 — 开发完成后的本地测试

**门禁 G1（先跑，决定 gzip 路线）**

```powershell
# 构建本地镜像后验证模块与烘焙（PowerShell 不支持 && , 用 ; 分隔）
docker build -f deploy/Dockerfile -t om-anubis:local .
docker run --rm om-anubis:local sh -c 'openresty -V 2>&1 | tr " " "\n" | grep -c http_gunzip_module'
docker run --rm om-anubis:local sh -c 'ls -l /opt/om/bin/anubis; /opt/om/bin/anubis --version'
docker run --rm om-anubis:local sh -c 'openresty -p /opt/om/nginx -t'
```

三个判定：`gunzip>0` → 主方案；`=0` → 改走 §6.6 Plan B（FFI zlib）或 Plan C（重试）并**回写本节**；`-t` 失败 → 站点模板 include 或 upstream 有错（`Enabled=false` 时必须仍能通过语法检查，靠 `down` 保名）。

> **实跑结果（已回写）**：本轮开发机**没有 Docker**（`Get-Command docker` → MISSING），
> 所以上面四条 **G1 = BLOCKED**——不能拿旧镜像的结果冒充新镜像烘焙成功。
> 改以 **G1b**（`test/scripts/anubis-run-g1.sh`，在真机容器上全程只读）取证，三项均定案：
> `--with-http_gunzip_module` 存在 → **主方案**；`openresty -p /opt/om/nginx -t` → `syntax is ok`；
> `/opt/om/bin/anubis: No such file or directory`（旧镜像不含新阶段，**预期**）。
> 另实测 `ffi.load("z")` 失败而 `ffi.load("/usr/lib/libz.so.1")` 成功。原始输出全文见
> `test/anubis-local-result.md` §二。**Anubis 二进制的烘焙本身仍待 G1 补验。**
>
> **后续定案（L2）**：那一句已解除。Actions 出的新镜像上靶机后实测：容器内
> `/opt/om/bin/anubis` 存在、`Anubis v1.29.1`、47,300,768 字节，`openresty -p /opt/om/nginx -t`
> 通过（取证：`test/artifacts/l2-g1-out.txt` 与报告 §6.7）。
>
> 注意 **Anubis 并没有 `-t` 这类配置自检开关**：`policy.yaml` 的有效性是由「进程能起来
> 并常驻」证明的。现场回读到的启动命令是
> `--target= --bind=127.0.0.1:8923 --policy-fname=/opt/om/data/anubis/policy.yaml --difficulty=4
> --ed25519-private-key-hex-file=… --cookie-* --slog-level=INFO --metrics-bind=127.0.0.1:9091`，
> 而 `/opt/om/bin/anubis -healthcheck -metrics-bind=127.0.0.1:9091` 退出码 **0**；不带该参数时
> 它按内置默认去访问 `:9090`，会**误判成挂了**（取证：`test/artifacts/l2_hc.txt`，工具
> `test/scripts/anubis-l2-hc.sh`）。
> 另：上面的“`gunzip>0` → 主方案”已被现网推翻 —— 模块在，但对
> `ngx.location.capture` 的子请求不生效，最终按 Plan B 用 Lua FFI zlib（见 §6.6）。

**L0 单测清单（具名断言）**

| 文件 | 测试函数 | 关键断言 |
|---|---|---|
| `pkg/waf/anubis_render_test.go` | `TestChallengeSpecsFallback` | 难度 pol→acfg→4 且裁 `[1,12]`；算法白名单外回落 `fast` 并 Warn |
| | `TestRenderAnubisPolicyStable` | 同输入两次字节一致；`status_codes` 恒定 `CHALLENGE:401/DENY:403`；`bots` 永不为空 |
| | `TestRenderAnubisPolicyQuote` | 域名含 `"` / `\\` / 换行时 YAML 不破裂；通配 `*.d` → `host.endsWith(".d")` |
| | `TestRenderHumanRuleFields` | 输出含 `challenge_uri`/`page_key`/`fail_open`；`PageRewrite=off` 时为 `/.within.website/` |
| `pkg/waf/pages_test.go` | `TestSyncPagesIdempotent` | 两次调用后文件 mtime 不变（内容不变不写盘） |
| | `TestSyncPagesModeMatrix` | `off` 不产文件；`disk` 已存在不覆盖/不存在播种；`db` 总是覆盖 |
| | `TestSyncPagesPrune` | 删站点页后对应 `.html` 被删；`index.lua` 不随顺序抖动 |
| `pkg/waf/sync_test.go`（扩展） | — | `challenge_mode off→enforce` 指纹变且触发 `anubisFn`；指纹未变早退分支**仍调** `anubisFn`；变回 `off` 后 `human-*.lua` 被 cleanup且 `index.txt` 无残行 |
| `pkg/waf/events_test.go`（扩展） | — | `rule="om_waf/rules/human-3.lua"` → `Rule=="人机验证" && Category=="human"`；`action="challenge"` 原样入库 |
| `pkg/anubis/proc_test.go` | `TestDesiredFingerprint` / `TestEnsureKey` / `TestDisabledNoStart` | 指纹 = args+policy bytes+key；密钥生成/复用；`disabled` 不启动 |
| `pkg/web/anubis_test.go` | `TestSetChallengePagePlaceholderRequired` | `custom` 模板缺 `{{ANUBIS_HEAD}}` 或 `{{ANUBIS_BODY}}` → 拒存 |
| | `TestSetAnubisConfigBindGuard` | `0.0.0.0` / 非法 duration / 白名单外算法 → 拒 |
| | `TestSetPageNoReload` | 保存页不发 `triggerWafSync`（可断言 `WafSyncState.Fingerprint` 未变）—— **实时生效的架构保证** |

**L1 本地全量**

```powershell
go vet ./... ; go test ./pkg/... ; go build .
npm --prefix frontend/web install ; npm --prefix frontend/web run build
```

**离线改写断言**（`test/scripts/anubis-rewrite-test.lua`，用 `fixtures/anubis-page.html`）——**已实现并在真机容器内 `luajit` 跑绿：82 checks / 0 failed：初版 68 条 + I-21 限流新增 14 条，见报告 §6.13.5**：
- `native`：输出中四个 `templ.JSONScript`（`anubis_challenge`/`anubis_version`/`anubis_base_prefix`/`anubis_public_url`）**全在**；`<head>` 内 `<title>` 个数 = 1 且已替换；**`main.mjs` 引用未丢（原稿误写 `bench.mjs`，见 §6.6 纠正）**；`<h1 id="title">` 仍在（JS 锚点不可删）；用户 css 在 Anubis 内联 style 之后；输出长度单调增（“只插入不删除”契约）。
- `custom`：`{{ANUBIS_HEAD}}`/`{{ANUBIS_BODY}}` 被替掉（输出不含字面占位符）；head 内层长度 > 0；`{{TITLE}}`/`{{REDIR}}`/`{{HOST}}` 已替换；模板里的 `%` 逐字保留（证明走 plain 替换而非 gsub 模式）。
- 必需占位符：缺 `{{ANUBIS_HEAD}}` / 只缺 `{{ANUBIS_BODY}}` / 空模板 → 均返回 `nil, err`（§6.6 第 8 步补强）。
- 回退：用一截无 `<head>` 的破损 HTML 喂入 → `rewrite_native` / `rewrite_custom` 均返回 `nil, err`，`main()` 拿到 err 后原样输出 Anubis 响应（证明“定制失败不白屏”）。
- 分节文件往返：`parse_native_file` 能把 `<!--OM:HEAD-->` 等标记回读成字段；缺标记或重复标记 → 报错而不是默默截断。
- 开放重定向：`same_origin` 拒绝 `//evil`、`/\evil`、后缀伪装、`javascript:`；`path_of` 能取出同源绝对 URL 的 path+query（用例 24 的离线等价断言）。

本地必须产出 `test/anubis-local-result.md`：记录 `go test` 通过/失败计数、G1 三项输出原文、未通过项及原因。

### 12.3 L2 — 远程测试服务器端到端

执行姿势（沿用 `ssh-access.md`，不得内联 `$()`）：

```powershell
D:\java\Git\usr\bin\scp.exe -o StrictHostKeyChecking=no e:\AIWork\openresty-waf\test\scripts\anubis-verify.sh root@123.57.29.141:/tmp/anubis-verify.sh
D:\java\Git\usr\bin\ssh.exe -o StrictHostKeyChecking=no root@123.57.29.141 "tr -d '\r' < /tmp/anubis-verify.sh > /tmp/anubis-verify2.sh; bash /tmp/anubis-verify2.sh"
```

顺序：`anubis-env-check.sh` → `anubis-setup.py --mode observe` → `anubis-verify.sh` → `anubis-page-verify.py` → `anubis-setup.py --mode enforce` → 重跑相关用例 → `anubis-teardown.py`。

**用例矩阵（编号写入报告，判定必须给可机检证据）**

*A. 引擎与进程*

| # | 用例 | 期望与证据 |
|---|---|---|
| 1 | 升级零影响（`enabled=false`） | 跑现有 `verify.sh` 全量用例，结果与升级前**逐条一致**；容器内 `curl -m 3 http://127.0.0.1:9091/metrics` 返 `000` 且 `pgrep -f 'anubis --targe[t]='` 无输出。**不能用 `ss` 写这条判据** —— 容器是 BusyBox，里面没有 `ss` 也没有 `netstat`，`ss … \| grep -c 8923` 只会恒返 0（off 与非 off 都“通过”，是个死探针；见 runbook §九 C-8） |
| 2 | 全局开但无站点启用 | 进程在、`:9091/metrics` 返 **200**（subrequest 模式下 `:8923` 根路径返 500 才是正常）；curl 业务站 200 不挑 |
| 3 | 下发幂等 | 连续两次保存同一配置 → `pgrep -a anubis` PID 不变 |
| 4 | fail-open | `docker exec openresty-waf sh -c 'pkill -f "anubis --targe[t]="'`（用字符类：否则 `pkill` 会连同包裹它的 `sh -c` 一起杀掉，后半句输出静默丢失 —— 本轮实测到）后业务站 **200**（不得 500）；≤70s 自动拉起 |
| 5 | 非法策略回滚 | 临时手写坏 `policy.yaml` 并触发 Ensure → 进程靠 `.lastgood` 拉起，`WafSyncState.Error` 有记录 |

*B. 挑战链路*

| # | 用例 | 期望与证据 |
|---|---|---|
| 6 | `enforce` 无 Cookie | `curl -sk -o /dev/null -w '%{http_code} %{redirect_url}'` → `307` 且 Location 为 `/.om-challenge/?redir=...`（`page_rewrite=native`） |
| 7 | 真实浏览器完整解挑 | Playwright/chrome-devtools 自动跑：到达挑战页 → 进度条走完 → 回原 URL 200 → 二次访问不再挑；录屏/截图存 `test/artifacts/` |
| 8 | 无 JS 客户端 | `curl -A "Mozilla/5.0"` 持续被 307，不产生 500；error.log 无 lua 异常 |
| 9 | `observe` | curl 200；`waf_events.log` 出现 `category=human,action=challenge`，`rule` 字段为 `om_waf/rules/human-<id>.lua`（归因不看状态码） |
| 10 | DENY | `policy_preset=default` + 恶意 UA → 403 且事件 `action=block` |

*C. 豁免与边界*

| # | 用例 | 期望与证据 |
|---|---|---|
| 11 | **ACME 不得被挡** | 对测试域名实走一次证书签发（或 `/.well-known/acme-challenge/` 的 HTTP 探测），全链路 200/301 无 307 到挑战页 |
| 12 | 三类豁免 | `exempt_paths`/`exempt_ua`/`exempt_ip` 各配一条，命中即 200；`exempt_ip` 用 `127.0.0.0/8` + 回环别名隔离（`waf-test-spec §5`）验证 |
| 13 | WebSocket | `-H "Upgrade: websocket" -H "Connection: Upgrade"` 握手不被打断 |
| 14 | 非 HTTPS 不死循环 | 对 `http://` 站点（`require_https=true`）：`redirect_url` 为空或不含 `om-challenge` |
| 15 | 与现有规则次序 | 构造同时命中 CC 与人机验证的载荷 → 事件 `rule` 归因应为 `cc-*`（字母序 `cc-`<`custom-`<`human-`） |
| 16 | 子请求不污染统计 | 触发 100 次挑战后查 `/om_stats`：`req`/错误计数不因子请求倍增（P0 守卫回归） |

*D. 挑战页定制（本需求核心验收）*

| # | 用例 | 期望与证据 |
|---|---|---|
| 17 | **实时生效** | 记录 `pgrep -a openresty`/`pgrep -a anubis` → `PUT /anubis/page` 改 `title`+`css` → 轮询取页（100ms 间隔）→ **≤ `page_cache_ttl`+0.5s** 出现新内容，且两 PID 全程不变 |
| 18 | **定制后仍可用** | 用例 7 在定制生效后**重跑一次仍 PASS**；响应头含 `Set-Cookie` 与 `Cache-Control: no-store`；DOM 含 `anubis_challenge` |
| 19 | **持久化（容器）—— 实测后拆成双腿，现两腿均已过** | **19a `restart`**：已实测 12 条 PASS（报告 §6.9）。**19b `recreate`（实测后新增的必跑项）—— 已实测通过**：升到含 I-28 修复的镜像后 `up -d --force-recreate`，**不改配置、不调 forcesync**，只跑只读探针 `anubis-l2-drift.sh` → `PASS=5 FAIL=0 / DRIFT_CLEAN`，关键读数 `mtime-start=1s`、`upstream` 在第 3 行、`rules=30`；同镜像上 D 组 17–26 另复跑得 `PASS=29 FAIL=0 SKIP=2`（anubis PID 268 → 268 不变）。旧镜像同姿势下是 `line 9 + count=0` 需人工收敛 —— 对比即修复生效的直接证据。原稿只有 restart 一条腿，而 `restart` **不重置可写层**，对镜像层漂移结构性失明 —— 正是这个缺口让 I-28 那条 P0 从绿灯里漏过去（根因与修法见 §7.2 的实测纠正） |
| 20 | **持久化（误删还原）** | `rm -rf /opt/om/data/human/pages` → ≤60s（cron 一轮）磁盘自动还原为 DB 内容 |
| 21 | 非法模板不白屏 | 存一个不可解析的 `custom` 模板 → 挑战页仍打开（原样输出），error.log 有 `[challenge_page] fallback`，无 500 |
| 22 | `page_sync=disk` 语义 | 手改磁盘 HTML → 生效；后台保存 → **不覆盖**磁盘（断言文件 mtime 不变）；切回 `db` → 立即重盖 |
| 23 | assets 与目录列举 | `/.om-challenge/assets/x.png` 可 200；`/.om-challenge/assets/` 不得返回目录列表 |
| 24 | 开放重定向 | `/.om-challenge/?redir=https://evil.example/` 不得跳外域；而 Anubis 自身返回的正常 3xx Location 能被原样跟随 |
| 25 | gzip 链路 | 不带 `Accept-Encoding` 的客户端连刷 200 次挑战页 → **0 次** 命中 “does not support gzip” DENY 页 |
| 26 | `page_rewrite=off` 回滚 | 切 off → 挑战入口回到 `/.within.website/`，页面为官方原样；全程 `pgrep -a anubis` PID 不变 |

*E. 性能与资源*

| # | 用例 | 期望与证据 |
|---|---|---|
| 27 | 挑战页吞吐 | `-c 100 -d 60` 打 `/.om-challenge/`（带 `Accept-Encoding: gzip`）→ 记录 P50/P95/错误率；容器 CPU/RSS 峰值。**工具不限定 `hey`**：靶机没装，已备 `test/scripts/anubis-l2-perf.py`（仅标准库，冒烟已通过） |
| 28 | 难度曲线 | `difficulty` 4 / 6 / 8 各测：服务端校验耗时与 CPU、浏览器端解题 wall time → 得出 **UI 推荐上限**写回文档 |
| 29 | check 子请求开销 | `enforce` 且已持 pass Cookie 时，`-c 100 -d 30` 对比开关前后的 QPS 与 P95（这是每请求都会发生的价格） |

> **这三条的前置是授权，不是工具**。原稿把它们记成“宿主机缺 `hey`”导致的结构性阻塞，判断有误：
> 靶机是公网机且常驻其它站点，且回环 IP 不在「高频错误防护」的豁免表内（见改进计划 I-5），
> `-c 100 -d 60` 完全可能把测试 IP 自己封掉、顺带影响同机业务。所以首次实测建议 `-c 20 -d 15`。

#### 12.3.1 用例 27–29 实测结论（2026-12-29，用户已授权按 `-c 100 -d 60` 跑完）

上面“建议 `-c 20 -d 15`”的保守前提已被实测推翻一半：打 **挑战入口**时 `c=100` 是安全的，因为
`location ^~ /.om-challenge/` 刻意不 include `waf_access.conf`，整套 WAF（含抗 CC）都不覆盖它 ——
实测同一源 IP 对其发 14448 次/60.2s，`cc-1.lua` 事件 **0 条**。但打**业务路径**时必须临时抬
`cc_threshold` 并换源 IP（否则 60 次/60 秒就进 300 秒静默封禁，而 `silent_close` 在客户端只表现为
`RemoteDisconnected`）。手法详见 `docs/anubis-runbook.md` §6.2。

| 腿 | QPS | P50 | P95 | 错误率 | 备注 |
|---|---|---|---|---|---|
| 挑战页，不改写（透传） | 239.6 | 341 ms | 801 ms | 0% | `status=401`、无 `X-Om-Challenge` |
| 挑战页，`native` 注入 | 224.4 | 360 ms | 865 ms | 0% | `status=200`、`X-Om-Challenge: rewritten` |
| 挑战页，`custom` 整页 | 216.4 | 377 ms | 910 ms | 0% | 同上，页面字节最大的一腿 |
| 业务路径 `enforce`（无 pass） | 224.7 | 344 ms | 827 ms | 0% | 全 307 |
| 业务路径 `off`（基线） | 277.6 | 325 ms | 666 ms | 0% | `anubis` RSS 采样为 0，即进程真的停了 |
| 难度 4 / 6 / 8（服务端腿） | 222.4 / 226.3 / 221.0 | — | — | 0% | 极差 2.4% 且非单调；难度已从实发页面回读 `"difficulty":N` 自证 |

**三条可用结论**：

1. **改写层有成本且单调**（不改写 > `native` > `custom`），但在 `c=100` 下没把挑战页打成瓶颈。
2. **服务端「签发」代价与 `difficulty` 无关**（实测）；而 UI 里已写明的“服务端校验成本基本不变”
   （`Policies.vue` 的 `challenge_difficulty` help、`Settings.vue` 的 `hintDifficulty`）本轮**未测到**，
   它是机制推断（解 = 重算一次哈希再比前缀）。两者合起来才支撑“改难度不吃服务端容量”这句结论；
   实测到的签发那一半已写进两份 README 与 `docs/anubis-runbook.md` §6.1，而 §14.6 讲的是另一件事
   （改难度/算法会让已持 pass 的客户端重解）。**待补**：低端设备的解题 wall time（需 I-23 的
   求解器或真机计时），UI 推荐上限应由它而不是服务端容量决定。
3. **`enforce` 的代价：真实数字看“已持 pass Cookie”那条腿，而不是 307 那条**。用例 29 三腿同轮
   `-c 100 -d 30`（`test/artifacts/l2_c29_releg.txt`）：腿 A（enforce + 无 Cookie）QPS 240.6 /
   P95 808.4，腿 B（enforce + 有效 pass）QPS **175.0** / P95 **1006.3**，腿 C（`off`）QPS 258.5 /
   P95 732.5 ⇒ **B 对 C：QPS -32.3% / P95 +37.4% / avg +36.7% / 按请求归一化 CPU +14.1%**。
   ~~旧版本写的“约 -19% / +24% / +33%，且是上界”已作废~~：它拿腿 A 算，而稳态下绝大多数请求
   都持 pass；而且当时缺的腿现在已采到（I-23 已修）。轮内分辨率约 2~3%，30%+ 远在噪声之上。

**引用约束（必须随数字一起传递）**：同工况跨轮能差 7%（同轮内分辨率约 2~3%）。所以上表的
**腿间排序可信，绝对百分比不可信**；“改写层成本 = 6.3%”这类写法不得引用。

**被数据挖出来的几个问题**（它们不在用例集里，所以不会让任何一条用例变红）：

- **I-21**：`/.om-challenge/` 为了防递归而绕开整套 WAF ⇒ 挑战入口**零限流**。它恰是 `enforce` 下
  唯一不需任何凭据就能访问、且每发都要 Anubis 签新 nonce 的公开入口（成本不对称的放大器）。
  **本轮已按建议实施**（`nginx/conf/nginx.conf` 新增 `challenge_rl` 共享内存字典 +
  `nginx/lua/om_challenge_page.lua` 的按源 IP 计数）：入口自带 **30 次/10 秒**，超限直回
  **429 + `Retry-After`** + `x-om-challenge: rate-limited`，事件以 `rule=challenge-rl` 入同一条
  `waf_events.log`。不用 `waf.block()`：`silent_close` 对真浏览器完全不可读，而且会把正常用户
  永久锁在门外。验收腿：`test/scripts/anubis-l2-rl429.sh`（8 条断言，专属源 IP）；端到端待新镜像。
- **I-22**（绑 UA 那一半已被推翻）：pass JWT **只绑 `X-Real-IP`**，与 `User-Agent` 无关。上游
  `cmd/anubis/main.go:92` 的 `--jwt-restriction-header` 默认就是 `X-Real-IP` 且本项目未覆盖，
  `lib/anubis.go:767` 写入的是 `sha256(解题源 IP)`（metadata 里那个 UA 只用于 Referer 归因）。
  单变量矩阵实测：同 IP + 换 UA = `200`，换 IP + 同 UA = `307`。⇒ 文档一律按“换 IP 就重解”写，
  不要再写“UA 变了也重解”；但“换网/CGNAT 漂移会重解”仍然成立。
- **I-23**（已修）：用例 29 的 passing 腿并不是“结构性不可测”，而是当时工装同踩两个缺陷
  （`curl` cookie jar 碰上 `--cookie-dynamic-domain=true` 的 `Domain=boyu.site` 全丢 + 用 `sh`
  跑了依赖 `$RANDOM` 的 bash 脚本）。现已有 `test/scripts/anubis-l2-pow.py`（仅标准库、自拼
  `Cookie` 头、自带 PoW 求解、输出头带 `anubis --version`）采到真值。教训凝为 **I-26**：
  六个“不报错、只把结论变成假的”工装缺陷。其中后两个是收尾清理时当场揪出的：
  ① 清理脚本的点名名单靠人记，漏了 25 个残留而自校验的 grep 模式也恰好匹不到；② 远端命令外层
  用 PowerShell 双引号包时反斜杠会被吃掉，`tr -d "\r"` 实际删的是**字母 r**（`rm`→`fm`、
  `grep`→`gep`），叠加脚本自己的 `2>/dev/null` 后，它能一路打印 `TMP_CLEAN_DONE` 而一个文件没删。
  约定：上传脚本走“本地落 LF → scp → 两侧比 md5/字节数 → 直接 `sh`”，收尾必须打全量清单。
- **I-27**（流程，本轮现网实发）：切档腿各自把“进腿前的工况”当基线硬编码进复位分支，
  于是 `anubis-l2-perf29.sh` 把上一取证窗口的临时 `enforce` 当成基线写了回去，现网在无人打算的
  `enforce` 下待了近 20 分钟而文档已先写了“已复位”（报告 §6.13.2）。约束：复位目标只能来自
  `BEFORE` 快照，且“已复位”必须靠三处独立回读而不是脚本自己声称。

**另有一条 API 契约不一致**（取证工装亲手踩到）：**I-24** —— 项目“写接口成功返 JSON 字符串
`"OK"`”的约定在 anubis 端点上不统一：`pkg/web/anubis.go` 里只有 `setAnubisConfig`（L229）守它，
`restartAnubis`/`resetAnubisKey`/`setChallengePage`/`delChallengePage` 都返对象。前端因为
`api.js` 本来就是形状无关的不受影响，但外部脚本会按单一形状断言而把**成功**读成失败。

**本轮没改的调参项**：`default_difficulty=4`（缺浏览器 wall time）、`page_cache_ttl=1s`（已证读盘
不是热点，无需调）、`proxy_read_timeout=2s`（只有 307 腿 P95=827ms 作参照，passing 态待补）。

**红线（继承 `waf-test-spec.md §10` 并追加）**

- `enforce` 只在**测试专用路径/站点**上常驻；测完立刻 `anubis-teardown.py` 复位为 `off`。
- `POST /anubis/key/reset` 放最后一步只测一次（会使所有已发 pass 失效）。
- 重启/重建容器、改主配置属破坏性动作，**必须先征得用户确认**。
- 容器可写层热修会随重建丢失 → 验证持久化时必须区分“镜像内文件”与“`om_data` 卷文件”。
- curl 载荷注意 `-g`（globbing）与回环别名隔离，同既有规范。

### 12.4 测试报告与改进计划（必交付）

**`test/anubis-test-report.md` 固定结构**

```markdown
# 人机验证(Anubis)测试报告
- 版本: 镜像 tag / git commit / Anubis 版本 / 测试日期 / 环境(L0/L1/L2)
- 门禁 G1: gunzip=<yes/no>  → 实际采用方案=<主/PlanB/PlanC>
## 一、用例结果
| 编号 | 用例 | 期望 | 实测 | 证据(命令输出/日志片段/截图路径) | 结论 | 备注 |
## 二、统计
通过率 xx/29;FAIL: [编号列表];BLOCKED: [编号列表 + 原因]
## 三、与方案的偏差
列出方案假设被推翻的条目(如 gunzip 缺失、challenge_uri 回退不生效、gunzip 与 Set-Cookie 冲突等)
## 四、回归项
本地 go test 结果 / 现网 28 条安全集仍全绿 / /om_stats 计数无污染
```

**`test/anubis-improvement.md` 归类规则（避免主观定级）**

| 结果类型 | 归入 | 动作 |
|---|---|---|
| FAIL 且影响可用性/安全（挑战死循环、fail-open 未生效、现网误拦、pass Cookie 丢失） | **P0 立即修** | 修完必须重跑该用例并在报告追加一轮记录 |
| FAIL 但可降级（样式丢失、预览不准、事件 detail 不够可读） | **P1 本轮修** | 随同一 PR 带入 |
| 实测确认的已知限制（远端节点不支持、API 客户端需豁免） | **P2 文档化** | 写进 UI InfoTip 与 `docs/` 能力边界 |
| 实测得出更优默认值（difficulty 推荐上限、`page_cache_ttl`、Plan C 重试次数） | **P3 调参** | 改默认值 + 回归单测 |
| BLOCKED（环境不具备：bridge 网络、多架构、远端节点） | **v2 待办** | 记录解除前置条件 |

每条改进项必须含：`现象 / 根因定位 / 修改点(文件级) / 验收标准(对应回归用例编号) / 风险`。

**发布门禁**：P0/P1 全部关闭 + 用例通过率 ≥ 90% + **无任何安全类 FAIL** + 现有 `verify.sh` 28 条安全集全绿 → 才允许推 `latest`。

---

## 十三、灰度、回滚与运维

- **默认关闭**：`AnubisConfig.Enabled=false`、所有 `challenge_mode=off` → 升级后行为与今天完全一致（仅多出静态 `include` 与一个 `down` 的 upstream，零流量影响）。
- **推荐上线路径**：全局 `enabled=true` → 单站点 `observe` 跑 24h → 看态势页 `human` 维度确认误伤面 → 切 `enforce` → 逐站点推广。
- **一键回滚**：全局 `enabled=false` 保存 → `human-*.lua` 不再产出、upstream 置 `down`、进程停止；无需回滚镜像。
- **挑战页分级回滚**：`page_rewrite=off` 保存 → `challenge_uri` 回到 `/.within.website/`，新 location 无人引用，行为等同“不定制”，**不涉 Anubis 重启**；`page_sync` 误切成 `disk` 导致后台保存无效时，改回 `db` 即可重盖磁盘。
- **重启语义**：策略变更会重启 Anubis。ED25519 密钥持久化 → 已发 pass **不失效**；但进行中的挑战（未解题）会失败，客户端重试即可。UI InfoTip 明确这一点。
- **资源**：difficulty 提升只线性增加服务端校验 CPU（`fast`/`sha256` 校验极快，`argon2id` 慢）；单容器内多一个 Go 进程，稳态内存约数十 MB。
- **安全**：`bind` 限 loopback（校验拒绝 `0.0.0.0`）；`/__anubis_check` 为 `internal`，外部不可直达；`X-Real-IP` 由 nginx 强制覆写，客户端伪造无效。

---

## 十四、能力边界与已知限制（需写进 UI 说明）

1. **远端引擎节点不在 v1 范围**：`human-*.lua` 会随规则下发到任意 `WafNode.ConfigDir`，但 `policy.yaml` 与进程只在 OM 本机；远端节点应把 `anubis.conf` 的 upstream 指向 OM 的 loopback 之外地址（需要额外网络暴露），v1 明确只在本地引擎启用人机验证——`challengeSpecs` 需过滤 `node.ID != 本地节点` 时不产出 `human-*.lua`，避免远端节点因 Anubis 不可达而全部走 fail-open（静默失效）。
2. **需要浏览器的 JS 环境**：非浏览器客户端（App 内置 HTTP 库、SDK、支付回调、健康检查、监控探针）无法解 PoW，必须用豁免路径/UA/IP 放行；REST API 建议整体豁免并改用 CC + 自定义规则防护。
3. **HTTPS 前提**：见 §1 Cookie Secure 陷阱；默认 `require_https=true` 时 HTTP 站点自动不下发挑战。
4. **难度语义与站点体验**：首次访问多一次挑战页往返；对 SEO 依赖重的站点建议保留官方 ALLOW 预置（`policy_preset=default`）以免搜索引擎爬虫被挡。
5. **`policy_preset=default` 的越域风险**：导入的官方规则不限定 `host`，会对所有**到达 Anubis** 的请求生效。由于只有启用人机验证的站点会调用 check，影响可控，但需在 P4 实测确认（尤其 `/.well-known/` 与 robots 相关 ALLOW 是否满足预期）。
6. **改规则的重新挑战**：调整难度/算法会改变 `rule.Hash()`，已持有 pass 的客户端需重新解一次挑战（Anubis 设计如此，非缺陷）。
7. **不做的事**：不把 Anubis 的 metrics（`:9091`）接入面板；不在 v1 引入 `store: bbolt/s3/valkey`（memory store 对单实例足够，持久化 pass 由 ED25519 密钥保证）；不实现 honeypot/WEIGH 面板（可作为 v2 复用 `(data)/meta/*` 预设的扩展点）。
8. **挑战页定制与 Anubis 版本耦合**：`native`/`custom` 都依赖“挑战数据内联在 `<head>`”这一实现细节（`web/index_templ.go`）。Anubis 升版必须重跑 §12 的用例 12/13；即使回归失败，第 8 步“异常则原样输出”也只能保证页面可用，**不能保证定制样式仍在**（静默降级为官方页 + error.log 一条 WARN）。
9. **只定制挑战页，不定制 DENY/错误页**：拒绝场景走项目既有拦截页；Anubis 自带的 `/~error` 类页面在 subrequest 模式下不在链路上，v1 不提供其模板。
10. **实时生效的精度边界**：“实时”指≤ `page_cache_ttl`（默认 1s），不是零延迟；且仅覆盖“已部署、已启用人机验证”的站点，远端引擎节点的挑战页 v1 不同步（与 §14.1 同理）。assets 无上传 UI，需挂卷或 `docker cp`。
11. **挑战入口不过 WAF 规则，但自带专属限流**（L2 实测发现，对应改进计划 I-21，本轮已实施）：`/.om-challenge/` 为了防止“挑战页自己再触发一次人机验证”的死循环，刻意不 include `waf_access.conf`；代价是抗 CC、IP 黑名单、地域、URL 特征规则**全部不覆盖这个入口**（实测：同一源 IP 对其发 14448 次/60.2s，`cc-1.lua` 事件 0 条）。作为补偿，入口现在自带**按源 IP 30 次/10 秒**的独立计数（`lua_shared_dict challenge_rl`），超限回 **429 + `Retry-After`**，窗口过后自动恢复（不是封禁）。阈值目前是靠量级选定的（正常用户一次进站只拉 1~2 张页，而未限流时单 IP 能到 240 次/秒）—— **调紧前先看 `rule=challenge-rl` 的真实命中分布**，否则会变成“攻击者刷挑战页 → 真实用户拿不到挑战页”的拒绝服务。边缘限速（云安全组）仍可叠加作为纵深。
12. **pass 凭据只绑源 IP**（对应 I-22，绑 UA 那一半已被实测推翻）：Anubis 的 pass JWT 带 `restrictions`，而 `cmd/anubis/main.go:92` 的 `--jwt-restriction-header` 默认就是 `X-Real-IP`（本项目未覆盖），`lib/anubis.go:767` 写入的是 `sha256(源 IP)`；挑战 JSON 的 `metadata` 里虽然也有 `User-Agent`，但它只用于 Referer 归因（`lib/anubis.go:784`）。单变量矩阵实测：同 IP + 换 UA = `200`，换 IP + 同 UA = `307`。因此受影响的面仍然真实：手机在 4G/WiFi 切换、运营商 CGNAT 出口漂移、IPv6 临时地址重写都会让用户重新解题；自动化与压测也不能复用浏览器解出的 Cookie（而且因为 `--cookie-dynamic-domain=true`，连 `curl --cookie-jar` 都拿不住）。这是上游的安全语义（阻止凭据被盗用），**默认不关**；移动端流量重的站点建议 `observe` 而不是无条件 `enforce`。

### 14.13 逐条 UI 落点（本节标题写的是“需写进 UI 说明”，这张表就是它的验收清单）

第八轮审计发现：本节前十条里第 **1、9、10** 条（以及实测后补的第 **11、12** 条）当时**只在文档里，界面上一字未提**；
第 4 条只覆盖了一半（SEO 预置在 `Settings.vue` 里有，“首次访问多一次往返”没有）。而本节标题里的括号本身就是需求。
补完后逐条对应如下（改动均在 `frontend/web/src/views/`，已 `vite build` 进 `frontend/dist`，并用浏览器逐屏取证）：

| 条目 | UI 位置 | 取证 |
|---|---|---|
| 1 远端引擎节点 | `waf/Nodes.vue` → 「热加载命令」InfoTip（填了命令=远端引擎，收不到 `human-*.lua`，否则静默全量放行）；`waf/Policies.vue` 人机验证尾句“仅对本地引擎节点生效” | 截图 `test/artifacts/screenshot_step2_reload_cmd.png` |
| 2 非浏览器客户端 | `waf/Policies.vue` → 强制模式前提 ② | 既有 |
| 3 HTTPS 前提 | `waf/Policies.vue` 前提 ① + `Settings.vue` 「HTTPS 前提」 | 既有 |
| 4 首次访问多一次往返 / SEO | `waf/Policies.vue`「体验代价」行；SEO 在 `Settings.vue` 「策略预置」InfoTip | 截图 `test/artifacts/screenshot_step5_human_verify.png` |
| 5 `policy_preset=default` 越域 | `Settings.vue` → `hintPreset`「官方规则不按 host 限定」 | 既有 |
| 6 改规则重新挑战 | `waf/Policies.vue` → 挑战算法 InfoTip | 既有 |
| 7 不做的事 | `Settings.vue` → metrics 监听地址 InfoTip（“v1 不会把它接入任何仪表盘”） | 既有 |
| 8 定制页与引擎版本耦合 | `waf/ChallengePage.vue` → `hintMode` 追加“升版的最坏情况是静默降级” | 截图 `test/artifacts/screenshot_step4_custom_mode.png` |
| 9 不定制 DENY/错误页 | `waf/ChallengePage.vue` → 新增 `hintScope`「只管挑战页,不管拒绝页」 | 截图 `test/artifacts/screenshot_step3_capability_boundary.png` |
| 10 实时生效精度边界 | `waf/ChallengePage.vue` → `hintScope`（TTL 上界 / 仅覆盖已启用站点 / assets 无上传口） | 同第 9 条那张截图 |
| 11 挑战入口不过 WAF 但自带限流 | `Settings.vue` → `anubisHint`「挑战入口是个例外」 | 截图 `test/artifacts/screenshot_step6_settings_rl.png` |
| 12 pass 只绑源 IP | `waf/Policies.vue` → 人机验证 InfoTip「pass 凭据只绑源 IP」 | 截图 `test/artifacts/screenshot_step7_policy_passip.png` |

注意第 10 条里的“默认 1 秒、可设 0-60”与 `pkg/db/anubis.go` 的 `PageCacheTtl` 默认值、`pkg/web/anubis.go` 的取值校验同源；`anubis-page-verify.py` 用例 17 实测 `first_seen_after_save=22ms`，所以 UI 写“≤ TTL”而不是“零延迟”是有现场数据的。

---

## 十五、文档落盘与交付清单

### 15.1 方案本体落盘 `docs/`

用户指定目录。**方案批准时仓库并无可入库的 `docs/`**（仅 `_ref_openresty-manager/docs/` 是上游官网素材，
且整目录被 `.gitignore` 排除）；现在这三个文件已随 §15.2 的例外规则入库。

```
docs/
├─ anubis-human-verification.md      方案本体（本文件全量落盘，含§1–§15）
├─ anubis-challenge-page.md          挑战页定制与运维手册（native/custom 写法、示例模板、assets、生效时间）
└─ anubis-runbook.md                 上线/回滚/排障手册（状态页字段含义、常见错误码、keep-last-good）
```

采英文文件名（避开中文路径在 PowerShell/git 的编码坑，见既有记忆）。

当前已落盘：`docs/anubis-human-verification.md`（本文件，含 P4 实测回写）、`docs/anubis-challenge-page.md`（挑战页定制手册）、`docs/anubis-runbook.md`（上线/回滚/排障手册）与 `test/anubis-test-spec.md`（测试规范执行版）。

> 实施回写：本文件不是上游计划文件的只读副本——**以仓库内本文件为准**。已回写的实测结论包括
> §6.6（`main.mjs` 与 `title` 语义、缺占位符前置校验）、§6.6 gzip 段（G1b 定案与 `ffi.load("z")` 事实）、
> §9.1（release 资产名与目录结构、最终采用 b)+c) 而非 a)+c)）、§12.0（脚本已全部落盘）、
> §12.2（当时的 G1b 三项输出与离线断言当时 68/0（I-21 后扩展为 82/0）；该节原先下的「G1 = BLOCKED」结论已由下方 L2 段解除）。
>
> L2 现网复验后又补三条，它们都是**方案原稿推错、只能从真机逼出来**的：
> ① gzip 主方案被推翻，真正在解压的是 Lua FFI zlib（§6.6 已就地纠正）；
> ② 挑战页的 `401` 是**上游码**，客户端码由 `emit_html()` 主动置 `200` 并打 `X-Om-Challenge: rewritten`
> —— 于是“客户端拿到 200 还是 401”反而成了判定定制是否生效的最快现场依据（见 runbook §九 C-1 / C-7）；
> ③ `body_top` / `body_foot` 会与主卡片**并排**而不是上下（官方 `body` 是 `display:flex` 且未写
> `flex-direction`），已在定制手册给出 `body{flex-direction:column}` 规避，根治方案记 I-18。
>
> ④ 性能用例 27–29 的阻塞原因被误记为“缺 `hey`”—— 工具缺口已用
> `test/scripts/anubis-l2-perf.py`（仅标准库）闭合并在靶机冒烟通过，真正的前置是**压测授权**；
> 已在 §12.3 E 组就地纠正。
>
> ⑤ **持久化用例的姿势缺陷比用例本身更值得记录**（I-28）：`docker restart` 不重置可写层，因此
> “容器重启后内容还在”对镜像层漂移**结构性失明**。凡是断言“下发内容能活过升级”的用例，都必须
> 补一条 `recreate` 腿，且该腿**只读先行** —— 先改配置或先手动 sync 会让缺陷被收敛动作掩盖。
>
> ⑥ **新上一个“会消耗调用者配额”的防护特性，要同时改测试腿的工况分隔**（I-29）：I-21 的按 IP
> 限流上线后同一晚，D 组因“用例 25 自己 200 连刷把挑战入口打进限流”而红了用例 21/22（两条 FAIL
> 都是 `len=33` 的 429 body）。四条口径（专属源 IP / 断言前 `settle()` / 轮询遇 429 退避 / 边界写
> 精确值 `first429 == RL_MAX+1`）已写进 runbook §6.2 与测试规范 §6 红线 16。
>
> 29 条 L2 用例的实测值与证据文件见 `test/anubis-test-report.md` §6.1 与 §6.7（用例 19 在 §6.9、
> 性能用例 27–29 在 §6.10）；后者是在
> 含修复的干净镜像（`sha256:10606db58a9c…` / commit `9ed7618`）上、**无任何容器内热修**跑出来的。
> 克隆本仓库的读者请注意：`test/` 含真实 IP 与默认口令，按测试规范 §6 红线 7 整目录**不入库**，
> 所以上面点到的测试规范、测试报告、改进计划、本地结果以及 `test/scripts/**`、`test/artifacts/**`
> 只存在于实施者的磁盘上。仓库内可自证的部分是本文件与 `anubis-runbook.md`、`anubis-challenge-page.md`。

### 15.2 ✅ `.gitignore` 冲突（已解决，方案 B 已采用）

根 `.gitignore` 原第 9 行为 `/docs/`（为上游 openresty-manager 官网素材预留，但仓库实际并无 `docs/` 目录），会让 `docs/*.md` 无法入库。

**已改为（并实测验证）**：

```gitignore
# 注意: 必须写 /docs/* 而非 /docs/ —— git 不会下探已被整体忽略的目录,
# 保留 /docs/ 会让紧随其后的 ! 例外完全失效。
# 例外仅放行本仓库设计文档,其余 docs 内容(上游官网素材等)仍不入库。
/docs/*
!/docs/anubis-*.md
```

验证结果（**P4 已重跑一次，结论不变**；注意 `git check-ignore -v` 命中否定规则时退出码也是 0，真判据是命中的规则本身带 `!` 且 `git status` 可见）：

| 命令 | 预期输出 |
|---|---|
| `git check-ignore -v docs/anubis-human-verification.md` | 命中 `!/docs/anubis-*.md`（例外优先，即未被忽略） |
| `git check-ignore -v docs/upstream-index.html` | 命中 `/docs/*`（哨兵：其他内容仍被忽略） |
| `git status --porcelain` | 出现 `?? docs/` |
| `git check-ignore -v test/anubis-test-spec.md` | 仍命中 `/test/`（**测试目录继续严格忽略**） |

要点三条：① 用 `/docs/*` 而不是 `/docs/`（git 不下探已忽略目录，`!` 会静默失效）；② 规则保持**根锚定**，不波及 `_ref_openresty-manager/docs/`；③ 无论怎么放宽，`test/`（含真实 IP、容器名、默认口令）**不得加例外**。

### 15.2.1 未采用的备选

- 方案 A（`docs/` 仅本机留存，零改动）：与 `PUBLISH.md`、`test/` 同策略，但方案不随仓库发布 —— 用户已否决。
- 方案 C（改放到未被忽略的路径）：与用户指定的 `/docs` 目录相左 —— 未采用。

### 15.3 交付清单

| 类别 | 路径 | 时机 |
|---|---|---|
| 方案文档 | `docs/anubis-human-verification.md` | 方案批准即落盘（本次已完成） |
| 定制手册 | `docs/anubis-challenge-page.md` | **已产出**（P2.5 完成时落盘，P4 回写 `main.mjs` / `#title` 实测纠正） |
| 运维手册 | `docs/anubis-runbook.md` | **已产出**（P4：状态页字段、上线路径、回滚、错误码、keep-last-good、排障） |
| 测试规范 | `test/anubis-test-spec.md` | **已落盘**（环境矩阵 / 门禁 G1 / L0–L1 清单 / 29 条 L2 用例 / 报告与改进计划格式） |
| 测试脚本 | `test/scripts/anubis-*.{sh,py,lua}` + `test/fixtures/anubis-page.html` | **已全部落盘**（P4）：env-check / run-g1 / setup / verify / page-verify / teardown / rewrite-test.lua / config-audit.py + 基线 fixture；实测过程中还长出 `anubis-l2-*` 取证/回归套件（§5 只点名其中 23 项主力工装，**不是完整清单**：磁盘实测 61 个 `anubis-*` / 目录共 64 个文件，全量以 `ls test/scripts/` 为准） |
| 本地结果 | `test/anubis-local-result.md` | **已产出**（L0 全绿 97 PASS/0 FAIL + G1b 原始输出 + 82/0 离线断言 + 偏差清单；§九 补上性能用例的本地视角与作废判据） |
| **测试报告** | `test/anubis-test-report.md` | 已产出（固定结构见 §12.4）；**L2 已全部执行**：observe / enforce / D 组专项 / 用例 19 / 性能 27–29 均已回填实测值（§6.1、§6.7、§6.9、§6.10、§6.11），早先被推翻的冒烟值已在 §6.10.1 显式作废；用例 7b 的挑战页实拍图已补做归档（§6.7）。第七轮追加 §6.12–§6.14（性能真值 / 取证窗口 / **I-28 取证与修复全过程**），并在 §二 与 §五 就地标注了被推翻的旧口径 |
| **改进计划** | `test/anubis-improvement.md` | 已产出（分级规则见 §12.4）；P0/P1 本轮已关，P3 调参项**有意不在无数据时改默认值**；L2 又长出 I-19~I-29 与 T-6（含证据归档、测试工装、API 契约不一致三类流程缺陷，一条“新特性让测试腿互相消耗配额”的 I-29，以及镜像层漂移的 **I-28 P0**） |
| 代码 | §十一 表内文件 | **P0→P4 全部落地**。证据口径见 runbook §十一：`GOOS=linux GOARCH=amd64` 下 `go vet ./...` 与 `go build ./...` 均 exit 0；单测**不是**在开发机跑的（工具链已退化成 `windows/386`，而 `modernc.org/sqlite` 不支持 386，原生 `go test` 根本编译不过），而是交叉编译成测试二进制拿到靶机实跑：**97 PASS / 0 FAIL / 0 BROKEN**（第七轮补上 I-28 的漂移单测后为 **98 PASS / 0 FAIL**；计数含子测试，顶层函数数是 82 —— 引用时必须给口径） |
| 面向用户 | `README_CN.md`、`README.md`（**两者入库**）；`PUBLISH.md`（**不入库**：`.gitignore` L16 `/PUBLISH.md`） | **已产出**（P4，§9.3 两节：人机验证 + 定制挑战页；`README.md` 同步英文镜像）。发布相关流程内容只在实施者工作树，克隆者看不到，别把它当仓库内文档引用 |
