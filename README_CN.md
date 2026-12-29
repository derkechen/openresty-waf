<h1 align="center">
  <br>
  <img src="logo.png" alt="openresty-waf" width="72px">
</h1>
<h4 align="center">openresty-waf · 站点管理 + WAF 防护一体化后台</h4>

<p align="center">
  单一后台、单一数据源(SQLite)、无 MySQL。
</p>

---

**openresty-waf** 基于 [openresty-manager](https://github.com/Safe3/openresty-manager) 与 [uuWAF](https://github.com/Safe3/uusec-waf) 融合而来:用 openresty-manager 作为统一控制面(站点 / SSL 证书 / 反向代理 / 用户),并把 uuWAF 的**开源 Lua 规则引擎并入 OM 自身的 OpenResty** 作为防护数据面。全站只需维护一份配置,防护规则一键下发、reload 热生效。

## ✨ 特性

- **统一后台**:站点、SSL 证书、上游、用户、安全防护都在同一个 Web 控制台管理,只有一套数据。
- **单一数据源(SQLite)**:站点 / 证书 / 域名 / WAF 策略全部存于一个 SQLite 库,无外部数据库依赖。
- **零双写**:WAF 只引用 OM 的站点(域名),不在 WAF 侧重复录入域名。
- **WAF 并入数据面**:`nginx/lua/waf.lua` 适配层执行 uuWAF 风格规则,`access_by_lua` 阶段拦截,支持抗 CC、自定义 Lua 规则、IP/URI/Host 匹配等。
- **文件式下发 + 热加载**:同步器渲染规则到引擎可读目录并触发热加载,幂等且可漂移收敛。
- **人机验证(Anubis PoW)**:第 4 类防护能力,按站点三态开关(关/观察/强制),支持难度、算法、路径/UA/IP 豁免,且挑战页可定制并约 1 秒实时生效。
- **一键部署**:GitHub Actions 构建镜像推 GHCR;目标服务器拷贝 `docker-compose.yml` 直接运行。

## 🏗️ 架构

```
客户端 ──▶ OM OpenResty(80/443,已并入 WAF 引擎,清洗/拦截)
                 │  access_by_lua: waf.run() 执行渲染出的规则
                 │    次序: cc-* → custom-* → human-*(字母序,人机验证殿后)
                 │      └ human-<site>.lua → 子请求 /__anubis_check
                 │            → Anubis(127.0.0.1:8923,subrequest 模式)
                 │            → 需挑战则 307 到 /.om-challenge/(可定制页)
                 ▼
            反向代理 ──▶ 后端服务
                 ▲
       SQLite(唯一真源)── 站点/证书/策略/规则/绑定/人机验证/挑战页
                 │
        同步器 pkg/waf:渲染 nginx/lua/om_waf/{index.txt,rules/*.lua} → reload 热生效
                 └→ 另渲染 anubis/policy.yaml 与 human/pages/*.html(后者零 reload)
```

- **控制面**:Go + Echo + GORM(SQLite),内嵌统一前端(Vue 3 + Vite)。
- **数据面**:OM 自带 OpenResty;新增 `nginx/conf/waf_access.conf`(接入 access 阶段)与 `nginx/lua/waf.lua`(规则引擎适配层);人机验证额外用 `nginx/lua/anubis.lua`(数据面接缝)、`nginx/lua/om_challenge_page.lua`(挑战页改写层)与 `nginx/conf/anubis_locations.conf`(静态接缝)。
- **同步器**:`pkg/waf` 从数据库派生规则文件,基于 sha256 指纹实现幂等下发与漂移清理;`pkg/anubis` 把 Anubis 当作受监督的子进程管理(与 `lego` 同构)。

### 客户请求完整流程

一个真实请求从客户端到后端、再回到客户端,在本系统中的完整链路如下:

```mermaid
flowchart TD
    U["客户端请求"] --> DNS["DNS 解析:域名 → 服务器公网 IP"]
    DNS --> OR["OpenResty 数据面<br/>监听 :80 / :443"]
    OR -->|HTTP 且开启强制 HTTPS| R301["301 跳转到 https"]
    R301 --> OR
    OR -->|TLS 终止 · 证书来自 OM/ACME| SRV["按 server_name 匹配站点"]
    SRV --> LOC["按路径匹配 location"]
    LOC --> WAF{{"access_by_lua: waf.run()<br/>载入 index.txt 渲染出的规则"}}
    WAF --> CC["抗 CC 规则<br/>按 客户端IP 在 ngx.shared.kvdb 计数"]
    WAF --> CR["自定义 Lua 规则<br/>自动限域到本策略绑定的站点域名"]
    CC -->|超阈值或封禁中| BLOCK["拦截<br/>403 或直接断开连接"]
    CR -->|命中拦截| BLOCK
    CC -->|正常| PASS["放行"]
    CR -->|正常| PASS
    PASS --> UP["反向代理 proxy_pass → 上游（后端）"]
    UP --> BK["后端服务处理并返回"]
    BK --> RESP["响应回客户端"]
    BLOCK --> RESP
    subgraph CP["控制面 · 唯一数据源"]
      DB[("SQLite<br/>站点/证书/策略/规则/绑定")]
      SYNC["同步器 pkg/waf<br/>渲染规则文件 + reload 热生效"]
      DB --> SYNC
    end
    SYNC -.派生.-> WAF
```

> 说明:规则的"来源"是控制面(SQLite),同步器把它渲染成 `nginx/lua/om_waf/` 下的文件并 `reload`;
> 运行期由 `waf.run()` 在 access 阶段逐条执行,命中即拦截,否则反代到后端。

## 🚀 快速开始

### 1) 构建镜像(GitHub Actions)

推送代码到 GitHub 后,Actions 会按 `.github/workflows/docker.yml` 自动构建并推送镜像到 GHCR:

```
ghcr.io/derkechen/openresty-waf:latest
```

也可在仓库的 **Actions** 页手动触发 `Build & Push Docker Image`。

### 2) 在目标服务器运行

把 `deploy/docker-compose.yml` 和 `deploy/.env.example` 拷到服务器(`.env.example` 重命名为 `.env`),然后:

```bash
docker compose up -d
```

> 若服务器无法直接访问 GHCR,可先 `docker login ghcr.io`(Package 设为公开则匿名可拉)。

### 3) 首次登录

后台地址:`http://<服务器IP>:34567`
默认账号:`admin` / `Passw0rd!` —— **登录后请立即在「用户管理」中修改密码**。

## 🧭 部署成功后:上线一个站点

按下面顺序操作即可把一个已有后端服务安全地对外发布(域名唯一来源始终是「站点」,WAF 只引用不重复录入):

### 前置:域名解析与端口
1. 在你的域名服务商处,把要上线的域名 **A/AAAA 记录解析到服务器公网 IP**(如 `www.example.com → 203.0.113.10`)。
2. 服务器安全组/防火墙放行 **80、443**;管理后台 **34567 建议仅对管理 IP 限源开放**。

### 1. 登录后台
浏览器打开 `http://<服务器IP>:34567`,`admin` / `Passw0rd!` 登录后**立即修改密码**。

### 2. 添加上游(后端服务)
「上游 / Upstreams」→ 新增:填写后端真实地址(如 `127.0.0.1:8080` 或内网 `10.0.0.5:9000`),可配置权重、健康检查、Keepalive 等,保存。

### 3. 申请 / 导入 SSL 证书(可选,上 HTTPS 时必做)
「SSL 证书」→ 新增,二选一:
- **自动签发(ACME / Let's Encrypt)**:填域名 + 邮箱,选 DNS-01(填 DNS 服务商凭证)或 HTTP 方式,签发后自动续期;
- **手动导入**:粘贴已有 `证书(PEM)` 与 `私钥`。

### 4. 新建站点(把域名 ↔ 后端 ↔ 证书串起来)
「站点 / Sites」→ 新增:
1. **名称**:便于识别,如 `example 官网`;
2. **域名**:添加 `www.example.com`(可多个),这些域名即后续 WAF 的作用对象;
3. **监听**:勾选 `80`,以及 `443(SSL)`;为 443 **选择第 3 步的证书**;
4. **转发规则**:一条 `location`,选「反向代理」并关联第 2 步的上游(可设后端协议 http/https、透传路径);选「静态站点」则由引擎直接读取 `./om_sites` 下的目录,见下文《托管静态站点》;
5. 按需开启 **强制 HTTPS(ForceSSL)**、Gzip、缓存、HSTS 等;
6. 保存。系统会生成 `nginx/conf/sites/<id>.conf` 并 `reload`。

此时访问 `https://www.example.com` 应已能反代到后端。**若暂不需要防护,站点上线到此即完成。**

### 5. 为该站点开启 WAF 防护
1. **防护引擎**:首次启动已自动播种一个「本地引擎」节点(`config_dir=/opt/om/nginx/lua`,证书目录与 reload 命令留空)——一般无需改动,进入「安全防护 → 防护引擎」确认存在即可;
2. **防护策略**:「防护策略」新增,设置抗 CC 的窗口/阈值/封禁时长(例如 60s 内单 IP 超过 360 次即封禁 300s);
3. **自定义规则(可选)**:「规则」按 Lua DSL 编写并归入该策略,例如拦截 `/admin/`、可疑 UA/URI;
4. **站点防护绑定**:把 站点 ↔ 引擎 ↔ 策略 关联并保存。

保存后系统会**自动重新下发规则并 `reload` 热生效**(也可点右上角「全量下发」)。

### 6. 验证效果
- 正常访问:业务流量应无感知通过;
- 触发拦截:`curl -v http://<域名>/admin/`(若规则拦截该路径)返回 **403**;短时间内高频请求同一 IP 触发 CC 后被封禁;
- 下发状态:「仪表盘 / Dashboard」的「uuWAF 下发状态」查看每个节点最近下发时间与结果(应为 `ok`)。

> 提示:后续修改站点、证书、策略、规则或绑定,都会自动触发规则重新下发,无需手动同步。

## 📄 托管静态站点

无需为静态页额外跑一个 nginx / caddy:站点的转发规则类型选「静态站点」即可,引擎直接对外提供文件,并且同样经过 WAF 拦截。

1. **挂载**:compose 已预置 `./om_sites:/opt/om/sites`(目录不存在时 `docker compose up -d` 会自动创建);
2. **建目录 + 放页面**:在后台把规则类型选为「静态站点」并填**站点目录**,保存时会自动建目录。例如域名为 `waf.boyu.site` 的站点,目录留空即默认使用 `waf.boyu.site`,对应宿主机 `./om_sites/waf.boyu.site/`,把 `index.html`、`assets/` 丢进去就能访问;
3. **单页应用**:勾选「SPA 回落」,未命中的路径会回送到 `/index.html`(Vue/React history 路由需要);不勾选则返回 404;
4. **路径混用**:同一个站点可以同时有静态与反代规则,例如 `/` 走静态、`/api` 走上游;
5. **缓存开关**:静态站点的「静态缓存」下发的是浏览器侧 `Cache-Control`(资源 7 天),不是 `proxy_cache`。

> 安全边界:站点目录只能落在 `om_sites` 之下。填写 `..`、绝对路径或其他非法字符会被后台校验拦住,渲染时也会再做一次清洗,不存在越出根目录读取宿主机其他文件的可能。

## 💾 数据持久化

| 挂载点 | 内容 | 是否必须 |
| --- | --- | --- |
| `./om_data` → `/opt/om/data` | SQLite 主库、`config.json`、签发后的证书 PEM；人机验证的 `anubis/policy.yaml` 与 ED25519 签名密钥 `anubis_ed25519.hex`；挑战页派生态 `human/pages/*.html` 与用户 `human/assets/` | **必须** |
| `./om_acme` → `/opt/om/acme` | ACME(Let's Encrypt)账号私钥与签发缓存 | **强烈建议**(否则重建容器会重新注册/重签,易触发速率限制) |
| `./om_logs` → `/opt/om/nginx/logs` | 访问日志 | 默认挂载 |
| `./om_sites` → `/opt/om/sites` | 静态站点页面根目录(每个站点一层子目录) | 用静态站点时必挂 |

站点 / 上游 / 证书 conf 与 WAF 规则会在**容器启动时自动从 SQLite 重建**,因此无需挂载 `nginx` 目录;**也不要**把宿主机目录挂载覆盖 `/opt/om/nginx/conf`(会遮蔽镜像内的 `nginx.conf` 与 `waf_access.conf`)。

## 🛡️ 开启 WAF 防护

1. **添加防护引擎**:「安全防护 → 防护引擎」新增一个节点:
   - 配置目录:`/opt/om/nginx/lua`
   - 证书目录:**留空**(本地引擎直接使用 OM 已落盘证书)
   - 热加载命令:**留空**(使用内置 `openresty -s reload`)
2. **创建策略**:「防护策略」设置抗 CC 窗口/阈值/封禁时长等。
3. **编写规则**(可选):「规则」按 uuWAF Lua DSL 编写,例如:
   ```lua
   -- 拦截含 /etc/passwd 的请求
   if waf.uri and string.find(waf.uri, "/etc/passwd") then
       return waf.RULE_BLOCK
   end
   return false
   ```
   可用变量/函数:`waf.uri`、`waf.ip`、`waf.host`、`waf.method`、`waf.args`、`waf.toLower(s)`、`waf.startWith(s,p)`、`waf.endWith(s,p)`、`waf.getVar(name)`、`waf.ipCache`(即 `ngx.shared.kvdb`)、`waf.block(silent)`、`waf.RULE_BLOCK`。
4. **绑定下发**:「站点防护绑定」把 OM 站点 ↔ 引擎 ↔ 策略 关联;保存站点或点右上角「全量下发」即自动同步并热生效。

## 🙋 人机验证（Anubis）

除上面的规则引擎之外，本镜像内置第 4 类防护能力「人机验证」，引擎是
[TecharoHQ/anubis](https://github.com/TecharoHQ/anubis) v1.29.1（**Proof-of-Work 挑战**，
无验证码、不自建 LLM、无外部依赖的单二进制）。它不弹幻灯片也不让你选红绿灯，
而是让浏览器算一会儿哈希再放行；对真正的人几乎无感，对不肯算的脚本爬虫是硬成本。

入口：「安全防护 → 防护策略」里的「人机验证」分区（按站点），以及「设置 → 人机验证(Anubis)」卡片（全局）。

**三态开关**（而不是简单的开/关）：

| 取值 | 行为 | 用途 |
| --- | --- | --- |
| `off` | 不检查 | 默认 |
| `观察` | 只记事件，不拦截 | **上线第一步必用**。先看 24h 态势页里 `human` 维度会不会误伤真实用户 |
| `强制` | 下发 PoW 挑战 | 确认误伤面后再切 |

可按站点配的参数：难度（1–12，0 = 用全局默认 4）、算法（`fast`/`slow`/`sha256`/`hashx`/
`argon2id`/`metarefresh`/`preact`）、豁免路径 / 豁免 User-Agent / 豁免来源 IP。
只能进程级生效的参数（Cookie 属性、监听地址、ED25519 密钥、fail-open 等）在「设置 → 人机验证(Anubis)」里，
**不重复出现在策略页**。

### ⚠️ 使用前提与能力边界（必读）

- **要求 HTTPS**。Anubis 下发 Cookie 时无条件带 `Secure` 标记，纯 HTTP 站点上浏览器会丢弃它
  → **挑战死循环**。因此默认 `require_https=true`：非 HTTPS 请求自动不下发挑战。
  要强行在 HTTP 上开，必须自己关掉该开关并接受风险。
- **非浏览器客户端必须豁免**：App 内置 HTTP 库、SDK、支付回调、健康检查、监控探针都解不了 PoW。
  用「豁免路径 / 豁免 UA / 豁免 IP」放行；REST API 建议整体豁免，改用 CC + 自定义规则防护。
- **`/.well-known/` 必须豁免**，否则证书签发会被挡（ACME HTTP-01 验证走同一个域名）。
  WebSocket 握手与 `OPTIONS` 预检已内置跳过，不需你配。
- **难度与负载**：难度每 +1，客户端计算量约 ×16；服务端**签发**成本实测与难度无关
  （现网靶机 `difficulty` 4 / 6 / 8 的服务端 QPS 为 222.4 / 226.3 / 221.0，极差 2.4%）——
  提高难度不会吃掉服务端容量，代价全在访客设备上。但 `argon2id` 校验明显更吃 CPU，
  且在非 amd64/arm64 上慢得离谱——**不建议在边缘设备上用 >6**。
- **手机用户可能反复被要求验证**：Anubis 的 pass 凭据**绑客户端 IP**（默认取自 `X-Real-IP`，
  这是上游为防止凭据被盗用的安全语义）。因此手机在 4G / WiFi 之间切换、运营商出口 IP 漂移、
  IPv6 临时地址重写都会让用户重新解一次挑战（UA 变化**不会**，已靶机实测）。
  **移动端流量重的站点建议用「观察」模式**，而不是无条件强制。
- **挑战页入口自身有独立限流**：`/.om-challenge/` 为了防止“挑战页自己再触发一次人机验证”的死循环，
  刻意不跑 WAF 规则链，因此抗 CC / IP 黑名单等规则**不覆盖它**；作为补偿，该入口自带
  **按 IP 的 30 次/10 秒**挑战签发限流，超限返回 `429 + Retry-After`（不是封禁，窗口过后自动恢复）。
  若你在更外层（云安全组、上层 nginx）另有防护，仍可再对 `/.om-challenge/` 单独限速。
- **改策略会重启 Anubis 进程**（它无热加载）。因为 ED25519 密钥持久化在 `om_data` 卷里，
  重启本身**不会**让已通过的客户端失效；但**改难度或算法会**（它们参与策略哈希，已持 pass 的
  客户端需重新解一次）；正在进行中、尚未解完的挑战会失败，刷新即可。
  这与上面「手机用户可能反复被要求验证」是同一种代价的两个来源：那条是凭据绑客户端 IP 导致失效，
  这条是凭据哈希含难度与算法导致失效。
- **只在本地引擎生效**：远端防护引擎节点不产 `human-*.lua`（v1 限制，避免它们因 Anubis
  不可达而全部静默 fail-open）。
- **引擎二进制缺失不阻断镜像构建**：构建时拿不到上游资产则镜像照旧发布，
  后台会显示「未安装」并提示人机验证不可用（与其他可选组件同策略）。
- 默认全关。升级到本版本后行为与之前**完全一致**，直到你主动开启。

## 🎨 定制挑战页

Anubis 开源版**不具备任何挑战页定制能力**（官方把这类能力归到了商业版 BotStopper）。
本项目在 OpenResty 侧加了一层**挑战页反代 + HTML 改写**来实现它，不改 Anubis 一行代码：

挑战页内容存 SQLite → 同步器渲染到 `om_data` 卷的磁盘文件 → Lua 按 TTL（默认 1s）读盘改写。

| 需求 | 如何做到 |
| --- | --- |
| 持久化 | 真相在 SQLite，磁盘文件是派生态；误删、容器重建、换机器都能自动还原 |
| 用户自改 | 后台「安全防护 → 挑战页」编辑器（全局默认页 + 每站点定制页） |
| 实时生效 | **零 reload、零重启**，保存后约 1 秒内全面生效（上界 = `page_cache_ttl`） |

两种模式：

- **native（推荐）**：在官方页上**只插入、不删除**。可改 `<title>`、注入 `</head>` 前的
  `head_html`、`<body>` 后的 `body_top`、`</body>` 前的 `body_foot` 与一段覆盖式 `css`。
  升级 Anubis 最不容易坏。注意 `title` 只改**浏览器标签页**：页面里那个可见大标题
  （`<h1 id="title">`）由官方 JS 运行时反复重写，静态改它会被覆盖。
- **custom（整页接管）**：你写整页 HTML，必须同时包含两个占位符：
  `{{ANUBIS_HEAD}}`（Anubis 原 `<head>` 内层）与 `{{ANUBIS_BODY}}`（原 `<body>` 内层）。
  **两个都不能省**：`anubis_challenge` 等四段挑战数据与 `main.mjs` 入口全在 `{{ANUBIS_HEAD}}` 里，
  进度条 DOM 在 `{{ANUBIS_BODY}}` 里；删掉任一段，PoW 就永远解不完，而你在后台看到的是
  「保存成功」。因此后台直接拒存，运行期也会再校验一次（磁盘模板会绕过后台校验）。

可直接运行的 custom 示例（保留原生进度 DOM，只换品牌头部与配色）：

```html
<!doctype html>
<html lang="zh-CN">
<head>
{{ANUBIS_HEAD}}
<style>
  body, html { background: #0f1117; color: #e8eaf0; font-family: system-ui, sans-serif; }
  .brand { display:flex; align-items:center; gap:.6rem; margin-bottom:1.2rem; }
  #progress { outline-color:#4b3fbf; background:#1b1f2b; }
  .bar-inner { background:#6d5bd0; }
</style>
</head>
<body id="top">
{{ANUBIS_BODY}}
<footer style="position:fixed;bottom:1rem;width:100%;text-align:center;font-size:12px;opacity:.6">
  © 2026 我的公司 · 目标地址：{{HOST}}
</footer>
</body>
</html>
```

另外支持 `{{TITLE}}`、`{{REDIR}}`；写 CSS 时可用原生锚点 `#status`（文案）、
`#progress`（进度槽）、`.bar-inner`（进度条填充）。

**磁盘直改**：把「设置 → 人机验证(Anubis) → 挑战页定制」里的「内容真相源」切为 `disk` 后，
就能直接编辑 `/opt/om/data/human/pages/global.html` 与 `site-<id>.html`，
后台保存**不会覆盖**已存在的文件（只在缺失时播种）；切回 `db` 立即以库内容重盖磁盘。
`disk` 模式适合想拿 git 管模板的场景。

**自己的图片 / 字体 / CSS**：放在 `/opt/om/data/human/assets/`（挂卷或 `docker cp`，
v1 未做上传 UI），页面里用 `/.om-challenge/assets/logo.svg` 引用即可——**文件放上去就能用**，
无需同步、无需重启。该目录关闭了目录列表。

**改完没变化？** 先看「设置 → 人机验证(Anubis) → 挑战页定制」里的「改写层」是不是 `off`
（off = 完全不接管页面，后台保存自然无效），再看「内容真相源」是不是被切到了 `disk`；
两者都正常则等 ≥「页面缓存 TTL」秒数。

> 详细写法、生效链路与排障见 `docs/anubis-challenge-page.md`；
> 上线 / 回滚 / 错误码 / keep-last-good 见 `docs/anubis-runbook.md`。

## ⚠️ 能力边界

- 本融合路径覆盖 uuWAF 的**开源 Lua 规则 DSL**(含 anti-CC 样例),**不含**官方闭源镜像里的语义 / AI / RASP 引擎。
- 需要完整 uuWAF 产品能力时,请改用官方方案(其依赖 MySQL);本项目的设计目标是**无 MySQL、SQLite 单镜像**。
- 首次启动会自动播种一个「本地引擎」节点(`config_dir=/opt/om/nginx/lua`),开箱即用;数据面 `nginx/lua/waf.lua` 固定读取 `/opt/om/nginx/lua/om_waf/index.txt`,请勿更改本地引擎的 `config_dir`。
- GeoIP 统计为**可选**能力,依赖 `libmaxminddb` 与 `geoip.mmdb`;二者缺失时运行期会自动降级(已对 worker 初始化做 pcall 兜底),**不影响**站点反代与 WAF 拦截。
- 人机验证同样**不构成硬依赖**:Anubis 进程不可达时默认 fail-open 放行(可改为阻断),
  挑战页定制失败则退回官方原页 —— 宁可不定制,也不能把站点白屏。
  完整能力边界、上线路径与排障见 `docs/anubis-human-verification.md`、`docs/anubis-runbook.md`。

## 🧑‍💻 本地开发

```bash
# 后端(需 Go 1.24+;SQLite 走纯 Go 驱动,CGO 可关闭)
CGO_ENABLED=0 go build -o oms .

# 前端(Vue 3 + Vite;产物输出到 frontend/dist 供 go:embed)
cd frontend/web && npm install && npm run build
```

> 交叉编译部署目标请用 `GOOS=linux GOARCH=amd64`;数据目录与 `nginx/` 从可执行文件同目录推导。

## 🙏 感谢

本项目站在以下两个优秀开源项目的肩膀上:

- **[openresty-manager](https://github.com/Safe3/openresty-manager)** —— 强大的 OpenResty 管理控制面,本项目的主体。
- **[uuWAF(南墙)](https://github.com/Safe3/uusec-waf)** —— 提供开源 Lua 规则引擎与规则 DSL 参考。
- **[Anubis](https://github.com/TecharoHQ/anubis)** —— 人机验证引擎（Proof-of-Work 挑战）。本项目以子进程方式调用其**未修改的官方二进制**，
  挑战页定制全部在 OpenResty 侧完成，**不存在上游分叉**；许可条款以官方仓库为准（MIT），请在使用时一并遵循。

## 📄 许可

本项目继承自 openresty-manager,采用 **GNU Affero General Public License v3.0(AGPL-3.0)**。使用时请同时遵循上游项目及 uuWAF 相关组件的许可条款。
