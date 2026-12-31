<h1 align="center">
  <br>
  <img src="logo.png" alt="openresty-waf" width="72px">
</h1>
<h4 align="center">openresty-waf · 站点管理 + WAF 防护一体化后台</h4>

<p align="center">
  单一后台、单一数据源(SQLite)、无 MySQL。
</p>

[English](README.md)

---

**openresty-waf** 把「站点 / SSL 证书 / 反向代理 / 用户」的统一控制面与 WAF 防护数据面合进同一个进程、同一个数据库:后台改一次配置,同步器就渲染出引擎可读的规则文件并热加载生效。站点、域名、证书与防护策略始终只有一份真相,上线一个受防护的站点不需要碰 nginx 配置文件。

## ✨ 特性

- **统一后台**:站点、上游、证书、用户、安全防护、人机验证、日志查询都在同一个 Web 控制台,只有一套数据。
- **单一数据源(SQLite)**:站点 / 证书 / 域名 / 策略 / 规则 / IP 名单 / 绑定 / 拦截事件全部落在一个 SQLite 库,无外部数据库依赖。
- **零双写**:域名的唯一来源是「站点」,防护侧只引用它,不重复录入。
- **四类防护能力**:① 站点级抗 CC(窗口 / 阈值 / 封禁时长)② 规则库(Lua 脚本 + 声明式 DSL 两种形态,首启播种 38 条参考规则)③ 全局 IP 黑白名单(单 IP 与 CIDR,**免 reload**、≤3 秒生效)④ 人机验证(PoW 挑战,按站点三态开关,挑战页可定制、约 1 秒生效)。
- **文件式下发 + 热加载**:同步器从数据库派生规则文件,基于 sha256 指纹幂等下发并收敛漂移,最后 `openresty -s reload` 热生效。
- **上线即有可观测**:安全态势大盘(拦截趋势 / 请求趋势 / 攻击类型 / 地域 / 攻击者 IP / 规则命中 Top)、拦截日志、访问日志。
- **两种站点形态**:反向代理与静态站点(含 SPA 回落)可在同一站点的不同路径上混用。
- **一键部署**:GitHub Actions 构建镜像推送 GHCR;目标服务器拷贝 `docker-compose.yml` 直接运行。

## 🏗️ 架构

```
客户端 ──▶ OpenResty 数据面(80 / 443,内置防护引擎)──反代 / 静态──▶ 后端服务 / 站点目录
              │ access_by_lua: waf.run()
              │   1) IP 黑白名单前置(白名单直接放行并跳过其后全部规则,黑名单直接拦截)
              │   2) 按 index.txt 次序执行渲染出的规则:cc-* → custom-* → human-*(字母序,人机验证殿后)
              │        └ human-<site>.lua → 子请求 /__anubis_check → 需挑战则 307 到 /.om-challenge/(可定制页)
              ▼
       SQLite(唯一真源)── 站点 / 证书 / 上游 / 策略 / 规则 / 绑定 / IP 名单 / 人机验证 / 挑战页 / 事件
              │
     同步器 pkg/waf:渲染 om_waf/{index.txt,rules/*.lua} 与 ip_list.json → reload 热生效
              └→ 另渲染人机验证策略文件与 human/pages/*.html(后者零 reload,约 1 秒生效)
```

- **控制面**:Go + Echo + GORM(SQLite),前端 Vue 3 + Vite 经 `go:embed` 内嵌,单一二进制即可跑完整后台。
- **数据面**:OpenResty。`nginx/conf/waf_access.conf` 把防护接入 access 阶段;`nginx/lua/waf.lua` 是规则引擎(Lua / DSL 两种规则、事件写盘、命中计数),`nginx/lua/ip_list.lua` 负责黑白名单热加载,`nginx/lua/anubis.lua` + `nginx/lua/om_challenge_page.lua` 负责人机验证与挑战页改写,静态接缝在 `nginx/conf/anubis_locations.conf`。
- **同步器** `pkg/waf`:从数据库派生全部下发产物,sha256 指纹保证幂等,并清理已删除项遗留的漂移文件。
- **后台任务** `pkg/task`:拦截事件每分钟入库、旧事件按保留窗口剪枝、访问日志按天轮转、证书到期自动续期,以及人机验证引擎与 IP 名单文件的幂等兜底重建。

### 客户请求完整流程

一个真实请求从客户端到后端、再回到客户端,在本系统里的完整链路:

```mermaid
flowchart TD
    U["客户端请求"] --> DNS["DNS 解析:域名 → 服务器公网 IP"]
    DNS --> OR["OpenResty 数据面<br/>监听 80 / 443"]
    OR -->|HTTP 且开启强制 HTTPS| R301["301 跳转到 https"]
    R301 --> OR
    OR -->|TLS 终止 · 证书来自后台证书页| SRV["按 server_name 匹配站点"]
    SRV --> LOC["按路径匹配 location<br/>每条规则都挂 waf_access.conf"]
    LOC --> PRE{{"access_by_lua: waf.run()<br/>先查全局 IP 黑白名单"}}
    PRE -->|命中白名单| PASS["放行"]
    PRE -->|命中黑名单| BLOCK
    PRE -->|未命中| WAF["按 index.txt 次序执行规则<br/>cc-* → custom-* → human-*"]

    WAF --> CC["抗 CC 规则<br/>按 站点 + 客户端 IP 在 ngx.shared.kvdb 计数"]
    CC -->|超阈值或封禁期内| BLOCK["拦截<br/>403 或静默断开连接"]
    CC -->|正常| CR["规则库引用的规则<br/>Lua 或 DSL,自动限域到本策略绑定的域名"]
    CR -->|命中拦截| BLOCK
    CR -->|命中放行规则| PASS
    CR -->|正常| HM{"人机验证规则<br/>仅本地引擎且策略已启用"}
    HM -->|关闭| PASS
    HM -->|观察模式: 只记事件| PASS
    HM -->|强制模式| CHK["子请求 /__anubis_check<br/>由本机防护引擎判定"]
    CHK -->|已持有效 pass| PASS
    CHK -->|需要挑战| CHL["307 → /.om-challenge/?redir=原 URL<br/>入口自带按 IP 的签发限流"]
    CHK -->|明确拒绝| BLOCK
    CHK -->|引擎不可达| FO["按配置 fail-open 放行"] --> PASS
    CHL --> SOLVE["浏览器算完 PoW 后<br/>带 pass 重放原请求"]
    SOLVE --> U

    BLOCK --> EV
    PASS --> ROUTE{"location 类型"}
    ROUTE -->|反向代理| UP["proxy_pass → 上游后端"] --> BK["后端处理并返回"] --> RESP["响应回客户端"]
    ROUTE -->|静态站点| ST["root + try_files<br/>SPA 回落 index.html"] --> RESP
    RESP --> LOG["log 阶段:写访问日志<br/>4xx/5xx 计入高频错误防护"]
    LOG --> EV["命中即追写 waf_events.log"]

    subgraph CP["控制面 · 唯一数据源"]
      DB[("SQLite<br/>站点/证书/策略/规则/名单/绑定/事件")]
      SYNC["同步器 pkg/waf"]
      DB --> SYNC
    end
    SYNC -.渲染规则后reload.-> WAF
    SYNC -.免reload·3秒热生效.-> PRE
    SYNC -.零reload·约1秒生效.-> CHL
    EV -.每分钟批量入库.-> DB
    DB -.只读聚合.-> VIEW["安全态势 / 拦截日志 / 访问日志"]
```

分阶段看:

1. **接入**:DNS 把域名指到服务器,OpenResty 以 host 网络直接占用 80/443;HTTP 在 rewrite 阶段按站点「强制 HTTPS」跳转,HTTPS 用后台纳管的证书终止 TLS。
2. **定位**:按 `server_name` 命中站点,按路径命中 `location`(反向代理或静态站点)。
3. **防护(access 阶段)**:`waf.run()` 先过全局 IP 名单 —— 白名单直接放行并跳过其后所有规则,黑名单直接拦截;之后按 `index.txt` 次序执行 CC → 自定义规则 → 人机验证。CC 与拦截计数存 `ngx.shared.kvdb` / `ipblock` 共享内存,跨请求生效。
4. **人机验证**:强制模式下发 `307` 到挑战页,浏览器解完 PoW 带 pass 重放原请求;观察模式只记事件;引擎不可达默认 fail-open,不拿故障惩罚访客。
5. **回源**:放行后反向代理到上游,或直接读 `om_sites` 下的站点目录(SPA 回落可选)。
6. **回流**:拦截/放行事件写入 `waf_events.log`,后台任务每分钟批量入库,态势大盘与拦截日志据此聚合;log 阶段同时累计 4xx/5xx,供「高频错误防护」在后续请求里前置封禁。

> 规则的**来源**始终是控制面 SQLite:后台任何增删改都会幂等重渲染并 `reload`;IP 名单与挑战页**故意不走 reload** —— 前者由 worker 内 3 秒定时器热加载,后者由 Lua 按 TTL 读盘,所以改文案不会触发整站热加载。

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
默认账号:`admin` / `Passw0rd!` —— **登录后请立即在「用户」中修改密码**。

## 🧭 部署成功后:上线一个站点

按下面顺序操作即可把一个已有后端服务安全地对外发布(域名唯一来源始终是「站点」,防护侧只引用不重复录入):

### 前置:域名解析与端口
1. 在你的域名服务商处,把要上线的域名 **A/AAAA 记录解析到服务器公网 IP**(如 `www.example.com → 203.0.113.10`)。
2. 服务器安全组/防火墙放行 **80、443**;管理后台 **34567 建议仅对管理 IP 限源开放**。

### 1. 登录后台
浏览器打开 `http://<服务器IP>:34567`,`admin` / `Passw0rd!` 登录后**立即修改密码**。

### 2. 添加上游(后端服务)
「上游」→ 新增:填写后端真实地址(如 `127.0.0.1:8080` 或内网 `10.0.0.5:9000`),可配置权重、健康检查、Keepalive 等,保存。

### 3. 申请 / 导入 SSL 证书(可选,上 HTTPS 时必做)
「证书 / DNS」→ 新增,二选一:
- **自动签发(ACME)**:填域名 + 邮箱,选 DNS-01(填 DNS 服务商凭证)或 HTTP-01 方式,签发后到期前自动续期;
- **手动导入**:粘贴已有 `证书(PEM)` 与 `私钥`。

### 4. 新建站点(把域名 ↔ 后端 ↔ 证书串起来)
「站点」→ 新增:
1. **名称**:便于识别,如 `example 官网`;
2. **域名**:添加 `www.example.com`(可多个),这些域名即后续防护的作用对象;
3. **监听**:勾选 `80`,以及 `443(SSL)`;为 443 **选择第 3 步的证书**;
4. **转发规则**:一条 `location`,选「反向代理」并关联第 2 步的上游(可设后端协议 http/https、透传路径);选「静态站点」则由引擎直接读取 `./om_sites` 下的目录,见下文《托管静态站点》;
5. 按需开启 **强制 HTTPS(ForceSSL)**、Gzip、缓存、HSTS 等;
6. 保存。系统会生成 `nginx/conf/sites/<id>.conf` 并 `reload`。

此时访问 `https://www.example.com` 应已能反代到后端。**若暂不需要防护,站点上线到此即完成。**

### 5. 为该站点开启防护
1. **防护节点**:首次启动已自动播种一个「本地引擎」节点(配置目录 `/opt/om/nginx/lua`,证书目录与 reload 命令留空)——一般无需改动,进「安全防护 → 防护节点」确认存在即可;
2. **防护策略**:「防护策略」新增,设置抗 CC 的窗口/阈值/封禁时长(例如 60s 内单 IP 超过 360 次即封禁 300s);
3. **规则(可选)**:在「规则库」勾选要启用的规则归入该策略,例如拦截 `/admin/`、可疑 UA/URI、备份文件与 `.git` 探测;
4. **IP 名单(可选)**:把办公网 / 监控探针加白,把已确认的攻击 IP 或网段加黑;
5. **站点防护绑定**:把 站点 ↔ 节点 ↔ 策略 关联并保存。

保存后系统会**自动重新下发规则并 `reload` 热生效**(也可点顶栏「手动重新下发」)。

### 6. 验证效果
- 正常访问:业务流量应无感知通过;
- 触发拦截:`curl -v http://<域名>/admin/`(若规则拦截该路径)返回 **403**;短时间内高频请求同一 IP 触发 CC 后会被封禁;
- 下发状态:「仪表盘」的「下发状态」卡片查看每个节点最近下发时间与结果(应为 `ok`);
- 事件留痕:「拦截日志」看逐条明细(相比实时有 ≤1 分钟延迟属预期),「安全态势」看趋势与 Top 分布。

> 提示:后续修改站点、证书、策略、规则、名单或绑定,都会自动触发重新下发,无需手动同步。

## 📄 托管静态站点

无需为静态页额外跑一个 nginx / caddy:站点的转发规则类型选「静态站点」即可,引擎直接对外提供文件,并且同样经过防护拦截。

1. **挂载**:compose 已预置 `./om_sites:/opt/om/sites`(目录不存在时 `docker compose up -d` 会自动创建);
2. **建目录 + 放页面**:在后台把规则类型选为「静态站点」并填**站点目录**,保存时会自动建目录。例如域名为 `waf.boyu.site` 的站点,目录留空即默认使用 `waf.boyu.site`,对应宿主机 `./om_sites/waf.boyu.site/`,把 `index.html`、`assets/` 丢进去就能访问;
3. **单页应用**:勾选「SPA 回落」,未命中的路径会回送到 `/index.html`(Vue/React history 路由需要);不勾选则返回 404;
4. **路径混用**:同一个站点可以同时有静态与反代规则,例如 `/` 走静态、`/api` 走上游;
5. **缓存开关**:静态站点的「静态缓存」下发的是浏览器侧 `Cache-Control`(资源 7 天),不是 `proxy_cache`。

> 安全边界:站点目录只能落在 `om_sites` 之下。填写 `..`、绝对路径或其他非法字符会被后台校验拦住,渲染时也会再做一次清洗,不存在越出根目录读取宿主机其他文件的可能。

## 💾 数据持久化

| 挂载点 | 内容 | 是否必须 |
| --- | --- | --- |
| `./om_data` → `/opt/om/data` | SQLite 主库、`config.json`、签发后的证书 PEM;人机验证的 `anubis/policy.yaml` 与签名密钥 `anubis_ed25519.hex`;挑战页派生态 `human/pages/*.html` 与用户 `human/assets/` | **必须** |
| `./om_acme` → `/opt/om/acme` | ACME 账号私钥与签发缓存 | **强烈建议**(否则重建容器会重新注册/重签,易触发速率限制) |
| `./om_logs` → `/opt/om/nginx/logs` | 访问日志、拦截事件日志 | 默认挂载 |
| `./om_sites` → `/opt/om/sites` | 静态站点页面根目录(每个站点一层子目录) | 用静态站点时必挂 |

站点 / 上游 / 证书 conf 与防护规则会在**容器启动时自动从 SQLite 重建**,因此无需挂载 `nginx` 目录;**也不要**把宿主机目录挂载覆盖 `/opt/om/nginx/conf`(会遮蔽镜像内的 `nginx.conf` 与 `waf_access.conf`)。

## 🛡️ 开启防护

四类能力彼此独立、可任意组合,默认全部关闭;保存绑定即自动下发。

1. **防护节点**:「安全防护 → 防护节点」的本地引擎即可开箱使用 —— 配置目录 `/opt/om/nginx/lua`,证书目录与热加载命令**留空**(直接用后台已落盘证书、内置 `openresty -s reload`)。纳管远端节点时才需要填这两项。
2. **抗 CC**:「防护策略」设窗口 / 阈值 / 封禁时长,按站点渲染成一条 CC 规则,计数存 `ngx.shared.kvdb`;封禁期内的后续请求直接断连,可在「IP 名单 → 系统封禁」一键解封。
3. **规则库**:「规则库」是全局可复用规则(策略再「引用」它们,同一规则可被多个策略各自启停)。支持两种形态:
   - **Lua 脚本** —— 首启播种 32 条参考规则(注入、XSS、Webshell、框架利用、备份文件、协议异常、扫描器等),默认全部关闭;
   - **DSL 声明式** —— 结构化 JSON 的 `conditions + logic + action`,便于精确校验与复用,另播种 6 条示例。

   可用变量/函数:`waf.uri`、`waf.ip`、`waf.host`、`waf.method`、`waf.args`、`waf.userAgent`、`waf.reqHeaders`、`waf.queryString`、`waf.form`、`waf.toLower(s)`、`waf.startWith(s,p)`、`waf.endWith(s,p)`、`waf.contains(s,sub)`、`waf.pmMatch(s,list)`、`waf.rgxMatch(s,pat)`、`waf.inArray(v,arr)`、`waf.getVar(name)`、`waf.urlDecode/base64Decode/htmlEntityDecode`、`waf.kvFilter/jsonFilter`、`waf.ipCache`(`ngx.shared.kvdb`)、`waf.ipBlock`、`waf.block(silent)`、`waf.RULE_BLOCK / RULE_ALLOW`。

   返回约定:`return waf.RULE_BLOCK, "命中说明"` 拦截,`return waf.RULE_ALLOW` 放行并短路其后规则,`return false` 不命中。

   ```lua
   -- 拦截含 /etc/passwd 的请求
   if waf.uri and string.find(waf.uri, "/etc/passwd") then
       return waf.RULE_BLOCK
   end
   return false
   ```
4. **IP 名单**:「IP 名单」维护全局黑/白名单(单 IP 与 CIDR,IPv4/IPv6)。命中白名单**直接放行并跳过其后所有规则**(仅留一条审计事件,不计入拦截统计),命中黑名单直接拦截;增删改/启停**不需要 reload**,默认 ≤3 秒全面生效。
5. **人机验证**:见下一章。
6. **绑定下发**:「站点防护绑定」把 站点 ↔ 节点 ↔ 策略 关联;保存即自动同步并热生效。

> 规则命中会自动记录 IP 被拦截次数与 4xx/5xx 次数(独立的 `ipblock` 共享内存),播种的「高频攻击 / 高频错误」类规则正是基于这两个计数器做前置封禁。

## 🙋 人机验证(PoW 挑战)

内置第 4 类防护能力:让浏览器算一道哈希再放行,**没有验证码、不需要外部服务** —— 对真实访客几乎无感,对不肯算的脚本爬虫是硬成本。引擎作为受监督的子进程运行,只监听 `127.0.0.1:8923`,由 OpenResty 内部子请求访问,不额外占用对外端口,也不暴露到公网。

配置分三处,职责不重叠(本项目把「界面上能改但不生效」视为缺陷,所以同一参数只出现在能真正生效的那一层):

| 位置 | 管什么 |
| --- | --- |
| 「安全防护 → 防护策略 → 人机验证」 | **按站点**:三态开关、难度、算法、豁免路径 / UA / IP |
| 「人机验证」 | **进程级**:启用、运行形态、监听地址、默认难度与算法、Cookie 属性、fail-open、签名密钥、运行状态 |
| 「人机验证 → 挑战页」 | 挑战页外观(见下) |

**三态开关**(而非简单开/关):

| 取值 | 行为 | 用途 |
| --- | --- | --- |
| `关闭` | 不检查 | 默认 |
| `观察` | 只记事件,不拦截 | **上线第一步必用**:跑 24 小时,看「安全态势」的 human 维度评估误伤面 |
| `强制` | 下发 PoW 挑战 | 确认误伤面后再切 |

难度取 1–12(填 0 = 沿用全局默认 4),算法可选 `fast` / `slow` / `sha256` / `hashx` / `argon2id` / `metarefresh` / `preact`。

### ⚠️ 使用前提与边界

- **要求 HTTPS**。引擎下发 Cookie 无条件带 `Secure`,纯 HTTP 站点会因浏览器丢 Cookie 而**无限挑战循环**;因此默认只对 HTTPS 请求下发挑战,要强行放开需自己关开关并承担风险。
- **非浏览器客户端必须豁免**:App 内置 HTTP 库、SDK、支付回调、健康检查、监控探针都解不了 PoW,请用豁免路径 / UA / IP 放行;REST API 建议整体豁免,改用 CC + 规则防护。**`/.well-known/` 务必豁免**,否则同域名证书签发会被挡。(WebSocket 握手与 `OPTIONS` 预检已内置跳过,无需配置)
- **移动端可能反复验证**:pass 凭据绑客户端 IP(默认取自 `X-Real-IP`,这是引擎自身的防凭据盗用语义)。4G / WiFi 切换、运营商出口 IP 漂移、IPv6 临时地址重写都会让用户重新解题(仅换 UA 不会,已实测)。**移动端流量重的站点建议停在「观察」**。
- **难度不等于省容量**:难度每 +1,客户端计算量约 ×16,而服务端**签发**成本与难度无关(现网靶机难度 4 / 6 / 8 的服务端 QPS 极差仅 2.4%)—— 提高难度只消耗访客时间。`argon2id` 校验明显更吃 CPU 且在非 amd64/arm64 上极慢。**不建议超过 6**,尤其别用在边缘设备上。
- **改策略会重启引擎**(它没有热加载)。签名密钥持久化在 `om_data` 卷里,所以重启本身**不会**让已通过的访客失效;但改难度或算法会 —— 它们参与凭据哈希。正在进行中、尚未解完的挑战会失败,刷新即可。
- **挑战入口刻意不跑规则链**:`/.om-challenge/` 若走 WAF 规则就会「挑战页自己再触发一次挑战」,因此它不受 CC / 黑名单 / 名单规则覆盖;作为补位,该入口自带**按 IP 30 次 / 10 秒**的签发限流,超限返回 `429 + Retry-After`(窗口过后自动恢复,不是封禁)。若外层还有防护,可再对它单独限速。
- **只在本地引擎生效**:远端节点上引擎进程不可达,装上规则只会全部静默 fail-open,因此 v1 不给远端下发人机验证规则。
- **不构成硬依赖**:引擎二进制缺失不阻断镜像构建(后台显示「未安装」并提示不可用);进程不可达时默认 fail-open 放行(可改为阻断);挑战页改写失败则退回原页 —— 宁可不定制,也不能白屏。
- 默认全关:升级到本版本后行为与之前**完全一致**,直到你主动开启。

> 上线 / 回滚 / 错误码 / keep-last-good:`docs/anubis-runbook.md`;设计契约与实测记录:`docs/anubis-human-verification.md`。

### 🎨 定制挑战页

引擎开源版**本身不提供任何挑战页定制**(官方把这类能力归到了商业版)。本项目在 OpenResty 侧加了一层**反代 + HTML 改写**来实现,**不改引擎一行代码**:内容存 SQLite → 同步器渲染到 `om_data` 卷的磁盘文件 → Lua 按 TTL(默认 1 秒)读盘改写。因此同时满足:持久化(磁盘只是派生态,误删、重建容器、换机器都自动还原)、后台可编辑(全局默认页 + 每站点覆盖)、**零 reload 零重启,保存后约 1 秒全面生效**。

- **native(推荐)**:在官方页上**只插入、不删除** —— 改 `<title>`、注入 `</head>` 前的 `head_html`、`<body>` 后的 `body_top`、`</body>` 前的 `body_foot`,外加一段覆盖式 `css`。升级引擎最不容易坏。注意 `title` 只改**浏览器标签页**:可见大标题 `<h1 id="title">` 由官方 JS 运行时反复重写,静态改它无效。
- **custom(整页接管)**:你自己写整页 HTML,必须同时包含 `{{ANUBIS_HEAD}}`(原 `<head>` 内层)与 `{{ANUBIS_BODY}}`(原 `<body>` 内层)—— 挑战数据 JSON 与解题入口全在 `{{ANUBIS_HEAD}}` 里,进度条 DOM 在 `{{ANUBIS_BODY}}` 里,**省掉任一段 PoW 就永远解不完**,而后台看起来是「保存成功」。因此后台直接拒存,运行期还会再校验一次(磁盘模板绕过后台校验)。另支持 `{{TITLE}}`、`{{REDIR}}`;写 CSS 可用的原生锚点是 `#status`(文案)、`#progress`(进度槽)、`.bar-inner`(填充)。
- **自己的图片 / 字体 / CSS**:放进 `/opt/om/data/human/assets/`,页面里用 `/.om-challenge/assets/logo.svg` 引用 —— **文件放上去就能用**,无需同步、无需重启(该目录不开放列举)。
- **想用 git 管模板**:在「人机验证」页把「内容真相源」切为 `disk`,直接编辑 `/opt/om/data/human/pages/global.html` 与 `site-<id>.html`;后台保存不会覆盖已存在的文件(只在缺失时播种),切回 `db` 立即以库内容重盖磁盘。
- **改完没变化?** 按序确认:「改写层」不是 `off`(off = 完全不接管页面,保存自然无效)→「内容真相源」没被切到 `disk` → 再等够「页面缓存 TTL」秒。

> 详细写法与生效链路:`docs/anubis-challenge-page.md`。

## ⚠️ 能力边界

- 防护引擎覆盖**请求阶段(access)**的规则能力:CC、IP 黑白名单、Lua / DSL 规则、人机验证;**不含**语义 / AI / RASP 这类商业引擎能力,也**不含**响应阶段规则。
- 本项目面向**无 MySQL、SQLite 单镜像、完全自托管**的场景,不追求与商业 WAF 的功能对齐。
- 首次启动会自动播种一个「本地引擎」节点(`config_dir=/opt/om/nginx/lua`),开箱即用;数据面固定读取 `/opt/om/nginx/lua/om_waf/index.txt`,**请勿更改本地引擎的配置目录**。
- IP 归属地统计为**可选**能力,依赖 `libmaxminddb` 与 `geoip.mmdb`;二者缺失时运行期自动降级(已对 worker 初始化做兜底),**不影响**站点反代与拦截。
- 拦截事件按保留窗口自动剪枝(默认 90 天),访问日志按天轮转(默认保留 30 天),两者在「设置 → 日志设置」调整。

## 🧑‍💻 本地开发

```bash
# 后端(需 Go 1.24+;SQLite 走纯 Go 驱动,CGO 可关闭)
CGO_ENABLED=0 go build -o oms .

# 前端(Vue 3 + Vite;产物输出到 frontend/dist 供 go:embed)
cd frontend/web && npm install && npm run build
```

> 交叉编译部署目标请用 `GOOS=linux GOARCH=amd64`;数据目录与 `nginx/` 从可执行文件同目录推导。

## 🙏 感谢

本项目站在以下三个优秀开源项目的肩膀上:

- **[openresty-manager](https://github.com/Safe3/openresty-manager)** —— 强大的 OpenResty 管理控制面,本项目的主体。
- **[uuWAF(南墙)](https://github.com/Safe3/uusec-waf)** —— 提供开源 Lua 规则引擎与规则 DSL 参考。
- **[Anubis](https://github.com/TecharoHQ/anubis)**(MIT,© Xe Iaso)—— 人机验证的 Proof-of-Work 引擎,镜像内烘焙的是其 **v1.29.1 未修改官方二进制**,以 subrequest 模式集成;挑战页定制全部在 OpenResty 侧完成,**不存在上游分叉**。许可条款以官方仓库为准,请在使用时一并遵循。

## 📄 许可

本项目继承自「感谢」章所列的上游主体项目,采用 **GNU Affero General Public License v3.0(AGPL-3.0)**。使用时请同时遵循所依赖上游组件的许可条款。
