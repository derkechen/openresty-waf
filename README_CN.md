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
- **一键部署**:GitHub Actions 构建镜像推 GHCR;目标服务器拷贝 `docker-compose.yml` 直接运行。

## 🏗️ 架构

```
客户端 ──▶ OM OpenResty(80/443,已并入 WAF 引擎,清洗/拦截)
                 │  access_by_lua: waf.run() 执行渲染出的规则
                 ▼
            反向代理 ──▶ 后端服务
                 ▲
       SQLite(唯一真源)── 站点/证书/策略/规则/绑定
                 │
        同步器 pkg/waf:渲染 nginx/lua/om_waf/{index.txt,rules/*.lua} → reload 热生效
```

- **控制面**:Go + Echo + GORM(SQLite),内嵌统一前端(Vue 3 + Vite)。
- **数据面**:OM 自带 OpenResty;新增 `nginx/conf/waf_access.conf`(接入 access 阶段)与 `nginx/lua/waf.lua`(规则引擎适配层)。
- **同步器**:`pkg/waf` 从数据库派生规则文件,基于 sha256 指纹实现幂等下发与漂移清理。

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
| `./om_data` → `/opt/om/data` | SQLite 主库、`config.json`、签发后的证书 PEM | **必须** |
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

## ⚠️ 能力边界

- 本融合路径覆盖 uuWAF 的**开源 Lua 规则 DSL**(含 anti-CC 样例),**不含**官方闭源镜像里的语义 / AI / RASP 引擎。
- 需要完整 uuWAF 产品能力时,请改用官方方案(其依赖 MySQL);本项目的设计目标是**无 MySQL、SQLite 单镜像**。
- 首次启动会自动播种一个「本地引擎」节点(`config_dir=/opt/om/nginx/lua`),开箱即用;数据面 `nginx/lua/waf.lua` 固定读取 `/opt/om/nginx/lua/om_waf/index.txt`,请勿更改本地引擎的 `config_dir`。
- GeoIP 统计为**可选**能力,依赖 `libmaxminddb` 与 `geoip.mmdb`;二者缺失时运行期会自动降级(已对 worker 初始化做 pcall 兜底),**不影响**站点反代与 WAF 拦截。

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

## 📄 许可

本项目继承自 openresty-manager,采用 **GNU Affero General Public License v3.0(AGPL-3.0)**。使用时请同时遵循上游项目及 uuWAF 相关组件的许可条款。
