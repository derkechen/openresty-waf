# 人机验证(Anubis)运维手册

适用版本:Anubis v1.29.1 · openresty-waf(OM)当前主干
配套阅读:方案本体 [anubis-human-verification.md](./anubis-human-verification.md)、定制手册 [anubis-challenge-page.md](./anubis-challenge-page.md)、测试规范 `test/anubis-test-spec.md`

本手册只回答三件事:**怎么上线**、**怎么回滚**、**出问题时按什么顺序查**。原理一律不重复,需要时给章节链接。

---

## 一、上线路径(四步,每步都能单独停住)

| 步骤 | 操作 | 观察什么 | 停在这里的代价 |
|---|---|---|---|
| 1 | 系统设置 → 人机验证 → `enabled=true`、`managed=managed`,保存 | 状态条 `已安装=是`、`运行中=是`、`受保护站点数=0` | **零流量影响**。此时没有任何站点产出 `human-*.lua`,Anubis 进程在跑但不服务任何人 |
| 2 | 单个站点策略 → `challenge_mode=observe`,同步 | 态势页出现 `category=human action=challenge` 的事件;业务码仍是 200 | **零拦截**。观察模式只记事件不下发 307,这是专门留的误伤评估档位 |
| 3 | 观察 24h,确认误伤面 → 切 `enforce` | 真实浏览器能走完进度条并回原页;`/om_stats` 计数无倍增 | 只对这一个站点生效,可单点回退 |
| 4 | 逐站点推广 | 每站点独立切,不必一次全量 | — |

上线前必须确认的三件事:

1. **站点已启用 HTTPS**。Anubis 的 `http.SetCookie` 无条件按 `cookie_secure` 下发(默认 `true`);纯 HTTP 站点上浏览器会丢掉该 Cookie → **无限挑战循环**。OM 的默认防线是 `require_https=true`(非 HTTPS 请求直接不下发挑战),不要在没搞清后果前关掉。
2. **API/回调路径已豁免**。App 内置 HTTP 库、支付回调、健康检查、监控探针都无法解 PoW。用「豁免路径 / 豁免 UA / 豁免 IP」放行,REST API 建议整体豁免并改用 CC + 自定义规则防护。
3. **`/.well-known/` 在豁免里**。证书续期走 HTTP-01,被挑战挡住的后果是证书过期,比误放一个爬虫严重得多。OM 渲染的挑战页链路本身不经过 WAF 准入,但 `/.well-known/acme-challenge/` 是站点自己的 location,仍会命中 `human-*.lua`。

---

## 二、状态页字段含义(`GET /api/v1/admin/anubis/status`)

| 字段 | 含义 | 为假/异常时意味着 |
|---|---|---|
| `installed` | 镜像里 `/opt/om/bin/anubis` 存在且可 `stat` | 构建期下载失败(best-effort 不阻断镜像)→ 人机验证整体不可用,需重新出镜像或改 `managed=external` |
| `enabled` | 全局开关 | 关掉 = 一键回滚,见第三节 |
| `managed` | `managed` / `external` / `disabled` | `external` 时 OM **只渲染 upstream 地址,不代管进程**,进程死活由你自己负责 |
| `running` / `pid` | 由 OM 启动的子进程是否存活 | 与 `enabled` 不一致 → 看 `last_error` 与 `log_tail` |
| `version` | 进程 `--version` 输出 | 用于确认烘焙版本,升 Anubis 后必须重跑 §12.3 用例 12/13(挑战页定制与版本耦合) |
| `bind` | 进程监听地址 | 后端校验拒绝 `0.0.0.0`;若与 `conf/anubis.conf` 的 upstream 不一致 → check 全部连不上,走 fail-open |
| `protected_hosts` | 当前 `challenge_mode != off` 的策略数(按站点绑定去重) | 与你以为的启站点数不符 → 检查站点是否绑定到**本节点**、站点是否有域名 |
| `state` | `off` / `running` / `error` / `external` | `error` = 最近一次启动失败且仍在退避窗口内 |
| `last_error` | 最近一次 `Ensure` 的错误文本 | 常见值见第五节 |
| `log_tail` | 进程 stderr 的**尾部 64KB** 环形缓冲 | 进程 `log.Fatalf` 的真实原因只在这里,不在 OM 自己的日志里 |
| `desired` | 期望态指纹(`sha256(args + policy 字节 + 密钥指纹)`) | 两次保存之间该值变了而 PID 没变 → 幂等逻辑有 bug;反之 → 进程没跟上配置 |
| `page_dir` / `asset_dir` / `rewrite` / `page_sync` | 挑战页落盘位置与当前生效方式 | 见定制手册第四节 |

---

## 三、回滚矩阵

**优先用最小的那一级。** 从下往上影响面递增。

| 级别 | 操作 | 生效时间 | 是否 reload nginx | 是否重启 Anubis | 已通过的 pass Cookie |
|---|---|---|---|---|---|
| 单站点摘除 | 该站点策略 `challenge_mode=off` → 同步 | 一次同步(≤数秒) | 是 | **是**(policy.yaml 变了) | 不失效(密钥没变) |
| 只关挑战页定制 | 系统设置 `page_rewrite=off` → 保存 | ≤1s(challenge_uri 随下次同步回落 `/.within.website/`) | 是(要重渲染 `human-*.lua`) | **否**(不进进程指纹) | 不失效 |
| 全局停用 | 系统设置 `enabled=false` → 保存 | 一次同步 | 是 | 是(进程停止) | 不失效,但没有进程来校验 |
| 切外部实例 | `managed=external` + 填 `bind` | 一次同步 | 是 | OM 不再管 | 取决于对方实例的密钥 |
| 彻底撤销 | 上面全关 + 无需回滚镜像 | — | — | — | 静态 `include` 与一个 `down` 的 upstream 留在镜像里,零流量影响 |

关于「重启」必须知道的两点:

- Anubis **没有 fsnotify、也没有 SIGHUP**,策略文件改了必须重启进程才生效。这是上游实现,不是 OM 的选择。
- ED25519 密钥持久化在 `/opt/om/data/anubis_ed25519.hex`(`om_data` 卷)→ **重启不使已发 pass 失效**;但**正在进行、尚未解完**的挑战会失败,客户端重试即可。
- `POST /api/v1/admin/anubis/key/reset` 会让**所有已通过的浏览器重新挑战**。只在密钥疑似泄漏、或换机器后需要重建信任时才用。

---

## 四、产物位置速查

```
/opt/om/data/anubis/policy.yaml              Anubis 策略(同步器渲染,勿手编)
/opt/om/data/anubis/policy.yaml.lastgood     上一份可用策略(秒退时自动回滚用)
/opt/om/data/anubis_ed25519.hex              pass JWT 的签名密钥,0600
/opt/om/data/human/pages/*.html              挑战页派生态(全局页 / site-<id>.html)
/opt/om/data/human/pages/index.lua           存在位表 + ttl + rewrite,Lua 一次读盘完成选页
/opt/om/data/human/assets/                   用户图片/字体/CSS,alias 直读,无需同步
/opt/om/nginx/conf/anubis.conf               upstream anubis_backend(Go 渲染)
/opt/om/nginx/conf/anubis_locations.conf      静态接缝(镜像内烘焙,不随策略变化)
<ConfigDir>/om_waf/rules/human-<site>.lua    站点级人机验证规则(字母序最后执行)
<ConfigDir>/om_waf/index.txt                 规则清单,cc- < custom- < human-
/opt/om/nginx/logs/waf_events.log            事件,category=human
```

全部在 `om_data` 卷内的路径 → 容器重建/镜像升级不丢。`anubis_locations.conf` 在镜像里 → 改它必须重新出镜像。

---

## 五、排障决策树

### 5.1 站点被 500 了

不该发生。链路上每一层都有兜底,若真出现 500,按序查:

```bash
docker exec openresty-waf sh -c 'tail -n 100 /opt/om/nginx/logs/error.log | grep -E "anubis|challenge_page|traceback"'
```

- `[anubis] ... attempt to index` → `anubis.lua` 里对 `res` 的假设破了,通常是 `ngx.location.capture` 返回 nil。检查 upstream:`grep -A3 'upstream anubis_backend' /opt/om/nginx/conf/anubis.conf`,再 `ss -lnt | grep 8923`。
- `[challenge_page]` 开头的 WARN → **不是 500 原因**,那是降级痕迹(契约:任何改写失败都退回原样输出)。
- 没有 lua 报错但 500 → 与 `nginx -t` 不一致的配置:`docker exec openresty-waf sh -c 'openresty -p /opt/om/nginx -t'`。

### 5.2 Anubis 不可达,但站点照常放行

这是**设计行为**(`fail_open=true`),不是故障。确认它确实在兜底:

```bash
docker exec openresty-waf sh -c 'tail -n 50 /opt/om/nginx/logs/waf_events.log | grep anubis_unavailable'
```

看到 `detail=anubis_unavailable:<状态>` → fail-open 正在工作。要阻断而非放行,把系统设置里 `fail_open` 关掉(代价:进程挂 = 整站不可用)。

### 5.3 进程反复重启 / 状态停在 `error`

```bash
docker exec openresty-waf sh -c 'cat /opt/om/data/anubis/policy.yaml'
curl -s -H "Authorization: Bearer $T" http://127.0.0.1:34567/api/v1/admin/anubis/status | python3 -m json.tool
```

按 `log_tail` 里的上游报错对照:

| 上游报错关键字 | 根因 | 动作 |
|---|---|---|
| `no bot rules defined` / `ErrNoBotRulesDefined` | `bots` 为空 → `log.Fatalf` | 同步器总会追加 `om-default-allow`,若真出现说明 `renderAnubisPolicy` 被绕过;检查是否有人手编了 `policy.yaml` |
| `status_codes` 相关校验失败 | `CHALLENGE`/`DENY` 为 0 | 同上,恢复渲染产物 |
| CEL 表达式解析失败 | 站点域名里有异常字符,或 `policy_preset=default` 导入的官方规则与本版语法不符 | 先 `policy_preset=minimal` 摘掉导入项;域名侧后端已做 JSON 转义,若仍失败请把该站点改成 `off` 再报 issue |
| `listen tcp ...: bind: address already in use` | `bind` 端口被占 | 改系统设置里的监听地址(必须是 `host:port` 且非 `0.0.0.0`),或停掉占用进程 |
| 启动即退出且无输出 | 二进制不可执行/架构不符 | `docker exec openresty-waf sh -c '/opt/om/bin/anubis --version'`;`installed=false` 说明构建期没拿到二进制 |

退避规则:连续失败按 `1m → 5m` 拉长重试间隔,cron 每分钟调 `Ensure` 做兜底。手动催一次:`POST /api/v1/admin/anubis/restart`。

### 5.4 keep-last-good 是怎么救回来的

`pkg/anubis/proc.go`:新进程若**在 1.5s 内退出**,判定为「策略文件非法导致 `log.Fatalf`」,于是

1. 用 `policy.yaml.lastgood` 覆盖回 `policy.yaml`;
2. 重新拉起(这次通常能起来,站点继续按旧规则受保护);
3. 返回 error → 落进 `WafSyncState.Error`,前端下发结果区可见,内容形如 `策略文件疑似非法,已回滚 last-good 后重启`。

**运维要点**:看到这条不要直接再保存一次同样的配置(会再次写坏),而应当
`diff /opt/om/data/anubis/policy.yaml /opt/om/data/anubis/policy.yaml.lastgood` 找出是哪条规则非法,回到 UI 改源头。SQLite 才是真相源 —— 手改 `policy.yaml` 会在下一次同步被覆盖。

### 5.5 挑战解不完(进度条走完又回到挑战页)

按这个顺序排,命中率从高到低:

1. **站点是不是纯 HTTP** → Cookie 被 `Secure` 挡掉。用 `curl -sk -D-` 看 `Set-Cookie` 是否含 `Secure`;确认 `require_https=true` 时本不该下发挑战。
2. **`/.om-challenge/` 是否被 WAF 自己拦了** → 该 location 必须不 `include waf_access.conf`。若你给站点加了自定义 location 覆盖了它,`nginx -T | grep -A5 om-challenge` 看一眼。
3. **`Set-Cookie` 在改写层丢了** → 会被 Anubis 判定为「无 Cookie 能力」。定制手册第 7 节的排查命令可查。
4. **刚改过难度/算法** → Anubis 的 pass JWT 里带 `rule.Hash()`,规则一变,已通过的客户端要重新解一次。**这是设计,不是缺陷。**
5. **1/64 随机 DENY** → 客户端 `Accept-Encoding` 不含 `gzip` 时 Anubis 会随机直接拒绝。改写层为此同时走了 `gunzip on` 与 Lua FFI zlib 两条路;若你在链路前面还有一层 CDN/反代剥掉了这个头,就会出现偶发的「挑战页变成拒绝页」。

### 5.6 改了挑战页没变化

先看状态再看文件,三步定位(详见定制手册第七节):

```bash
docker exec openresty-waf sh -c 'ls -l --time-style=full-iso /opt/om/data/human/pages/'
docker exec openresty-waf sh -c 'cat /opt/om/data/human/pages/index.lua'
docker exec openresty-waf sh -c 'grep -c "site-<id>" /opt/om/data/human/pages/index.lua'
```

- 文件 mtime 没变 → `page_sync=disk`,磁盘为准,后台保存不覆盖(这是特性)。改回 `db` 立即重盖。
- 文件变了但页面没变 → 还没过 `page_cache_ttl`;或该站点策略已 `off`(没有入口指向 `/.om-challenge/`)。
- `index.lua` 里没有这个站点 → 选页只看 `pages` 表,磁盘上残留的 `.html` 不会造成幽灵页面。

### 5.7 态势页看不到人机验证事件

- 该站点是不是 `observe`/`enforce`(`off` 不产出 `human-*.lua`);
- `<ConfigDir>/om_waf/index.txt` 里有没有 `om_waf/rules/human-<site>.lua`;
- 事件归因看 `rule` 字段,不看状态码:`grep '"rule":"om_waf/rules/human-' waf_events.log | tail`。

---

## 六、性能与容量

| 参数 | 影响 | 建议 |
|---|---|---|
| `difficulty` | 客户端计算量约 **每 +1 就 ×16**;服务端校验成本基本不变(`fast`/`sha256` 极快) | 默认 4。低端设备上 >6 会有明显卡顿;上限由 §12.3 用例 28 的实测曲线决定,别拍脑袋调 |
| `algorithm` | `fast` 兼容最好;`hashx`/`argon2id` 抗 GPU 更强;`metarefresh` 是无 JS 降级;`preact` 页面更美观但体积大 | **`argon2id` 在非 amd64/arm64 上校验很慢**(wasm 解释执行),异构环境慎用 |
| `fail_open` | 打开时 Anubis 挂掉 = 人机验证静默失效(但站点可用) | 面向公众的站点保持 true;对可用性要求低于安全性的内部系统可改 false |
| 进程资源 | 单容器多一个 Go 进程,稳态内存数十 MB | 挑战页吞吐与 check 子请求开销的实测见 §12.3 E 组(用例 27–29) |

`/opt/om/data/human/pages/` 下的 HTML 只有几 KB,Lua 侧按 1s TTL 读盘的开销可忽略 —— 不要把「实时生效」理解成需要额外容量。

---

## 七、命令速查

```bash
# 只看,不改:配置 + 状态 + 产物 + 进程 + 监听 + 规则清单
curl -s -H "Authorization: Bearer $T" http://127.0.0.1:34567/api/v1/admin/anubis/status | python3 -m json.tool
docker exec openresty-waf sh -c 'ls -l /opt/om/data/anubis /opt/om/data/human/pages'
docker exec openresty-waf sh -c 'pgrep -fa "anubis --target"'
docker exec openresty-waf sh -c 'ss -lntp | grep 8923'
docker exec openresty-waf sh -c 'find /opt/om -name index.txt -exec cat {} +' | sort

# 语法自检(enabled=false 时也必须通过,靠 upstream 的 down 保名)
docker exec openresty-waf sh -c 'openresty -p /opt/om/nginx -t'

# 强制一次 Ensure(幂等,期望态未变时零重启)
curl -s -X POST -H "Authorization: Bearer $T" http://127.0.0.1:34567/api/v1/admin/anubis/restart

# 端到端回归(需先 setup,姿势见 test/ssh-access.md:scp -> tr -d '\r' -> bash)
bash test/scripts/anubis-env-check.sh          # 能力/模块/端口/烘焙自检
python3 test/scripts/anubis-setup.py --mode observe
bash test/scripts/anubis-verify.sh
python3 test/scripts/anubis-page-verify.py --site-id 0
python3 test/scripts/anubis-teardown.py --hard

# 离线改写断言(不依赖 Anubis 进程,升 Anubis 版本后必跑)
docker exec -i openresty-waf /usr/local/openresty/luajit/bin/luajit - \
  < test/scripts/anubis-rewrite-test.lua
```

> 最后一条依赖测试脚本已 `scp` 进容器;更省事的做法是把 `anubis-rewrite-test.lua` 与 `test/fixtures/anubis-page.html` 一起 `docker cp` 到 `/tmp/`,再 `luajit /tmp/anubis-rewrite-test.lua /opt/om/nginx/lua/om_challenge_page.lua /tmp/anubis-page.html`。

---

## 八、能力边界(别在工单里重复回答)

1. **远端引擎节点不支持**:策略只在本机渲染与监督。`challengeSpecs` 对非本地节点不产出 `human-*.lua`,避免远端因 Anubis 不可达而全部 fail-open(静默失效)。
2. **只定制挑战页,不定制 DENY/错误页**:拒绝走 `check 403` → 项目既有拦截页;Anubis 的 `/~error` 类页面在 subrequest 模式下不在链路上。
3. **不接 Anubis 自带 metrics(`:9091`)进面板**,不引入 `store: bbolt/s3/valkey`,不做 honeypot/WEIGH 面板 —— 都是 v2 扩展点。
4. **`policy_preset=default` 有越域风险**:导入的官方规则不限定 `host`,会对所有**到达 Anubis** 的请求生效。因为只有启用的站点会调 check,影响可控,但启用前建议按 §12.3 用例 10 实测一遍。
5. **挑战页定制与 Anubis 版本耦合**:`native`/`custom` 都依赖「挑战数据内联在 `<head>`」这个实现细节。升级 Anubis 后即便页面还能打开,定制样式也可能静默降级(只留一条 WARN)。
6. **assets 没有上传 UI**:v1 靠挂卷或 `docker cp`。
