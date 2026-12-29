# 人机验证(Anubis)运维手册

适用版本:Anubis v1.29.1 · openresty-waf(OM)当前主干
配套阅读:方案本体 [anubis-human-verification.md](./anubis-human-verification.md)、定制手册 [anubis-challenge-page.md](./anubis-challenge-page.md)、测试规范 `test/anubis-test-spec.md`

本手册只回答三件事:**怎么上线**、**怎么回滚**、**出问题时按什么顺序查**。原理一律不重复,需要时给章节链接。

> 克隆本仓库的读者注意:文中出现的 `test/…` 脚本与产物路径**不在仓库里** —— `test/` 含真实
> IP 与默认口令,按测试规范红线 7 整目录不入库。这里把它们当“可复现的手法和判据”来读,
> 需要自己重建工装时参考各小节里的命令本身。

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

> 判活请打 `http://127.0.0.1:9091/metrics` 或 `/opt/om/bin/anubis -healthcheck -metrics-bind=127.0.0.1:9091`，
> **不要打 8923** —— `--target=` 置空时根路径与 `/healthz` 本来就是 500（见 §七）。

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
5. **1/64 随机 DENY** —— 并且与**压缩开关是同一个谓词**：`lib/http.go` 的随机 DENY 门与
   `internal/gzip.go` 的压缩开关都读 `strings.Contains(Accept-Encoding, "gzip")`。取页子请求
   因此**强行带 `Accept-Encoding: gzip`**（不存在「既避开 DENY 又不压缩」的头取值），
   解压由改写层的 Lua FFI zlib 完成。若你在链路前面还有一层 CDN/反代剥掉了这个头，
   就会出现偶发的「挑战页变成拒绝页」。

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
- 以上都正常却仍像没生效 → 看 `error.log` 里 `[om_challenge_page.lua]` 的降级原因,每条 passthrough
  都留了 tag:`loc`(丢了外域 Location)/ `body`(上游空 body)/ `status`(状态码不可改写)
  / `select`(没选中可用页,会带 `site_id` 与 `rewrite` 值)。实测改页到全量生效 **18–25ms**。

### 5.7 态势页看不到人机验证事件

- 该站点是不是 `observe`/`enforce`(`off` 不产出 `human-*.lua`);
- `<ConfigDir>/om_waf/index.txt` 里有没有 `om_waf/rules/human-<site>.lua`;
- 事件归因看 `rule` 字段,不看状态码:`grep '"rule":"om_waf/rules/human-' waf_events.log | tail`。

### 5.8 容器重建后规则/人机验证静默归零,而面板仍显示 `result=ok`

这是 L2 实测撞到的 **P0(改进计划 I-28)**,症状专一:**升级后什么都没改,但防护没了**。
典型表现是业务照旧 200、挑战入口 502(`error.log` 里刷 `no live upstreams while connecting to
upstream … subrequest: "/__anubis_page"`),而在 `enforce` 下更阴 —— 是**静默放行**而不是 502,
因为 `anubis.lua` 对 `check` 子请求是 fail-open 设计。

三条只读判据(任一命中就是它,全不命中则往 §5.1/§5.2 走):

```sh
# 1) baked 版与渲染版的行号差:8 行注释 vs 2 行注释
#    第 9 行 = 镜像出厂内容(从未被写);第 3 行 = 同步器写过
docker exec openresty-waf sh -c "grep -n 'upstream anubis_backend {' /opt/om/nginx/conf/anubis.conf"
# 2) mtime 必晚于容器启动:COPY 保留构建上下文 mtime,早于启动就是“本次启动从未写过”
docker exec openresty-waf sh -c 'date -r /opt/om/nginx/conf/anubis.conf +%s'
docker inspect -f '{{.State.StartedAt}}' openresty-waf
# 3) 规则目录递归计数(顶目录只有 index.txt/manifest.json/rules 三项,真规则在 rules/ 里)
docker exec openresty-waf sh -c "find /opt/om/nginx/lua/om_waf -name '*.lua' | wc -l"
```

注意两个取证坑:容器是 BusyBox,`ls` **不认** `--time-style=full-iso`;而 `grep -c X || echo NA`
在计数为 0 时会返 `"0\nNA"`(`grep -c` 已经打印了 `0` 但退出码非 0),归一化要放在调用方。

上面三条已经固化成一件只读工装(不碰配置、不碰容器写入,唯一的本地写是一个 `mktemp` 响应体且跑完
就删),升级后先跑它再考虑要不要动任何东西:

```sh
sh /tmp/anubis-l2-drift.sh [container] [ip] [domain]   # 默认 openresty-waf 127.0.0.1 waf.boyu.site
# 干净现场的实际输出(test/artifacts/l2_drift_clean.txt,修复前的漂移现场对比见 §6.14):
#   PASS  1 om_waf rule files present  (count=30)
#   INFO  2 human-<site>.lua deployed  (count=1)
#   PASS  3 anubis.conf carries the rendered upstream  (upstream on line 3; down=0)
#   PASS  4 anubis.conf was written by this boot  (mtime-start=2361s)
#   PASS  5 business path answers  (code=200)
#   PASS  6 challenge entry answers  (code=401 bytes=7046)
#   drift assertions: PASS=5 FAIL=0  →  DRIFT_CLEAN
```

根因一句话:`node.ConfigDir=/opt/om/nginx/lua` 与 `/opt/om/nginx/conf` 都烘在**镜像层**
(`deploy/Dockerfile` 的 `COPY nginx /opt/om/nginx`,而 compose 只挂 data/acme/logs/sites 四个 bind),
但 `waf_sync_state` 存在 `om_data` 卷的 `data.db` 里 ⇒ 跨重建存活。修复前同步器只按指纹早退,
把“指纹匹配”当成了“已部署”;现在 `pkg/waf/sync.go` 的 `hasDeployDrift` 会逐个把渲染内容与磁盘
字节比对,所以**升级后不做任何动作也会自动收敛**(cron 兜底一个周期内)。

如果跑的是不含该修复的旧镜像,用应急口子把现场收敛回来(它靠“让指纹变一次再变回来”绕开早退,
跑完 DB 里的值与进入时逐字段一致,不是“改配置”):

```sh
python3 /tmp/anubis-l2-forcesync.py     # 期望 PASS=10 FAIL=0 / FORCE_SYNC_DONE
```

它跑完要用 `anubis-l2-drift.sh` 再测一次以确认现场真的收敛了(而不是“脚本自己说好了”)。

上线前自检至少查三处:重建后(不是 `restart`,它不重置可写层)`om_waf` 递归 `*.lua` 不为 0、
`anubis.conf` 的 `upstream` 在第 3 行且无 `down`、挑战入口非 5xx —— 这三处就是 `anubis-l2-drift.sh`
的判据 1/3/6,直接跑它而不是手抄命令。

---

## 六、性能与容量

| 参数 | 影响 | 建议 |
|---|---|---|
| `difficulty` | 客户端计算量约 **每 +1 就 ×16**;服务端**签发**成本实测与难度无关 | 默认 4。低端设备上 >6 会有明显卡顿;上限由用例 28 的实测曲线决定,别拍脑袋调。**已实测（2026-12-29）**：d4/d6/d8 的服务端 QPS 为 222.4 / 226.3 / 221.0，极差 2.4% 且非单调 ⇒ 提高难度不会吃掉服务端容量，代价全在客户端。**服务端校验也已采到真值**（`anubis-l2-pow.py` 自带求解器，见改进计划 I-23 已闭合）；**仍未实测**：低端设备的浏览器解题 wall time，所以本轮**不下推荐上限** |
| `algorithm` | `fast` 兼容最好;`hashx`/`argon2id` 抗 GPU 更强;`metarefresh` 是无 JS 降级;`preact` 页面更美观但体积大 | **`argon2id` 在非 amd64/arm64 上校验很慢**(wasm 解释执行),异构环境慎用 |
| `fail_open` | 打开时 Anubis 挂掉 = 人机验证静默失效(但站点可用) | 面向公众的站点保持 true;对可用性要求低于安全性的内部系统可改 false |
| 进程资源 | 单容器多一个 Go 进程 | **已实测（靶机现网实例，同机常驻其它站点）**：`anubis` RSS 峰值稳定在 **61~75 MiB**，容器 CPU 峰 31%（`off`）→ 62%（`enforce` + custom 整页）；`mode=off` 时进程被**真的停掉**（RSS 采样为 0）而不是空转 |

### 6.1 挑战链路的实测吞吐（`-c 100 -d 60`，靶机现网容器、同机常驻其它站点）

| 场景 | QPS | P50 | P95 | 错误率 |
|---|---|---|---|---|
| 挑战页（不改写，透传官方页） | 239.6 | 341 ms | 801 ms | 0% |
| 挑战页（`native` 注入） | 224.4 | 360 ms | 865 ms | 0% |
| 挑战页（`custom` 整页模板） | 216.4 | 377 ms | 910 ms | 0% |
| 业务路径 `enforce`（无 pass） | 224.7 | 344 ms | 827 ms | 0% |
| 业务路径 `off`（基线） | 277.6 | 325 ms | 666 ms | 0% |

两个可用结论：① **改写层确实有成本且单调**（不改写 > `native` > `custom`），但在 `c=100` 下它没把挑战页
打成瓶颈，三腿零传输错误；② **`enforce` 的真实容量代价看“已持 pass”那条腿，不是看 307 那条**。

用例 29 的三腿（同轮 `-c 100 -d 30`，`test/artifacts/l2_c29_releg.txt`）把这句话坐实了：

| 腿 | 工况 | QPS | P50 | P95 | 归一化 CPU |
|---|---|---|---|---|---|
| A | `enforce` + 无 Cookie（一律 307 转挑战入口） | 240.6 | 320.3 | 808.4 | — |
| B | `enforce` + **有效 pass Cookie**（每请求一次 `check` 子请求 + 回源） | **175.0** | 448.3 | **1006.3** | 0.221 %/(req/s) |
| C | `off`（完全不过 Anubis） | 258.5 | 335.7 | 732.5 | 0.194 %/(req/s) |

⇒ **B 对 C：QPS -32.3% / P50 +33.5% / P95 +37.4% / P99 +30.2% / avg +36.7% / 按请求归一化 CPU +14.1%**。
轮内分辨率约 2~3%，30%+ 的量级远在噪声之上，**这一组可以当结论用**。
注意两个读数陷阱：腿 A 的 240.6 反而**低于**回源拿 200 的腿 C —— `check` 子请求串行在 access 阶段的
代价比一次整页回源还高；而原始 `cpu_peak` 显示 B(38.7%) < C(50.1%) 是**吞吐更低的假象**，
必须用归一化值，否则会把结论读反。

> 给容量决策的口径：给一个**已有高 QPS 的业务站点**开 `enforce` 时，要按 **约 1/3 吞吐**预留，
> 而不是按旧文档里那句“约 -19%”（那是拿腿 A 算的，而腿 A 不是稳态）。稳态下绝大多数真实请求
> 都持 pass，所以该看腿 B。选型表建议：高 QPS / API 类站点先用 `observe`，或把业务接口放进
> `challenge_exempt_paths`（注意：豁免是 capture 之前 `return false`，拿到的是“不过 Anubis”，
> 与“已认证放行”不是一回事）。

> 引用旧数字前必须知道的事：“它们是**上界**、没采到已持 pass Cookie 的腿”这句话 **已作废**
> （见改进计划 I-23 闭合与报告 §6.12.4）。“跨轮不可比”仍然成立：同一工况跨轮能差 7%（同轮内
> 分辨率约 2~3%），所以腿间排序可信，而“改写层成本 = 6.3%”这种跨轮绝对百分比**不要引用**。

### 6.2 自己跑压测：怎么避免量到的是封禁而不是 Anubis

抗 CC 规则会把压测端自己封掉，而且症状看起来像“服务挂了”。现网默认（`cc_window=60
cc_threshold=60 cc_block_time=300`）意味着 **60 次/60 秒即触发，封 300 秒**，而命中后走的是
`waf.block(true)` 的静默分支：不写访问日志、不返 403，直接断开，客户端只看到
`RemoteDisconnected`。按下面三条做：

1. **归因只看事件表，不看状态码**：
   `docker exec openresty-waf sh -c 'tail -n 2000 /opt/om/nginx/logs/waf_events.log'`
   → 看有没有 `"rule":"om_waf/rules/cc-<site>.lua","detail":"silent_close"`。
2. **打挑战入口自带限流，抬阈值也不免**：`location ^~ /.om-challenge/` 刻意**不** include
   `waf_access.conf`（否则挑战页自己会再触发一次人机验证而死循环），所以整套 WAF（含抗 CC）
   都不覆盖它。作为补偿，入口**自带按源 IP 的限流：30 次/10 秒**，超限直回 **429 + `Retry-After`**
   并带 `x-om-challenge: rate-limited`（改进计划 I-21 方案 B）。后果：**压挑战入口测吞吐时，
   超过 ≈3 次/秒的持续流量量到的是 429 而不是挑战页** —— 想量签发峰值必须先把 `RL_MAX` 调高
   或走另一个源 IP；事件以 `"rule":"challenge-rl"` 落进同一条 `waf_events.log`。
3. **必须打业务路径时**（如用例 29）：临时 `PUT` 把 `cc_threshold` 抬到 `1000000`、**换一个新源 IP**
   （避开前面腿留下的 300 秒封禁），跑完用 `trap restore EXIT` 复位并回读确认。

另外十三条取证硬约束，都是踩过才知道的。其中 §6.12 / §6.13 那两条来自同一晚连发两次事故；
最后四条是在重写 §8.3 那条冒烟断言时补的（当时一个“看起来正常”的退出码其实是 PowerShell
本地展开的布尔值，详见报告 §6.16）:

- **`nginx -T` 必须带 `-p /opt/om/nginx`**（容器内也要）。不带 prefix 只会输出编译期默认 conf
  （255 行、零 `access_by_lua`），很容易把结论读反成“配置根本没挂 WAF”。
- **后台 Python 必须 `python3 -u`**。`nohup python3 x.py > log` 是全缓冲，跑完才落盘，中途 0 字节
  无法判断进度。
- **远端命令里不要写 shell 控制流，也不要写中文**。从 PowerShell 过 ssh 时，内联 `for` / `set --` / `if`
  会把远端 bash 打成 `unexpected EOF`，嵌套转义双引号与中文字符会报“No such file or directory”
  或“字符串缺少终止符”。做法：落成一个 `.sh` 文件 → scp → 跑，远端只发 ASCII（要不要在远端做
  `tr -d '\r'` 请先看下面“反斜杠会被吃掉”那条）。
- **`pgrep -f` / `pkill -f` 会匹配到承载它自己的那条命令行**，两边都会，但成因不同（本轮实测）：
  宿主机是 procps-ng 4.0.4，`sh -c "pgrep -af zzselfmatchq"` 直接打印出它自己的 PID（`3250176 sh -c pgrep -af …`）；
  容器里是 BusyBox v1.38.0，`sh -c 'echo self=$$; pgrep -f zzmarkerA'` 同样回 `self=908` → `908`，而
  `pkill -f zzmarkerC` 会**把自己的 shell 杀掉**，后面的 `echo pk=$?` 连输出都消失。单命令形式看着不自匹配
  （`pgrep -f 'anubis --target'` 只回 317），那是 busybox ash 对简单命令做了 exec 优化，不是可靠语义。
  **结论：目标串一律写字符类**（`anubis --targe[t]=`、`[n]ginx: master`）。同理不要拿 `pgrep -f` 做
  “跑完了没”的循环判定（会命中自己的 `bash -c` 而永不退出）—— 盯进度就改读日志内容，或用
  `ps -eo pid,etime,args | grep 'prun[.]py'`。
- **`scp` 一次只能传一个文件，且目标文件名必须写全**。从 PowerShell 过 `scp` 时，一次列多个源
  文件到 `root@host:/tmp/` 会 **静默不传（exit 0）**，还在远端留下 `test\scripts\anubis-verify.sh`
  这类带反斜杠的字面文件名。写法：一个文件一条 `scp`，传完用 `wc -c` 回读大小再跑。
  > **后续更正（下一轮实测）**：当时把“D 组命令看起来卡死”完全归因于 scp 静默不传，**这个归因
  > 不完整**。后来 scp 明确回显两个文件各 `100%` 传成功，命令**仍然**表现为卡死 —— 第二个成因是
  > 该套件本身要跑好几分钟（用例 20 删目录后要等一个 cron 周期 ≤60s 才能断言磁盘还原，用例 25 要
  > 连刷 200 发，再加 `settle()` 退避），前台超时会被误读成命令挂住。**长耗时远端命令一律后台跑 +
  > 把 stdout 落文件**，且归档要 `scp` 回远端自己 `tee` 的那份（本地重定向的日志已被控制台编码污染）。
  > 同一个命令连跑两轮的 36 行里只有 3 行不同，且全是现场值（`first_seen_after_save` 14ms/23ms、
  > mtime、`HANDMADE-<epoch>`），判定行逐字同值 —— 这才是“D 组绿灯”可复现的含义。
- **反斜杠会被 PowerShell 的引号链吃掉，把远端命令静默改坏**（本轮实测，代价是一整轮假清理）。
  外层用双引号包远端命令时，`tr -d "\r"` 送到 tr 手里只剩一个裸 `r`，于是删的是**字母 r**：脚本里的
  `rm` 变 `fm`、`grep` 变 `gep`；`fm: command not found` 又被脚本自己的 `2>/dev/null` 吞掉，结果
  脚本一路跑到 `TMP_CLEAN_DONE` 而 31 个待删文件**一个没少**。三个口径：① 远端命令一律用**单引号**
  包外层（`$()` 在双引号里还会被 PowerShell 本地展开，报“`<` 运算符是为将来使用而保留的”）——
  **但这条不够，它只防变量展开、不防反斜杠被吞**，反斜杠的处理见下条；
  ② 能用“本地落 LF + 两侧比 md5/字节数”就不要在远端做 CRLF 转换，本轮凭据
  `d7bbbec9e8b603eff74900fedea4946d / 2212B` 两侧一致；③ **工装的收尾打印必须是全量清单而不是
  过滤后的结果** —— 正是这条把上面的静默失败捉出来的（完整证据 `test/artifacts/l2_tmpclean_final.txt`）。
- **上面那个“双引号吃掉反斜杠”的坑，真正的开关是内层引号而不是外层**（本轮对照实验，修正了本文档
  原来的建议）。同一个 PowerShell 外层单引号里发两条，远端 `printf` 回显（下面的 `''` 就是
  bash 单引号 —— PowerShell 外层已经用了单引号，内层的单引号必须写成 `''`）：
  内层 `''\015''`（bash 单引号）→ 收到 `\015`，**反斜杠存活**；内层 `"\015"`（bash 双引号）→ 收到
  `015`，**反斜杠被吞**。格式串里的 `\n` 同批退化为字面 `n`，可交叉印证。靶机的 `tr` 实测是
  **GNU coreutils 9.4**（`tr --version`），本来能正确解析 `\015` 为 CR —— 坑不在 tr，在链路。
  一次完整事故链：`tr -d "\015"` 到达 tr 时已是 `tr -d 015`，于是删掉 `0`、`1`、`5` 三个**字面
  数字**：`CNT="${1:-3}"` 变成 `CNT="${:-3}"`，远端只报 `bad substitution` 而完全看不出原因。
  对照：`printf 'a1b0c5d\n' | tr -d 015` → `abcd`，与 `tr -d "\015"` 输出**完全相同**，坐实了反斜杠已丢。
  **三种写法实测差异**：① 内层单引号 `tr -d '\r'` → 正确删 CR（本轮 `/tmp/pvrun.py` 17222B vs 源
  17568B，差 346 = CR 数，且 `return` 完好 10 处，证明字母 `r` 没被误删）；② 内层双引号
  `tr -d "\r"` → 删**字母 r**（见上条）；③ 内层双引号 `tr -d "\015"` → 删 `0 1 5`。
  **结论：外层改单引号并不能救反斜杠**（上面那条旧建议已据此收紧）—— 只要远端命令里出现反斜杠，
  要么把它放进 **bash 单引号**，要么根本不要在命令行里写转义：本地落 LF + 两侧比 md5/字节数 +
  `cat -A` 抽查行尾（本轮 `/tmp/av.sh` 与源同为 17311B、首行 `#!/bin/bash$` 无 `^M`，即证明无需转换）。
- **PowerShell 双引号会把远端命令里的 `$?` 先在本地展开掉**（本轮实测，制造的是一个静默假绿）。
  `echo "...; echo STRICT_EXIT=$?"` 送到远端时已变成 `STRICT_EXIT=True` —— 读到一个布尔常量
  而不是脚本退出码，看上去有输出、实际上那个值与被测脚本完全无关（当时 `nginx -T` 解析已经
  失败了，退出码却“正常”）。写法：改用 `cmd >/dev/null 2>&1 && echo X=0 || echo X=nonzero`（零 `$`），
  或外层换 PowerShell 单引号（但内层单引号要写成 `''`，见上条）。
- **花括号组 `{ a; b; } > /tmp/f` 也会被整体当成一个词**，印证上面“远端命令里不要写 shell
  控制流”那条 —— 不只是 `for`/`if`。本轮实测报：`bash: line 1: { echo …; }: No such file or directory`。
  做法：逐条 `>>` 追加，或落成一个脚本文件再跑。
- **远端命令里不要写非 ASCII**（本轮实测）：同一条命令里的 `§8.3` 到远端变成 `搂8.3`，
  会污染文件名与 echo 内容。远端只发 ASCII（这条早先写过，本轮又犯了一次，补上具体错字对比）。
- **不属 ssh 链、但同样会造成“假结论”的坑**：内容搜索工具默认遵循 `.gitignore`，而 `test/`
  整个目录被忽略（`.gitignore:19:/test/`）。所以在 `test/scripts/` 里 grep 不到关键字
  **完全不能推出文件不存在**。本轮据此误判“§8.3 工装从未创建”，而它其实早已落盘（只是跑不通）。
  判定被忽略目录里有什么，用 `ls` / glob，不用内容搜索。
- **改工况的腿必须自己带 `BEFORE` 快照，且“复位完成”不由脚本自己声称**（I-27，本轮现网实发）。
  现网基线是 `observe` 而不是 `off`，但 `anubis-l2-perf29.sh` 把复位目标硬编码成了 `enforce`
  （它进腿前的工况恰好是上一腿临时切的），于是“RESTORE_DONE”打印了，现网却留在无人打算的
  `enforce` 近 20 分钟。规范：① 切档前先 `setdiff.py show` 落盘（它就是权威基线记录）；② 复位目标
  只从该快照读，不内联常量；③ 跑完做**三处回读** —— API 配置、数据面 `human-<id>.lua`、外部行为
  （真实请求的状态码）—— 全对才写“已复位”；只看 API 返 `"OK"` 证明不了 nginx 已重载；
  ④ 声称“已清理”时必须**打印完整文件名清单**而不是只报条数（同族误判见 §6.10.6）。

- **新上一个会“消耗调用者配额”的防护特性时,要同时改现有测试腿的工况分隔**（I-29）。
  I-21 上线后同一晚,D 组就因为“用例 25 自己 200 连刷把挑战入口打进限流”而红了用例 21/22
  （两条 FAIL 都是 `len=33` 的 429 body）。口径：① **每个连刷腿分配专属源 IP**（D 组用
  `BURST_IFACE=127.0.0.86`，rl429 用 `127.0.0.181`）；② 任何依赖挑战页 body 的断言前先
  `settle()`（等窗口过去、单发探到非 429）；③ 轮询类断言遇 429 要**退避而不是硬刷**
  （被 429 挡下的那一发不计配额，但窗口只能等）；④ 边界断言要写精确值（`first429 == RL_MAX+1`）
  而不是“前面都没事”，后者会把自己的 off-by-one 报成产品误伤。

`/opt/om/data/human/pages/` 下的 HTML 只有几 KB,Lua 侧按 1s TTL 读盘的开销可忽略 —— 不要把「实时生效」理解成需要额外容量。
这个判断已由实测坐实（对应改进计划 T-3，结论：**不调该默认值**）：`page_cache` 的键是**页模板文件名**，
缓的是磁盘读出的 HTML，**不是响应缓存** —— 每个请求仍要打进 Anubis 取新 nonce，所以上表的 QPS 没被
缓存美化；而 `native` 与 `custom` 两腿的页面字节只差 ~6%，P95 差 5%，说明读盘/拼接不在热点上。

---

## 七、命令速查

```bash
# 只看,不改:配置 + 状态 + 产物 + 进程 + 判活 + 规则清单
curl -s -H "Authorization: Bearer $T" http://127.0.0.1:34567/api/v1/admin/anubis/status | python3 -m json.tool
docker exec openresty-waf sh -c 'ls -l /opt/om/data/anubis /opt/om/data/human/pages'
# 用字符类写法避免匹配到承载它的 `sh -c` 自身（见 §6.2 最后一条）：
docker exec openresty-waf sh -c 'pgrep -fa "anubis --targe[t]="'
# 容器里 **没有 `ss` 也没有 `netstat`**（实测 `ss: not found`）—— 用 metrics 端口判活：
docker exec openresty-waf sh -c 'curl -s -o /dev/null -w "metrics=%{http_code}\n" http://127.0.0.1:9091/metrics'
# 官方健康检查：必须显式带上我们渲染的 metrics 地址，否则它按内置默认去访问 :9090 → **假阴性**。
docker exec openresty-waf sh -c '/opt/om/bin/anubis -healthcheck -metrics-bind=127.0.0.1:9091; echo exit=$?'
# 别用 8923 判活：subrequest 模式下 `--target=` 置空，该端口没有可回源的上游，
# 直接 curl http://127.0.0.1:8923/ 或 /healthz **就是会返 500**，这是正常而不是故障。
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

# I-21 限流端到端验收(会把 127.0.0.181 打满阈值,跑完复用同一个源 IP 前先等 12s)
bash test/scripts/anubis-l2-rl429.sh

# 镜像层漂移应急收敛 / 取证（§5.8；不改 DB 终态）
python3 test/scripts/anubis-l2-forcesync.py

# 升级/重建后的第一道只读检查（§5.8；期望 DRIFT_CLEAN，退出码 0=无漂移 1=有漂移 2=容器不存在）
sh test/scripts/anubis-l2-drift.sh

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
   实测参考:该预置里 `Scrapy/2.9` 才是 **DENY(403)**;`python-requests/2.31.0` 是 **CHECK(307)** ——
   拿后者当「预置能拦爬虫」的证据会得到反向结论。
5. **挑战页定制与 Anubis 版本耦合**:`native`/`custom` 都依赖「挑战数据内联在 `<head>`」这个实现细节。升级 Anubis 后即便页面还能打开,定制样式也可能静默降级(只留一条 WARN)。
6. **assets 没有上传 UI**:v1 靠挂卷或 `docker cp`。

---

## 九、L2 实测确认的运行时契约（2026-12-29，Anubis v1.29.1）

这几条都是方案原稿没写、只能从现网逼出来的。改 `anubis.lua` / `om_challenge_page.lua`
之前先把它当需求读一遍，否则很容易“代码看起来对、链路就是不通”。

| # | 契约 | 实测证据 | 违反后的现象 |
|---|---|---|---|
| C-1 | **上游 Anubis 返回的挑战页是 `401`，不是 `200`**（`status_codes.CHALLENGE`）。改写层的可改写集合必须是 `{200, 401}`；`403`（DENY）仍原样透传 | 直连 `:8923/` 与经 nginx 的 `/.within.website/?redir=` 都回 `401 + 完整挑战 HTML` | 定制静默不生效，客户端拿到官方裸页，零日志 |
| C-2 | **`gunzip on` 对 `ngx.location.capture` 子请求无效**（它只作用于当前请求自己的过滤器链） | 子请求 body 首四字节恒为 `1f 8b 08 00`；改用 FFI zlib 后 D 组 29/30 条全绿 | 改写层永远匹配不上 HTML，降级也不可读 |
| C-3 | **`res.header` 的键是小写** | `res.header["Set-Cookie"]` 恒为 nil 且不报错；统一走 `hdr()` 后用例 18/24 PASS | 挑战 Cookie 静默丢，用户解不完；`Location` 丢造成 redir 闭环断 |
| C-4 | **`ngx.re.find` 第 4 参 `ctx` 必须是 table**，捕获组序号是第 5 参 | 传 number 直接 raise；而 `waf.run()` 有意不包 pcall（否则吞掉 `ctx.block` 的 `ngx.exit`）→ **整站 500** | 一条写错的豁免正则把整个站点打挂 |
| C-5 | **WebSocket 豁免只在 HTTP/1.1 成立**：nginx 在 h2 上按 RFC 7540 丢弃连接相关头，`$http_upgrade` 为空 | 同一条探针：`--http1.1` → 200（豁免生效），h2 → 307 | 误以为“豁免不工作”。真实浏览器 WS 握手也走 1.1，所以不影响业务，**仅影响测试工况** |
| C-6 | **选页与 TTL 不内联进规则**（对方案 §5.3 的有意改进）：运行时按 `$om_site_id` + `pages/index.lua` 解析 | 改页全程 Anubis 与 nginx 的 PID 不变（`732/16 -> 732/16`） | —— 若有人把 `SyncPages` 改成 `triggerWafSync`，用例 17 会立刻变红 |
| C-7 | **C-1 说的是上游码，客户端码由我们自己定**：`emit_html()` 改写成功后显式 `ngx.status = 200` 并打 `X-Om-Challenge: rewritten`；`passthrough()` 保留上游码。于是「客户端看到 200」= 改写生效，「看到 401」= 落进了降级透传 | 同一入口两轮实测：改写成功 = `HTTP/2 200` + `x-om-challenge: rewritten` + 定制 `<title>` 与 marker 各命中 1 次；模板缺占位符时 = `code=401` 且原样输出（用例 21 PASS） | 别把这两态混成一句「挑战页是 401」——那会让人以为定制没生效。**这反而是最快的现场判据** |
| C-8 | **判活不能看 `:8923`**：subrequest 模式下 `--target=` 置空，该端口没有可回源的上游，`/` 与 `/healthz` 都返 **500**（这是正常）。真正的判据是 `:9091/metrics` → 200，或 `anubis -healthcheck -metrics-bind=127.0.0.1:9091` → 退出码 0；不带 `-metrics-bind` 时它会按内置默认去访问 `:9090`，报 refused 属**假阴性** | 现网回读到的启动行：`--target= --bind=127.0.0.1:8923 --policy-fname=/opt/om/data/anubis/policy.yaml --difficulty=4 --ed25519-private-key-hex-file=… --cookie-expiration-time=168h --cookie-secure=true --cookie-same-site=None --cookie-http-only=false --cookie-dynamic-domain=true --slog-level=INFO --metrics-bind=127.0.0.1:9091`；实测 `healthz8923=500 / root8923=500 / metrics9091=200 / hc_default_exit=1 / hc_bind_exit=0`（`test/artifacts/l2_hc.txt`，工具 `test/scripts/anubis-l2-hc.sh`） | 运维拿 `curl 127.0.0.1:8923/` 的 500 报“Anubis 挂了”；或跑不带参数的 healthcheck 得到假阴性后误重启。另：容器里**没有 `ss` 也没有 `netstat`**（实测 `ss: not found`），本文旧版给的那条已替成上面两种写法 |

运维可直接用的三条快速判定：

```bash
# 改写层到底有没有在跑?(有行 = 在跑;再看 tag 知道为什么降级)
docker exec openresty-waf sh -c 'tail -n 300 /opt/om/nginx/logs/error.log | grep challenge_page'

# 拿到的到底是不是 gzip?(1f 8b = 解压链路没生效)
curl -sk --http1.1 -o /tmp/p.html -D- -m 15 --interface 127.0.0.81 \
  -H 'Host: your.site' -H 'Accept-Encoding: ' \
  'https://127.0.0.81/.om-challenge/?redir=https://your.site/index.html' | head -6
xxd /tmp/p.html | head -1

# 三态一次分清:200+rewritten=定制生效 / 401=降级透传 / 403=DENY(不该出现在这条路径上)
# 顺带看 Set-Cookie 在不在——它在,就说明 C-3(小写 header 键)那个坑没复发。
curl -sk -o /dev/null -D- -m 15 --interface 127.0.0.81 -H 'Host: your.site' \
  -H 'Accept-Encoding: identity' \
  'https://127.0.0.81/.om-challenge/?redir=https://your.site/index.html' \
  | grep -iE '^HTTP|^x-om-challenge|^set-cookie|^cache-control'
```

### 9.1 定制内容跟主卡片并排了（对应改进计划 I-18）

官方页的内联样式写的是 `body, html { height:100%; display:flex; justify-content:center;
align-items:center }`——**没写 `flex-direction`**，默认就是 `row`。于是 `body_top` / `body_foot`
注入后会成为 `<main>` 的同级 flex 项，**排在卡片左右而不是上下**，还会把卡片挤得偏离屏幕中心。
注入本身没失败（DOM 里有、样式也生效了），纯粹是父容器轴方向的问题。

不改代码的规避：在挑战页编辑器的「自定义 CSS」里补一句

```css
body{flex-direction:column}
```

它会随 `#om-challenge-css` 下发，优先级足够，且同样实时生效、零 reload。
根治方案（仅当 `body_top`/`body_foot` 非空时由渲染层自动追加该规则）记在
`test/anubis-improvement.md` 的 I-18；鉴于改版式属于产品决策，本轮先不擅自动官方观感。

实拍证据：一张挑战页截屏里橙色标记与吉祥物卡片左右并排，而 `#title` 的自定义色
`rgb(76, 194, 255)` 同时生效 —— 证明是轴方向问题，不是注入失败（本轮产物存在
不入库的 `test/artifacts/` 下，自己复现见 §9.2）。

### 9.2 要给人机验证页留截图证据，会撞上三个坑

运维交接或写工单时经常需要一张挑战页实拍。本轮实测到三个会让取证失手的坑：

1. **PoW 解得太快，等你截屏时页面已经走了。** 难度 4 在本机 1 秒内就解完并跳到 `redir`
   目标；`20x CPU + Slow 3G` 双节流也拦不住。自动化工具的导航调用通常等整条重定向链
   跑完才返回，于是截图永远落在落地页。可靠做法：用 `page.route()` 把同源 `<script>` 的
   响应体替成空注释，页面停在 `加载中…` 的静态骨架上再取屏。这是取证工装，不改变
   任何被测行为（参考 `test/scripts/anubis-l2-case07b.py` 的用途说明）。
2. **pass cookie 是 HttpOnly，页内脚本清不掉。** `document.cookie = '...; max-age=0'` 执行完
   再看 `document.cookie` 仍是原值（实测），于是“清 cookie 复现首访”会变成“直接拿到落地页”。
   必须用**隔离上下文**（全新 cookie jar），而不是清 cookie。
3. **截图文件名与内容对不上。** 本轮就发现过两张名字不同的 PNG **md5 完全相同**，而内容
   是解题后的落地页 —— 所以下结论前要先算哈希而不是只看文件名。归档时顺手把
   `document.title`、注入标记、`getComputedStyle` 结果一并打印，能让图与文本互相印证。

---

## 十、上线前必查：管理面板暴露面（与 Anubis 无关，但 L2 实测撞上了）

> 本节不属于人机验证能力，但是它是本轮唯一发现的 **P0** 运维风险（改进项 I-20）。
> 人机验证本身可以把站点挡得很紧，而管理面板敞开在公网上——防护就失去意义了，所以放在本手册而不是另开文档。

### 10.1 三分钟自检

在宿主机上执行（只读，不改任何状态）：

```bash
grep listen <DataDir>/config.json          # 期望 127.0.0.1:34567；实际默认是 ":34567"
ss -lntp | grep 34567                       # "*:34567" = 所有网卡；“0.0.0.0”同义
iptables -S | grep -c 34567                 # 0 = 没有任何防火墙规则在保护它
docker inspect -f '{{.HostConfig.NetworkMode}}' openresty-waf   # host 意味着容器直接绑宿主机网卡
```

再从**手机热点或另一台机器**（不要只在本机试）跑一次：

```powershell
Test-NetConnection <公网IP> -Port 34567      # True 就是可达
Invoke-WebRequest http://<公网IP>:34567/ -UseBasicParsing   # 200 就是面板已开放
```

本轮实测结果（靶机 123.57.29.141，2026-12-29）：

```
ss -lntp      -> LISTEN 0 4096 *:34567 *:* users:(("oms",pid=3116844,fd=8))
iptables -S   -> 0 条相关规则
config.json   -> "listen": ":34567"
NetworkMode   -> host
本机外网复核  -> TcpTestSucceeded=True  HTTP=200 LEN=413
```

### 10.2 为什么默认会这样

`pkg/config/config.go:23` 首次启动写死的默认值是 `Listen: ":34567"`（host 部分为空 = 所有网卡），
`main.go:83` 直接 `e.Start(config.Cfg.Listen)`。配上 `deploy/docker-compose.yml` 的
`network_mode: host`，公网 IP 就直接落在这个监听上。另外三个叠加因素：

| 风 | 位置 | 说明 |
|---|---|---|
| 明文 HTTP | 无 TLS 监听 | 登录口令与 JWT 在链路上裸奔 |
| 默认口令写在登录页 | `frontend/web/src/views/Login.vue:38` | 未登录就能看到 `admin / Passw0rd!`，不用猜 |
| 登录无限流/无锁定 | `pkg/web/users.go:21-49`、`pkg/web/web.go:87` | 无失败计数、无退避、没挂 Echo `RateLimiter`（密码哈希与 OTP 本身没问题）|

### 10.3 收敛手法（无需改代码、无需重新出镜像）

```bash
# 1) 收窄监听（改完必须重启才生效，所以这是破坏性动作，请先取得变更许可）
sed -i 's/"listen": ":34567"/"listen": "127.0.0.1:34567"/' <DataDir>/config.json
docker compose -f deploy/docker-compose.yml restart

# 2) 验证确实只听回环，且服务仍健康
ss -lntp | grep 34567                 # 应为 127.0.0.1:34567
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:34567/   # 仍应 200
```

并从**外网**再确认一次收敛确实生效（这条是 Windows PowerShell，不要进 bash 跑）：

```powershell
Test-NetConnection <公网IP> -Port 34567      # 应变回 False
```

收窄后人工管理改走 SSH 隧道，体验不变：

```bash
ssh -L 34567:127.0.0.1:34567 root@<host>     # 然后本地浏览器打开 http://127.0.0.1:34567
```

若因业务必须保留公网访问，至少做完三件：云安全组限制源 IP 白名单；把它放到已有 HTTPS
站点后面反代（不要直接给 34567 签证书）；先登录并改掉默认口令，再关掉“新建站点”类能力。

### 10.4 与现有测试集的关系

`test/scripts/` 下的 `anubis-*.py` / `anubis-*.sh` 全部写的是 `http://127.0.0.1:34567`，**在宿主机上从
回环发出**，所以 10.3 的收敛不会弄坏任何用例。但反过来：它们能跑**并不证明**只听回环。
写“仅监听回环”这类断言前，请先看 `ss -lntp`。

---

## 十一、单测要在目标交付平台跑，不能只在开发机跑

本项目交付的是 linux 镜像，而 `modernc.org/sqlite`（`glebarez/sqlite` 的底层）**不支持
`GOARCH=386`**。本轮收尾时开发机上的 Go 工具链从 amd64 退化成 `windows/386`，原生
`go test ./pkg/...` 直接报一堆 `undefined: sqlite3_index_constraint` —— 这是环境问题，
不是代码问题，但也意味着**开发机那轮的绿不可靠**（工具链随时会变）。

零额外依赖的做法：交叉编译测试二进制，拿到目标机上跑。

```powershell
# 1) 开发机：逐包交叉编译（go test -c 不支持 ./... 多包，要手写循环）
$env:GOOS='linux'; $env:GOARCH='amd64'
New-Item -ItemType Directory -Force -Path build\t | Out-Null
foreach ($x in (Get-ChildItem -Recurse -Filter *_test.go pkg | ForEach-Object {
                 $_.DirectoryName.Replace((Get-Location).Path + '\','').Replace('\','/') } | Sort-Object -Unique)) {
  go test -c -o "build\t\$((Split-Path $x -Leaf)).test" "./$x"
}
Remove-Item Env:GOOS,Env:GOARCH
```

```bash
# 2) 目标机：跑之前必须 chmod +x —— scp 不保留可位，六个包会全部 Permission denied
chmod +x /tmp/gotest/*.test
for t in /tmp/gotest/*.test; do "$t" -test.count=1 | tail -1; done
```

两个必须写进汇总脚本的约束（本轮亲手踩过）：

- **`exit != 0` 或 `--- PASS` 行数为 0 时，不得打绿色汇总**。“零 FAIL”不等于“真的跑过”；
  首跑就是因为漏了 `chmod`，六个包全挂却报出 `GOTEST_ALL_GREEN`。
- **单测不得依赖宿主端口**。`pkg/web` 的态势页单测原本会去拉 `http://127.0.0.1/om_stats`
  （80 端口），在跑着现网服务的机器上会读到真实流量并多出几十个分钟桶而失败；
  已把地址抽成包级变量 `omStatsURL` 并在 `setupPosture` 里指向 `127.0.0.1:1`。
  写涉及外部拉取的单测时，先把入口做成可注入，再断言。

