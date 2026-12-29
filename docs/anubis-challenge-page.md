# 挑战页定制手册（人机验证 / Anubis）

本手册面向**运维与站点负责人**，讲清「定制人机挑战页」这件事怎么用、为什么这样设计、
什么情况下会静默退回官方页。方案原理与源码证据见
[anubis-human-verification.md](anubis-human-verification.md) 的 §6.6。

---

## 1. 一句话结论

后台「WAF → 挑战页」改内容 → 点保存 → **约 1 秒内全面生效**：
**不需要 reload OpenResty，不需要重启 Anubis，不需要重启容器。**

上界是「系统设置 → 人机验证 → 页面缓存 TTL」（`page_cache_ttl`，默认 1 秒）。
OpenResty 各 worker 独立，没有跨 worker 的广播原语，因此这个 TTL 就是"实时"的精确定义。
`page_cache_ttl=0` 表示每请求读盘，仅供排障，不建议常驻。

---

## 2. 开关在哪里

后台「系统设置 → 人机验证（Anubis）」卡片里有三个相关字段：

| 字段 | 取值 | 含义 |
|---|---|---|
| `page_rewrite` | `off` / `native` / `custom` | 改写层总开关。`off` 时挑战入口直接指向 Anubis 官方页 `/.within.website/`，定制层完全不参与 |
| `页面真相源 page_sync` | `db` / `disk` | `db`：后台表单是唯一编辑入口，磁盘只是产物；`disk`：磁盘文件为准，同步器只在缺失时播种、**绝不覆盖** |
| `page_cache_ttl` | 0–60 秒 | worker 本地缓存 TTL，即"生效延迟上界" |

`native` / `custom` 是**页面级**字段（每张页各自选），`page_rewrite` 是**全局**字段。
两者关系：`page_rewrite=off` 时任何页面定制都不生效（保存仍会成功，但接口会明确回一句
warning，不会让你以为"保存了怎么没变"）。

---

## 3. 两种模式怎么选

### native（推荐）

在 Anubis 官方页上**只插入、不删除**：

| 字段 | 落点 |
|---|---|
| `title` | 替换 `<head>` 里 `<title>` 的文本（会做 HTML 文本转义）。**只影响浏览器标签页**，页面里那个可见大标题是 `<h1 id="title">`，由官方 JS 运行时反复重写，静态改它没有意义（要换文案请用 custom 模式，或 `css` 里 `#title{display:none}` + `body_top` 自己写一个） |
| `head_html` | 插在 `</head>` 之前（放 `<link>` / `<meta>` / 自定义 `<style>`） |
| `body_top` | 插在 `<body ...>` 开标签之后（品牌头部、Logo 横幅） |
| `body_foot` | 插在 `</body>` 之前（版权、备案号） |
| `css` | 包成 `<style id="om-challenge-css">`，**排在 Anubis 自带样式之后**，因此同优先级选择器覆盖得到 |

> **实测限制（Anubis v1.29.1，请务必知道）**：官方页的内联样式是
> `body, html { height:100%; display:flex; justify-content:center; align-items:center }`，
> 但**没写 `flex-direction`**（默认就是 `row`）。所以 `body_top` / `body_foot` 注入后确实进了
> DOM、样式也生效，却会与 `<main>` 成为**同级 flex 项并排显示**（落在卡片左侧），并把卡片
> 挤偏离屏幕中心——不是插错了位置，是父容器的轴向问题。恢复直觉布局只需在 `css` 里补一句：
>
> ```css
> body{flex-direction:column}
> ```
>
> 已用真实浏览器实测该写法有效（取证见 `test/anubis-test-report.md` §6.7）。由渲染层自动
> 追加该规则的方案记在 `test/anubis-improvement.md` 的 I-18；因为它要改官方默认版式、
> 影响已有用户的观感，本轮不擅自动代码。

选它的理由：Anubis 的挑战页把一个 `<head>` 里的东西当协议用（见 §5），
native 不动这些节点，升级 Anubis 时最不容易坏。

### custom（整页接管）

你写整页 HTML，改写层把 Anubis 原页的 `<head>` **内层**与 `<body>` **内层**分别填进两个占位符：

| 占位符 | 内容 | 是否必填 |
|---|---|---|
| `{{ANUBIS_HEAD}}` | Anubis 原 `<head>` 内层 | **必填** |
| `{{ANUBIS_BODY}}` | Anubis 原 `<body>` 内层 | **必填** |
| `{{TITLE}}` | 原页 `<title>` 文本 | 可选 |
| `{{REDIR}}` | 解题后要回跳的原 URL | 可选 |
| `{{HOST}}` | 当前请求 Host | 可选 |

**前两个必须同时存在，否则后台直接拒存。** 原因不是洁癖：
`{{ANUBIS_HEAD}}` 里装着 `anubis_challenge` / `anubis_version` /
`anubis_base_prefix` / `anubis_public_url` 四段 JSON 数据，`{{ANUBIS_BODY}}` 里装着
`#status` / `#progress` / `.bar-inner` 这些 JS 要操作的 DOM 与 `main.mjs` 的引用。
删掉任何一段，PoW 就永远解不完，用户看到的是"挑战页一直转圈"，
而你在后台看到的会是"保存成功"——这正是本项目严禁的静默失效，所以宁可拒收。

### 可直接运行的 custom 示例模板

保留原生进度 DOM，只换品牌头部与配色：

```html
<!doctype html>
<html lang="zh-CN">
<head>
{{ANUBIS_HEAD}}
<style>
  body, html { background: #0f1117; color: #e8eaf0; font-family: system-ui, sans-serif; }
  .brand { display:flex; align-items:center; gap:.6rem; margin-bottom:1.2rem; }
  .brand img { width:36px; height:36px; }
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

> 注意示例里**没有删掉** `{{ANUBIS_HEAD}}`，只是追加自己的 `<style>`。这是必须的写法。

---

## 4. 磁盘直改（`page_sync=disk`）

产物落点（全部在 `om_data` 卷内，容器重建不丢）：

```
/opt/om/data/human/pages/global.html      全局默认页
/opt/om/data/human/pages/site-<id>.html   站点定制页
/opt/om/data/human/pages/index.lua        选页索引（存在位表 + ttl + rewrite + title）
/opt/om/data/human/assets/                用户自己的 logo / 字体 / 额外 CSS
```

`index.lua` 长这样（**请勿手工编辑**，它由同步器生成；`page_sync=disk` 时也不建议改）：

```lua
return {
    ttl = 1,
    rewrite = "native",
    pages = {
        ["global"]  = { file = "global.html",  mode = "native", title = "正在核实你不是机器人" },
        ["site-7"]  = { file = "site-7.html",  mode = "custom", title = "" },
    },
}
```

要点：

- **选页只看 `index.lua` 的 `pages` 表**，不在表里的 `.html` 文件永远不会被 read，
  因此磁盘上残留旧文件不会造成"幽灵页面"。
- `page_sync=disk` 时，同步器只在文件不存在时**播种**一份当前 DB 内容，已存在就跳过
  （连 mtime 都不刷），且不做 prune。这时后台保存不会覆盖你的磁盘文件——要改就直接改文件。
- 误删 `pages/` 整个目录：`page_sync=db`（默认）时**一分钟内**由 cron 兜底还原
  （`anubis_ensure` 任务里顺带 `SyncPages()`）。
- native 模式的磁盘文件是**分节片段**，靠四个标记回读，`title` 不在里面（在 `index.lua`）：

```html
<!--OM:HEAD-->
<link rel="icon" href="/.om-challenge/assets/favicon.png">
<!--OM:BODY-TOP-->
<header class="brand">…</header>
<!--OM:BODY-FOOT-->
<p>© 2026 Example</p>
<!--OM:CSS-->
#status{font-weight:600}
```

---

## 5. 为什么绝不能碰 Anubis 的原始 `<head>` 节点

Anubis 的挑战页由 templ 渲染，挑战数据是**内联在 `<head>` 里的 JSON script**：

| 元素 | 作用 | 丢了会怎样 |
|---|---|---|
| `script#anubis_challenge` | 本次挑战的 difficulty / algorithm / challenge 串 | JS 拿不到题目，页面永远不动 |
| `script#anubis_version` | 前端资源版本 | 资源 URL 拼错 |
| `script#anubis_base_prefix` | 反代前缀 | 静态资源 404 |
| `script#anubis_public_url` | 公开 URL（本方案下为空串） | 回跳语义改变 |
| `script#anubis-main[src*=main.mjs]` | PoW 计算与提交（来自 `lib/challenge/proofofwork/proofofwork.templ`）| 完全不解题 |
| `#status` / `#progress` / `.bar-inner` | JS 要操作的 DOM 锚点 | 无进度显示，部分版本直接报错 |

所以：**追加可以，删除不行。** native 模式因此在实现上只做插入；
custom 模式则强制你保留 `{{ANUBIS_HEAD}}` / `{{ANUBIS_BODY}}`。

写 CSS 时想对齐原生 DOM，可用这三个锚点：`#status`（文案）、`#progress`（进度槽）、
`.bar-inner`（进度条填充）。另有一个**不能动**的锚点：`#title`——`web/js/main.ts` 会拿
它做 `title.innerHTML = ...` 来播报“需要开启 JS / 无 gzip / 计算完成”等状态，删了它页面会报错。

---

## 6. assets：自己的图片 / 字体 / CSS

没有做上传 UI（v1 明确不做）。两种方式：

```bash
# 方式一:挂卷(推荐,升级重建容器不丢)
docker cp logo.png openresty-waf:/opt/om/data/human/assets/logo.png
# 方式二:宿主机直接写 om_data 卷目录(默认映射 ./om_data/human/assets/)
```

在页面里这样引用：

```html
<img src="/.om-challenge/assets/logo.png">
```

`/.om-challenge/assets/` 是 nginx `alias` 到该目录的静态直读 location：
**文件放上去就能引用，不需要同步、不需要 reload。** 目录列表已关闭（403/404），
不可执行。

---

## 7. 生效链路与"为什么不生效"排查

链路（SQLite 是唯一真相源，其余都是派生态）：

```
后台表单 --PUT /anubis/page--> SQLite --SyncPages()--> pages/*.html + index.lua
                                                          ↑ 1s TTL 读盘
浏览器 --GET /.om-challenge/?redir=… --> challenge_page.lua 改写 Anubis 原始页 --> 输出
```

按顺序自查：

1. **`page_rewrite` 是不是 `off`？** 是 → 挑战入口是 `/.within.website/`，定制层根本不挂。
   「系统设置 → 人机验证」右侧状态条会显示当前 rewrite 值。
2. **站点页的 `enabled` 勾了吗？** 关掉时该站点回落全局页（不是回落官方页）。
3. **保存接口的回执**：返回 `path` = 已落盘；返回 `warning` = 未落盘（因为第 1 条）。
4. **`page_sync` 是不是 `disk`？** 是 → 后台保存不会覆盖磁盘文件，请直接编辑
   `GET /api/v1/admin/anubis/status` 里 `page_dir` 指出的那份 HTML，或把 `page_sync` 改回 `db`。
5. **等够 TTL 了吗？** 最多 `page_cache_ttl` 秒。想立刻看到，硬刷新 + 多刷几次（不同 worker）。
6. **error.log 找 `[challenge_page]`**：
   - `fallback` / `rewrite: cannot locate head/body` → 模板解析失败，已退回官方页；
   - `select` → `index.lua` 读不出或语法错（多半是 `disk` 模式下手工改坏了）；
   - `gunzip` → 解压失败，已退回原样输出（页面仍可用，只是没有定制样式）。

---

## 8. 安全与行为边界

- `/.om-challenge/` 这个 location **不 include WAF 准入配置**，否则挑战略被自己的规则
  拦住形成死循环。
- `?redir=` 只接受**同源**绝对 URL 或以 `/` 开头的相对路径，否则丢弃。这顺带关闭了
  Anubis `redir` 参数上的开放重定向面。
- 改写层在渲染前会对 `redir` 先打一次 check：如果已经通过就直接 302 回原 URL，
  避免"解完挑战又拿到一张新挑战页"。
- 响应头固定 `Cache-Control: no-store`（挑战页缓存第二次必然拿到过期 challenge 而解不开），
  并**原样透传 `Set-Cookie`**（Anubis 在这里下发 TestCookieName，丢了会被判定为浏览器
  无 Cookie 能力而永不可解）。
- 3xx 的 `Location` 必须透传（同源校验后）——`pass-challenge` 的两跳闭环依赖它。
- 编辑入口只对管理员（`isAdmin`）开放，与既有拦截页定制同权限模型。注入的 HTML 是
  **管理员写给访客看的**，不提供普通用户提交路径。

---

## 9. 已知限制

1. **只定制挑战页，不定制 DENY / 错误页**。拒绝场景走项目既有的拦截页能力（check 返回
   403 → `ctx.block()`），语义已覆盖。
2. **与 Anubis 版本耦合**。native / custom 都依赖"挑战数据内联在 `<head>`"这一实现细节
   （`web/index_templ.go`）。升 Anubis 必须重跑测试用例 18（定制后仍可解挑）与 21
   （非法模板不白屏）。即使回归失败，降级逻辑也只保证**页面可用**，
   **不保证定制样式仍在**（会静默退回官方页并留一条 WARN）。
3. **远端引擎节点的挑战页不同步**（v1 只在本地引擎启用人机验证）。
4. **没有 assets 上传 UI**，只能挂卷或 `docker cp`。
5. 预览（后台「预览」按钮）用的是内置示例骨架，**进度条不会真的跑**，
   仅供样式参考；它不依赖 Anubis 进程，所以引擎没起来也能预览。
6. 想拿到一份真实的官方页 HTML 作为编写 custom 模板的起点：
   「系统设置 → 人机验证 → 下载当前原始页」
   （`GET /api/v1/admin/anubis/page/native`，需要引擎正在运行）。
7. **native 的 `title` 字段改的是浏览器标签页，不是页面里的大标题**。挑战页上那个可见的
   `<h1 id="title">` 由 Anubis 自己的 `main.mjs` 反复 `innerHTML=` 改写（用来播报
   “正在计算 / 需要 JS / 依赖缺失”），静态插进去也会被运行时覆盖——这不是实现漏改，
   而是那个节点归 JS 所有。要换大标题文案，请用 custom 模式自己写头部，或在 `css`
   里 `#title{display:none}` 后用 `body_top` 放自己的标题（走这条时请同时加
   `body{flex-direction:column}`，否则你的标题会和卡片并排——原因见上文 native 字段表的实测限制）。
