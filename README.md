<h1 align="center">
  <br>
  <img src="logo.png" alt="openresty-waf" width="72px">
</h1>
<h4 align="center">openresty-waf · Unified site management + WAF console</h4>

<p align="center">
  Single console, single source of truth (SQLite), no MySQL.
</p>

[中文文档](README_CN.md)

---

**openresty-waf** merges the site / SSL certificate / reverse-proxy / user control plane and the WAF data plane into one process and one database: change something once in the console, and the syncer renders engine-readable rule files and hot-reloads them. Domains, certificates and protection policies never have a second copy to keep in sync — and publishing a protected site never requires editing an nginx file.

## ✨ Features

- **One console**: sites, upstreams, certificates, users, protection, human verification and log querying all live in the same web UI, on one dataset.
- **Single source of truth (SQLite)**: sites / certs / domains / policies / rules / IP lists / bindings / block events all live in one SQLite DB — no external database.
- **Zero duplication**: the **Site** is the only source of domains; the protection side only references them.
- **Four protection classes**: ① per-site anti-CC (window / threshold / block time) ② a reusable rule library (Lua scripts **and** declarative DSL, 38 reference rules seeded on first run) ③ global IP black/whitelist (single IP & CIDR, **no reload needed**, live in ≤3 s) ④ human verification (Proof-of-Work, per-site tri-state switch, rebrandable challenge page that propagates in ~1 s).
- **File-based sync + hot reload**: everything the engine needs is derived from the DB, applied idempotently via a sha256 fingerprint with drift cleanup, then `openresty -s reload`.
- **Observability out of the box**: security posture dashboard (block & request trends, attack types, regions, top attacker IPs, top matched rules), a dedicated block-event page, and access logs.
- **Two site shapes**: reverse proxy and static hosting (with SPA fallback) can be mixed across paths of the same site.
- **One-click deploy**: images built by GitHub Actions to GHCR; run on the target server from a `docker-compose.yml`.

## 🏗️ Architecture

```
client ──▶ OpenResty data plane (80/443, protection engine built in) ──proxy / static──▶ backends / site root
              │ access_by_lua: waf.run()
              │   1) IP black/whitelist first (whitelist = bypass every later rule, blacklist = block)
              │   2) then rules in index.txt order: cc-* → custom-* → human-* (alphabetical; human verification last)
              │        └ human-<site>.lua → subrequest /__anubis_check → 307 to /.om-challenge/ (rebrandable) when challenged
              ▼
   SQLite (single source) ── sites / certs / upstreams / policies / rules / bindings / IP lists / human verification / pages / events
              │
   syncer (pkg/waf): renders om_waf/{index.txt,rules/*.lua} + ip_list.json → reload
              └→ also renders the verification policy file and human/pages/*.html (the latter: zero reload, ~1 s)
```

- **Control plane**: Go + Echo + GORM (SQLite); the Vue 3 + Vite UI is embedded via `go:embed`, so one binary is the whole console.
- **Data plane**: OpenResty. `nginx/conf/waf_access.conf` hooks the access phase; `nginx/lua/waf.lua` is the rule engine (Lua / DSL rules, event writing, hit counters), `nginx/lua/ip_list.lua` hot-loads the IP lists, and `nginx/lua/anubis.lua` + `nginx/lua/om_challenge_page.lua` implement human verification and the challenge-page rewrite layer (static seams in `nginx/conf/anubis_locations.conf`).
- **Syncer** (`pkg/waf`): derives every deployed artifact from the DB; the sha256 fingerprint makes delivery idempotent and prunes files left behind by deletions.
- **Background jobs** (`pkg/task`): ingest block events every minute, prune them by retention window, rotate access logs daily, renew expiring certificates, and idempotently rebuild the verification engine state and IP list file.

### Full request lifecycle

The complete path of a real client request — in, through, and back:

```mermaid
flowchart TD
    U["Client request"] --> DNS["DNS: domain → server public IP"]
    DNS --> OR["OpenResty data plane<br/>listening 80 / 443"]
    OR -->|HTTP + Force HTTPS enabled| R301["301 redirect to https"]
    R301 --> OR
    OR -->|TLS terminated · cert from the console| SRV["Match server_name (site)"]
    SRV --> LOC["Match location by path<br/>every location carries waf_access.conf"]
    LOC --> PRE{{"access_by_lua: waf.run()<br/>global IP black/whitelist first"}}
    PRE -->|whitelisted| PASS["Pass"]
    PRE -->|blacklisted| BLOCK
    PRE -->|no match| WAF["Run rules in index.txt order<br/>cc-* → custom-* → human-*"]

    WAF --> CC["Anti-CC rule<br/>counted per site + client IP in ngx.shared.kvdb"]
    CC -->|over threshold / still banned| BLOCK["Block<br/>403 or silent connection close"]
    CC -->|normal| CR["Rules referenced by the policy<br/>Lua or DSL, auto-scoped to its bound domains"]
    CR -->|matched block| BLOCK
    CR -->|matched allow| PASS
    CR -->|normal| HM{"Human verification rule<br/>local engine + policy enabled"}
    HM -->|off| PASS
    HM -->|observe: record only| PASS
    HM -->|enforce| CHK["Subrequest /__anubis_check<br/>decided by the local engine"]
    CHK -->|valid pass held| PASS
    CHK -->|challenge required| CHL["307 → /.om-challenge/?redir=original URL<br/>entry has its own per-IP issue limit"]
    CHK -->|explicit deny| BLOCK
    CHK -->|engine unreachable| FO["fail-open per config"] --> PASS
    CHL --> SOLVE["Browser solves the PoW<br/>then replays the original request"]
    SOLVE --> U

    BLOCK --> EV
    PASS --> ROUTE{"Location type"}
    ROUTE -->|reverse proxy| UP["proxy_pass → upstream"] --> BK["Backend handles & responds"] --> RESP["Response to client"]
    ROUTE -->|static site| ST["root + try_files<br/>SPA fallback to index.html"] --> RESP
    RESP --> LOG["log phase: access log<br/>4xx/5xx feed high-error defense"]
    LOG --> EV["Each hit appends waf_events.log"]

    subgraph CP["Control plane (single source)"]
      DB[("SQLite<br/>sites/certs/policies/rules/lists/bindings/events")]
      SYNC["Syncer pkg/waf"]
      DB --> SYNC
    end
    SYNC -.render rules then reload.-> WAF
    SYNC -.no reload · hot in 3 s.-> PRE
    SYNC -.zero reload · about 1 s.-> CHL
    EV -.batch ingest every minute.-> DB
    DB -.read-only aggregation.-> VIEW["Posture / block events / access logs"]
```

Stage by stage:

1. **Ingress**: DNS points the domain at the server; OpenResty takes 80/443 directly (host network). Plain HTTP is redirected in the rewrite phase when the site enables Force HTTPS; TLS terminates with the certificate managed in the console.
2. **Routing**: `server_name` selects the site, the path selects the `location` (reverse proxy or static).
3. **Protection (access phase)**: `waf.run()` consults the global IP lists first — a whitelist hit passes and **skips every subsequent rule**, a blacklist hit is blocked. Then CC → custom rules → human verification, in `index.txt` order. CC counts and block counters live in the `kvdb` / `ipblock` shared memory, so they span requests.
4. **Human verification**: `enforce` answers with `307` to the challenge page; the browser solves the PoW and replays the original request. `observe` only records the event. If the engine is unreachable the default is fail-open — a broken engine never punishes visitors.
5. **Origin**: proxied to the upstream, or served straight from the site directory under `om_sites` (optional SPA fallback).
6. **Backflow**: block/allow events go to `waf_events.log` and are batched into SQLite every minute, which is what the posture dashboard and event page aggregate. The log phase also counts 4xx/5xx so "high error rate" rules can pre-ban the offender on later requests.

> The **source** of every rule is the control-plane SQLite: any console change re-renders idempotently and reloads. The IP lists and the challenge pages deliberately **bypass reload** — the first is hot-loaded by a 3 s timer inside each worker, the second is read from disk under a TTL — so editing a sentence of page copy never triggers a full reload.

## 🚀 Quick start

### 1) Build the image (GitHub Actions)

On push, `.github/workflows/docker.yml` builds and publishes:

```
ghcr.io/derkechen/openresty-waf:latest
```

You can also trigger `Build & Push Docker Image` manually from the Actions tab.

### 2) Run on the target server

Copy `deploy/docker-compose.yml` and `deploy/.env.example` (rename to `.env`) to the server, then:

```bash
docker compose up -d
```

### 3) First login

Console: `http://<server-ip>:34567`
Default credentials: `admin` / `Passw0rd!` — **change the password immediately** under Users.

## 🧭 After deploy: launch a site

Publish an existing backend safely, step by step. The domain source of truth is always the **Site**; protection only references it.

> The console UI is Chinese-only; sidebar entries map as follows — **站点** Sites · **上游** Upstreams · **证书 / DNS** Certificates · **安全防护 → 防护节点** Engines · **防护策略** Policies · **规则库** Rule library · **IP 名单** IP lists · **站点防护绑定** Bindings · **拦截日志** Block events · **访问日志** Access logs · **人机验证** Human verification · **挑战页** Challenge page · **用户** Users · **设置** Settings.

### Prereq: DNS & ports
1. At your DNS provider, point the domain's **A/AAAA record to the server public IP** (e.g. `www.example.com → 203.0.113.10`).
2. Open **80, 443** in the security group/firewall; it's recommended to restrict **34567** to your admin IP only.

### 1. Log in
Open `http://<server-ip>:34567` and sign in with `admin` / `Passw0rd!`; **change the password immediately**.

### 2. Add an upstream (backend)
Upstreams → Add: enter the real backend address (e.g. `127.0.0.1:8080` or `10.0.0.5:9000`), optionally set weight / health check / keepalive, save.

### 3. Issue / import an SSL certificate (optional; required for HTTPS)
Certificates / DNS → Add, either:
- **Automatic (ACME)**: fill domain + email, choose DNS-01 (with DNS provider credentials) or HTTP-01; auto-renews before expiry;
- **Manual import**: paste an existing certificate (PEM) and private key.

### 4. Create a site (wire domain ↔ backend ↔ cert)
Sites → Add:
1. **Name**: e.g. `example site`;
2. **Domains**: add `www.example.com` (multiple allowed) — these are what protection will cover;
3. **Listeners**: enable `80`, and `443 (SSL)`; **select the cert** from step 3 for 443;
4. **Route**: one `location` — choose **Reverse proxy** to map path `/` to the upstream from step 2 (backend protocol http/https and forwarded path), or **Static site** to serve files straight from `./om_sites` (see *Hosting static sites* below);
5. Optionally enable **Force HTTPS**, Gzip, cache, HSTS;
6. Save. The system writes `nginx/conf/sites/<id>.conf` and reloads.

`https://www.example.com` should now reverse-proxy to the backend. **If you don't need protection yet, the site is live.**

### 5. Protect the site
1. **Engine**: a "Local engine" node is seeded automatically on first run (`config_dir=/opt/om/nginx/lua`, cert dir & reload command empty) — usually nothing to change; just confirm it under Protection → Engines;
2. **Policy**: add a policy and set the anti-CC window / threshold / block time (e.g. block an IP for 300s if it exceeds 360 requests within 60s);
3. **Rules (optional)**: pick rules from the Rule library into that policy (e.g. block `/admin/`, suspicious UA/URI, backup files, `.git` probing);
4. **IP lists (optional)**: allowlist your office network / monitoring probes, denylist confirmed attacker IPs or CIDRs;
5. **Binding**: link Site ↔ Engine ↔ Policy and save.

On save the system **re-syncs the rules and reloads automatically** (or click "Manual re-sync" in the top bar).

### 6. Verify
- Normal traffic passes transparently;
- Triggered block: `curl -v http://<domain>/admin/` (if a rule blocks it) returns **403**; a burst of requests from one IP trips CC and gets blocked;
- Sync state: the Dashboard's "sync status" card shows each node's last sync time and result (should be `ok`);
- Evidence trail: the block-event page shows every hit (≤1 min ingestion delay is expected), the posture page shows trends and top distributions.

> Note: later edits to sites, certs, policies, rules, IP lists or bindings all re-trigger sync automatically — no manual push needed.

## 📄 Hosting static sites

No extra nginx / caddy container is needed: set the route type to **Static site** and the engine serves the files itself — still behind the protection engine.

1. **Mount**: compose already ships `./om_sites:/opt/om/sites` (created automatically by `docker compose up -d`);
2. **Directory + files**: pick **Static site** and fill in the **site directory**; the folder is created on save. For a site on `waf.boyu.site`, leaving it empty defaults to `waf.boyu.site`, i.e. host path `./om_sites/waf.boyu.site/` — drop `index.html`, `assets/` in there and it is served;
3. **Single-page apps**: tick **SPA fallback** so unmatched paths return `/index.html` (needed for Vue/React history routing); otherwise 404;
4. **Mix freely**: one site can have static and proxied routes at the same time, e.g. `/` static and `/api` to an upstream;
5. **Cache toggle**: for static sites the cache switch emits browser-side `Cache-Control` (7 days for assets), not `proxy_cache`.

> Safety: a site directory is always confined to `om_sites`. `..`, absolute paths and other invalid characters are rejected by the UI and sanitized again at render time, so a site can never reach outside the root.

## 💾 Persistence

| Mount | Contents | Required |
| --- | --- | --- |
| `./om_data` → `/opt/om/data` | SQLite DB, `config.json`, issued certificate PEM; the human-verification `anubis/policy.yaml` and signing key `anubis_ed25519.hex`; challenge-page derivatives under `human/pages/*.html` and user `human/assets/` | **Yes** |
| `./om_acme` → `/opt/om/acme` | ACME account key & issuance cache | **Strongly recommended** (otherwise every recreate re-registers/re-issues and may hit rate limits) |
| `./om_logs` → `/opt/om/nginx/logs` | Access logs and block-event logs | Mounted by default |
| `./om_sites` → `/opt/om/sites` | Static site root (one sub-directory per site) | Required for static sites |

Site / upstream / certificate conf and protection rules are **rebuilt from SQLite at startup**, so there is no need to mount the `nginx` directory — and you must **not** mount a host path over `/opt/om/nginx/conf` (it would shadow the image's `nginx.conf` and `waf_access.conf`).

## 🛡️ Enabling protection

The four classes are independent and combine freely; all are off by default, and saving a binding pushes them automatically.

1. **Engine**: the seeded "Local engine" node works out of the box — config dir `/opt/om/nginx/lua`, cert dir and reload command **empty** (it uses the console's own certificates and the built-in `openresty -s reload`). Fill both only for a remote node.
2. **Anti-CC**: set window / threshold / block time on a **Policy**. It renders to one per-site rule; counters live in `ngx.shared.kvdb`, and requests during the ban window are closed. Bans can be lifted from IP lists → "system bans".
3. **Rule library**: rules are global and reusable; policies merely *reference* them, so one rule can be enabled per policy independently. Two kinds:
   - **Lua** — 32 reference rules are seeded on first run (injection, XSS, webshell, framework exploitation, backup files, protocol abuse, scanners); all disabled by default.
   - **DSL** — declarative JSON (`conditions + logic + action`), easy to validate and reuse; 6 examples are seeded too.

   Available: `waf.uri`, `waf.ip`, `waf.host`, `waf.method`, `waf.args`, `waf.userAgent`, `waf.reqHeaders`, `waf.queryString`, `waf.form`, `waf.toLower(s)`, `waf.startWith(s,p)`, `waf.endWith(s,p)`, `waf.contains(s,sub)`, `waf.pmMatch(s,list)`, `waf.rgxMatch(s,pat)`, `waf.inArray(v,arr)`, `waf.getVar(name)`, `waf.urlDecode/base64Decode/htmlEntityDecode`, `waf.kvFilter/jsonFilter`, `waf.ipCache` (`ngx.shared.kvdb`), `waf.ipBlock`, `waf.block(silent)`, `waf.RULE_BLOCK / RULE_ALLOW`.

   Return contract: `return waf.RULE_BLOCK, "why"` blocks, `return waf.RULE_ALLOW` passes and short-circuits the later rules, `return false` means no match.

   ```lua
   if waf.uri and string.find(waf.uri, "/etc/passwd") then
       return waf.RULE_BLOCK
   end
   return false
   ```
4. **IP lists**: global black/whitelist (single IP and CIDR, IPv4/IPv6). A whitelist hit **passes and skips every later rule** (it leaves one audit event and is not counted as a block); a blacklist hit is blocked. Add/remove/enable/disable needs **no reload** — default ≤3 s to take full effect.
5. **Human verification**: see the next chapter.
6. **Bind & push**: link Site ↔ Engine ↔ Policy under Bindings; saving syncs and hot-applies immediately.

> Every block automatically increments that IP's rule-hit counter and its 4xx/5xx counter (separate `ipblock` shared dict) — the seeded "high-frequency attack / high-frequency error" rules are built on exactly those two counters.

## 🙋 Human verification (PoW)

The 4th protection class: the browser hashes for a while before it gets through. **No captchas, no self-hosted model, no external service** — barely noticeable for real visitors, a hard cost for scripts that refuse to compute. The engine runs as a supervised child process bound to `127.0.0.1:8923`, reachable only through OpenResty's internal subrequest: no extra public port, nothing exposed.

Configuration lives in three non-overlapping places (this project treats "shown in the UI but has no effect" as a defect, so each parameter appears only where it actually applies):

| Where | Scope |
| --- | --- |
| Protection → Policies → *Human verification* | **Per site**: tri-state mode, difficulty, algorithm, exempt paths / UA / IP |
| Human verification | **Process-wide**: enable, run mode, bind address, default difficulty & algorithm, cookie attributes, fail-open, signing key, runtime status |
| Human verification → Challenge page | The page's appearance (below) |

**Tri-state switch** (deliberately not a simple on/off):

| Value | Behaviour | Purpose |
| --- | --- | --- |
| `off` | no check at all | default |
| `observe` | logs the event, never blocks | **use this first.** Run 24 h, then size the false-positive surface on the posture page's `human` dimension |
| `enforce` | issues the PoW challenge | switch over once you trust the data |

Difficulty is 1–12 (`0` = inherit the global default of 4); algorithm is one of `fast` / `slow` / `sha256` / `hashx` / `argon2id` / `metarefresh` / `preact`.

### ⚠️ Prerequisites & boundaries (read this)

- **HTTPS required.** The engine sets the `Secure` cookie flag unconditionally, so a plain HTTP site makes the browser drop it → **infinite challenge loop**. By default only HTTPS requests get a challenge; turning that guard off is possible, at your own risk.
- **Non-browser clients must be exempted**: in-app HTTP libraries, SDKs, payment callbacks, health checks and monitoring probes cannot solve PoW. Allow them via exempt path / UA / IP; for REST APIs, exempt the whole prefix and rely on CC + rules instead. **Always exempt `/.well-known/`**, otherwise certificate issuance on the same hostname breaks. (WebSocket handshakes and `OPTIONS` preflights are skipped internally — nothing to configure.)
- **Mobile visitors may be challenged repeatedly**: the pass credential is bound to the client IP (taken from `X-Real-IP` by default — the engine's own anti-credential-theft semantics). Switching 4G/Wi-Fi, a carrier NAT egress change or IPv6 temporary-address rotation all invalidate it, so the visitor solves again. A changed User-Agent does **not** (measured). **Sites with heavy mobile traffic should stay on `observe`.**
- **Difficulty does not buy capacity**: every +1 multiplies client-side work by ~16 while the server-side cost of *issuing* stays flat (measured on the live target at difficulty 4 / 6 / 8: 222.4 / 226.3 / 221.0 QPS, a 2.4% spread). It only costs your visitors time. `argon2id` is far more CPU-hungry and glacial outside amd64/arm64. **Above 6 is not recommended**, especially for low-end clients.
- **Changing a policy restarts the engine** (no hot reload). Because the signing key persists in the `om_data` volume, the restart itself does **not** invalidate passes; changing *difficulty* or *algorithm* does, since both feed the credential hash. In-flight unsolved challenges fail on any restart and a refresh resolves them.
- **The challenge entry skips the rule chain**: `/.om-challenge/` must not run the WAF rules (a challenge page triggering another challenge is a loop), so CC and the IP lists do **not** cover it. As compensation the entry enforces **30 challenge issuances per 10 s per IP** and answers above that with `429 + Retry-After` — "try later", not a ban; it recovers when the window passes. An outer edge layer may still rate-limit it further.
- **Local engine only**: remote nodes would find the engine unreachable and fail open silently, so no human rules are deployed there (v1 limit).
- **Never a hard dependency**: a missing engine binary does not break the image build (the console reports *not installed* and marks the feature unavailable); an unreachable engine defaults to fail-open (configurable to block); a failed page rewrite falls back to the original page — we would rather ship an unstyled challenge than a white screen.
- Everything is off by default. After upgrading, behaviour is **identical** to before until you opt in.

> Rollout / rollback / error codes / keep-last-good: `docs/anubis-runbook.md`. Design contract and measurements: `docs/anubis-human-verification.md`.

### 🎨 Customizing the challenge page

The open-source engine ships **no challenge-page customization at all** (upstream reserves it for the commercial edition). This project adds a **reverse-proxy + HTML rewrite layer** on the OpenResty side **without touching a line of the engine**: page content lives in SQLite → the syncer renders it to the `om_data` volume → Lua rewrites from disk under a TTL (1 s by default). That gives persistence (disk is derived; accidental deletion, container recreate or a new host all restore automatically), console editing (one global default page plus optional per-site overrides), and **zero reload / zero restart — live everywhere ~1 s after saving**.

- **native (recommended)**: **insert-only** on top of the official page — override `<title>`, inject `head_html` before `</head>`, `body_top` after `<body>`, `body_foot` before `</body>`, plus an overriding `css` block. Least likely to break across engine upgrades. Note that `title` only changes the **browser tab**: the visible headline (`<h1 id="title">`) is rewritten repeatedly by the official JS, so editing it statically has no lasting effect.
- **custom (full takeover)**: you write the whole document, and it **must contain both** placeholders `{{ANUBIS_HEAD}}` (inner `<head>` of the original) and `{{ANUBIS_BODY}}` (inner `<body>`). **Neither can be omitted**: the challenge JSON script blocks and the PoW entry point live inside `{{ANUBIS_HEAD}}`, the progress DOM inside `{{ANUBIS_BODY}}`. Drop either and the PoW can never be solved — while the console still reports "saved". So the API rejects such a template, and the rewrite layer validates again at runtime (disk-mode templates bypass the API check). `{{TITLE}}` and `{{REDIR}}` are also supported; native CSS anchors are `#status` (message), `#progress` (slot) and `.bar-inner` (fill).
- **Your own images / fonts / CSS**: drop them into `/opt/om/data/human/assets/` (bind mount or `docker cp`; v1 has no upload UI) and reference them as `/.om-challenge/assets/logo.svg` — **the file works as soon as it is there**, no sync, no restart. Directory listing is off.
- **Want the templates in git**: switch *Human verification → Content source of truth* to `disk`, then edit `/opt/om/data/human/pages/global.html` and `site-<id>.html`. Saving from the console **will not overwrite** existing files (it only seeds missing ones); switching back to `db` re-renders the disk from the database immediately.
- **Changed it but see nothing?** In order: confirm *Rewrite layer* is not `off` (off means the page is never intercepted, so saving does nothing), confirm *Content source of truth* is not `disk`, then wait at least *Page cache TTL* seconds.

> Full authoring guide and propagation chain: `docs/anubis-challenge-page.md`.

## ⚠️ Scope & limitations

- The engine covers **request-phase (access)** protection: CC, IP black/whitelist, Lua / DSL rules, human verification. It does **not** include semantic / AI / RASP commercial-engine capabilities, nor response-phase rules.
- This project targets **no MySQL, a single self-hosted image**; it does not aim for feature parity with a commercial WAF.
- A "Local engine" node is auto-seeded on first run (`config_dir=/opt/om/nginx/lua`). The data plane always reads `/opt/om/nginx/lua/om_waf/index.txt`, so **do not change the local engine's config dir**.
- IP geolocation is **optional**, relying on `libmaxminddb` and `geoip.mmdb`; when absent, worker init degrades gracefully (pcall-guarded) and **never affects** reverse proxying or blocking.
- Block events are pruned by retention window (90 days by default) and access logs rotate daily (30 days by default); both are editable under Settings → Logs.

## 🧑‍💻 Local development

```bash
# Backend (Go 1.24+; pure-Go SQLite driver, CGO off)
CGO_ENABLED=0 go build -o oms .

# Frontend (Vue 3 + Vite; output goes to frontend/dist for go:embed)
cd frontend/web && npm install && npm run build
```

## 🙏 Acknowledgements

Built on the shoulders of three great open-source projects:

- **[openresty-manager](https://github.com/Safe3/openresty-manager)** — the powerful OpenResty control plane this project is based on.
- **[uuWAF](https://github.com/Safe3/uusec-waf)** — for the open-source Lua rule engine and rule DSL reference.
- **[Anubis](https://github.com/TecharoHQ/anubis)** (MIT, © Xe Iaso) — the Proof-of-Work human verification engine. The image bakes in its **unmodified v1.29.1 binary** in subrequest mode, and all page customization happens on our side, so upstream stays fork-free and followable.

## 📄 License

Inherited from the upstream base project listed in *Acknowledgements*: **GNU Affero General Public License v3.0 (AGPL-3.0)**. Please also respect the licenses of the upstream components you depend on.
