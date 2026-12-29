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

**openresty-waf** fuses [openresty-manager](https://github.com/Safe3/openresty-manager) and [uuWAF](https://github.com/Safe3/uusec-waf): openresty-manager acts as the unified control plane (sites / SSL certificates / reverse proxy / users), and uuWAF's **open-source Lua rule engine is merged into OM's own OpenResty** as the protection data plane. Configure everything once; push WAF rules with one click and apply them via hot reload.

## ✨ Features

- **One console**: sites, SSL certs, upstreams, users and security policies all managed together, one dataset.
- **Single source of truth (SQLite)**: sites / certs / domains / WAF policies live in one SQLite DB, no external database.
- **Zero duplication**: WAF only references OM sites (domains); domains are never re-entered on the WAF side.
- **Engine merged into the data plane**: `nginx/lua/waf.lua` executes uuWAF-style rules at `access_by_lua` (CC protection, custom Lua rules, IP/URI/Host matching).
- **File-based sync + hot reload**: idempotent rendering with drift cleanup, applied via `openresty -s reload`.
- **Human verification (Anubis PoW)**: a 4th protection class — per-site tri-state switch (off / observe / enforce), tunable difficulty & algorithm, path/UA/IP exemptions, plus a challenge page you can rebrand with **~1 s, zero-reload** propagation.
- **One-click deploy**: images built by GitHub Actions to GHCR; run on the target server from a `docker-compose.yml`.

## 🏗️ Architecture

```
client ──▶ OM OpenResty (80/443, WAF engine merged in)  ── reverse proxy ──▶ backends
              │ access_by_lua: waf.run() executes rendered rules
              │   order: cc-* → custom-* → human-* (alphabetical; human verification last)
              │     └ human-<site>.lua → subrequest /__anubis_check
              │           → Anubis (127.0.0.1:8923, subrequest mode)
              │           → challenge required ⇒ 307 to /.om-challenge/ (rebrandable)
              ▲
     SQLite (single source) ── sites/certs/policies/rules/bindings/human-verification/challenge-page
              │
   syncer (pkg/waf): renders nginx/lua/om_waf/{index.txt,rules/*.lua} → reload
              └→ also renders anubis/policy.yaml and human/pages/*.html (the latter: zero reload)
```

- **Control plane**: Go + Echo + GORM (SQLite) with an embedded unified UI (Vue 3 + Vite).
- **Data plane**: OM's own OpenResty, extended with `nginx/conf/waf_access.conf` and `nginx/lua/waf.lua`. Human verification adds `nginx/lua/anubis.lua` (data-plane seam), `nginx/lua/om_challenge_page.lua` (challenge-page rewrite layer) and `nginx/conf/anubis_locations.conf` (static seams).
- **Syncer** (`pkg/waf`): derives rule files from the DB, sha256 fingerprint for idempotency and drift cleanup. `pkg/anubis` supervises Anubis as a child process (same shape as `lego`).

### Full request lifecycle

How a real client request flows through the system end to end:

```mermaid
flowchart TD
    U["Client request"] --> DNS["DNS: domain → server public IP"]
    DNS --> OR["OpenResty data plane<br/>listening :80 / :443"]
    OR -->|HTTP + Force HTTPS| R301["301 redirect to https"]
    R301 --> OR
    OR -->|TLS terminated · cert from OM/ACME| SRV["Match server_name (site)"]
    SRV --> LOC["Match location by path"]
    LOC --> WAF{{"access_by_lua: waf.run()<br/>loads rules rendered in index.txt"}}
    WAF --> CC["Anti-CC rule<br/>counts per client IP in ngx.shared.kvdb"]
    WAF --> CR["Custom Lua rules<br/>auto-scoped to the policy's bound domains"]
    CC -->|over threshold / blocked| BLOCK["Block<br/>403 or connection close"]
    CR -->|matched rule| BLOCK
    CC -->|normal| PASS["Pass"]
    CR -->|normal| PASS
    PASS --> UP["Reverse proxy proxy_pass → upstream"]
    UP --> BK["Backend handles & responds"]
    BK --> RESP["Response back to client"]
    BLOCK --> RESP
    subgraph ControlPlane["Control plane (single source)"]
      DB[("SQLite<br/>sites/certs/policies/rules/bindings")]
      SYNC["Syncer pkg/waf<br/>render rules + reload"]
      DB --> SYNC
    end
    SYNC -.derives.-> WAF
```

> The source of rules is the control plane (SQLite); the syncer renders them into `nginx/lua/om_waf/`
> and reloads. At runtime `waf.run()` executes them one by one in the access phase — match = block, otherwise proxy to backend.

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
Default credentials: `admin` / `Passw0rd!` — **change the password immediately** under User management.

## 🧭 After deploy: launch a site

Publish an existing backend safely, step by step. The domain source of truth is always the **Site**; WAF only references it (no duplicate entry).

### Prereq: DNS & ports
1. At your DNS provider, point the domain's **A/AAAA record to the server public IP** (e.g. `www.example.com → 203.0.113.10`).
2. Open **80, 443** in the security group/firewall; it's recommended to restrict **34567** to your admin IP only.

### 1. Log in
Open `http://<server-ip>:34567` and sign in with `admin` / `Passw0rd!`; **change the password immediately**.

### 2. Add an upstream (backend)
Upstreams → Add: enter the real backend address (e.g. `127.0.0.1:8080` or `10.0.0.5:9000`), optionally set weight / health check / keepalive, save.

### 3. Issue / import an SSL certificate (optional; required for HTTPS)
SSL Certificates → Add, either:
- **Automatic (ACME / Let's Encrypt)**: fill domain + email, choose DNS-01 (with DNS provider credentials) or HTTP; auto-renews after issuance;
- **Manual import**: paste an existing certificate (PEM) and private key.

### 4. Create a site (wire domain ↔ backend ↔ cert)
Sites → Add:
1. **Name**: e.g. `example site`;
2. **Domains**: add `www.example.com` (multiple allowed) — these are what WAF will protect;
3. **Listeners**: enable `80`, and `443 (SSL)`; **select the cert** from step 3 for 443;
4. **Route**: one `location` — choose **Reverse proxy** to map path `/` to the upstream from step 2 (backend protocol http/https and forwarded path), or **Static site** to serve files straight from `./om_sites` (see *Hosting static sites* below);
5. Optionally enable **Force HTTPS**, Gzip, cache, HSTS;
6. Save. The system writes `nginx/conf/sites/<id>.conf` and reloads.

`https://www.example.com` should now reverse-proxy to the backend. **If you don't need protection yet, the site is live.**

### 5. Enable WAF for the site
1. **Engine**: a "Local engine" node is seeded automatically on first run (`config_dir=/opt/om/nginx/lua`, cert dir & reload command empty) — usually nothing to change; just confirm it under Security → Engines;
2. **Policy**: add a policy and set the anti-CC window / threshold / block time (e.g. block an IP for 300s if it exceeds 360 requests within 60s);
3. **Custom rules (optional)**: write Lua DSL rules and attach them to the policy (e.g. block `/admin/`, suspicious UA/URI);
4. **Binding**: link Site ↔ Engine ↔ Policy and save.

On save the system **re-syncs the rules and reloads automatically** (or click "Sync all" at the top-right).

### 6. Verify
- Normal traffic passes transparently;
- Triggered block: `curl -v http://<domain>/admin/` (if a rule blocks it) returns **403**; a burst of requests from one IP trips CC and gets blocked;
- Sync status: the Dashboard's "uuWAF sync status" shows each node's last sync time and result (should be `ok`).

> Note: later edits to sites, certs, policies, rules or bindings all re-trigger sync automatically — no manual push needed.

## 📄 Hosting static sites

No extra nginx / caddy container is needed: set the route type to **Static site** and the engine serves the files itself — still behind the WAF.

1. **Mount**: compose already ships `./om_sites:/opt/om/sites` (created automatically by `docker compose up -d`);
2. **Directory + files**: pick **Static site** and fill in the **site directory**; the folder is created on save. For a site on `waf.boyu.site`, leaving it empty defaults to `waf.boyu.site`, i.e. host path `./om_sites/waf.boyu.site/` — drop `index.html`, `assets/` in there and it is served;
3. **Single-page apps**: tick **SPA fallback** so unmatched paths return `/index.html` (needed for Vue/React history routing); otherwise 404;
4. **Mix freely**: one site can have static and proxied routes at the same time, e.g. `/` static and `/api` to an upstream;
5. **Cache toggle**: for static sites the cache switch emits browser-side `Cache-Control` (7 days for assets), not `proxy_cache`.

> Safety: a site directory is always confined to `om_sites`. `..`, absolute paths and other invalid characters are rejected by the UI and sanitized again at render time, so a site can never reach outside the root.

## 💾 Persistence

| Mount | Contents | Required |
| --- | --- | --- |
| `./om_data` → `/opt/om/data` | SQLite DB, `config.json`, issued certificate PEM; human-verification `anubis/policy.yaml` and the ED25519 signing key `anubis_ed25519.hex`; challenge-page derivatives under `human/pages/*.html` and user `human/assets/` | **Yes** |
| `./om_acme` → `/opt/om/acme` | ACME (Let's Encrypt) account key & issuance cache | **Strongly recommended** (otherwise every recreate re-registers/re-issues and may hit rate limits) |
| `./om_logs` → `/opt/om/nginx/logs` | Access logs | Mounted by default |
| `./om_sites` → `/opt/om/sites` | Static site root (one sub-directory per site) | Required for static sites |

Site / upstream / certificate conf and WAF rules are **rebuilt from SQLite at startup**, so there is no need to mount the `nginx` directory — and you must **not** mount a host path over `/opt/om/nginx/conf` (it would shadow the image's `nginx.conf` and `waf_access.conf`).

## 🛡️ Enabling WAF

1. **Add an engine** (Security → Engines): config dir `/opt/om/nginx/lua`; leave cert dir and reload command **empty** for the built-in local engine.
2. **Create a policy**: set the anti-CC window / threshold / block time.
3. **Author rules** (optional) using the uuWAF Lua DSL, e.g.:
   ```lua
   if waf.uri and string.find(waf.uri, "/etc/passwd") then
       return waf.RULE_BLOCK
   end
   return false
   ```
   Available: `waf.uri`, `waf.ip`, `waf.host`, `waf.method`, `waf.args`, `waf.toLower`, `waf.startWith`, `waf.endWith`, `waf.getVar`, `waf.ipCache` (`ngx.shared.kvdb`), `waf.block`, `waf.RULE_BLOCK`.
4. **Bind & push**: link site ↔ engine ↔ policy; saving a site or clicking "Sync all" applies it.

## 🙋 Human verification (Anubis)

Beyond the rule engine above, this image ships a 4th protection class powered by
[TecharoHQ/anubis](https://github.com/TecharoHQ/anubis) v1.29.1 — a **Proof-of-Work** challenge.
No captchas, no self-hosted LLM, no external dependency: a single static binary. Instead of making
you pick traffic lights, it asks the browser to hash for a while before letting it through. Real
humans barely notice; scripts that refuse to compute pay a hard cost.

Entry points: the **Human verification** section (人机验证) inside *Security → Policies*
(安全防护 → 防护策略, per site) and the **Human verification (Anubis)** card (人机验证(Anubis)) inside
*Settings* (设置, process-wide). The console itself is Chinese-only, so both names are given.

**Tri-state switch** (deliberately not a simple on/off):

| Value | Behaviour | Purpose |
| --- | --- | --- |
| `off` | no check at all | default |
| `observe` | logs the event, never blocks | **use this first.** Watch the `human` dimension on the posture page for 24 h to size the false-positive surface |
| `enforce` | issues the PoW challenge | switch over once you trust the data |

Per-site parameters: difficulty (1–12, `0` = inherit the global default of 4), algorithm
(`fast`/`slow`/`sha256`/`hashx`/`argon2id`/`metarefresh`/`preact`), and exempt paths / exempt
User-Agent / exempt source IP. Parameters that can only apply process-wide (cookie attributes,
bind address, ED25519 key, fail-open) live in *Settings* and are **never duplicated on the policy
page** — this project treats "shown in the UI but has no effect" as a defect.

### ⚠️ Prerequisites & boundaries (read this)

- **HTTPS required.** Anubis sets the `Secure` flag on its cookies unconditionally, so a plain HTTP
  site makes the browser drop them → **infinite challenge loop**. Hence `require_https=true` by
  default: non-HTTPS requests simply get no challenge. Turning it off is possible, at your own risk.
- **Non-browser clients must be exempted**: in-app HTTP libraries, SDKs, payment callbacks, health
  checks and monitoring probes cannot solve PoW. Allow them through the path / UA / IP exemption
  lists; for REST APIs we recommend exempting the whole prefix and protecting it with CC + custom
  rules instead.
- **Exempt `/.well-known/`**, otherwise certificate issuance breaks (ACME HTTP-01 hits the same
  hostname). WebSocket handshakes and `OPTIONS` preflights are skipped internally — nothing to configure.
- **Difficulty vs. load**: every +1 multiplies client-side work by ~16 while the server-side cost of
  *issuing* a challenge stays flat — measured on the live target at `difficulty` 4 / 6 / 8:
  222.4 / 226.3 / 221.0 QPS, a 2.4% spread with no monotonic trend. Raising difficulty buys no
  server-side capacity; it only costs your visitors time. `argon2id` is a different story —
  noticeably CPU-hungry and glacially slow outside amd64/arm64. **Above 6 is not recommended for
  low-end clients.**
- **Mobile visitors may be challenged repeatedly**: Anubis binds its pass credential to the client
  IP (taken from `X-Real-IP` by default — upstream anti-credential-theft semantics). Switching
  between 4G and Wi-Fi, a carrier NAT egress change, or IPv6 temporary-address rotation all invalidate
  it, so the visitor solves another PoW. A changed User-Agent does **not** (measured on the target
  box). **Sites with heavy mobile traffic should run `observe` rather than `enforce`.** Measured:
  keeping the browser's exact UA but changing only the source IP still returns `307`.
- **The challenge endpoint has its own rate limit**: `/.om-challenge/` deliberately skips the WAF
  rule chain so a challenge page can never trigger another challenge (infinite loop). The trade-off is
  that anti-CC, IP blocklists and geo rules do **not** cover it either. As compensation the entry
  enforces **30 challenge issuances per 10 s per IP** and answers above that with `429 + Retry-After`
  (not a ban — it recovers once the window passes). If you have an outer edge layer, you can still
  rate-limit `/.om-challenge/` there.
- **Changing a policy restarts the Anubis process** (it has no hot reload). Because the ED25519 key
  persists in the `om_data` volume, **the restart itself does not invalidate passes**; changing
  *difficulty* or *algorithm* does, though — they feed the policy hash, so clients holding a pass must
  solve again. In-flight, unsolved challenges fail on any restart, and a refresh resolves them.
  This is the same cost as the mobile caveat above, just from the other side: there the credential
  breaks when the client IP changes, here it breaks when the policy hash changes.
- **Local engine only**: remote protection nodes do not get `human-*.lua` (a v1 limit — otherwise they
  would all silently fail-open because Anubis is unreachable from there).
- **A missing engine binary never blocks the image build**: if upstream assets cannot be fetched the
  image is published anyway and the console reports *not installed* with human verification marked
  unavailable (same best-effort policy as the other optional components).
- Everything is off by default. After upgrading, behaviour is **identical** to before until you opt in.

## 🎨 Customizing the challenge page

The open-source edition of Anubis has **no challenge-page customization at all** (upstream reserves
that for the commercial BotStopper). This project adds a **reverse-proxy + HTML rewrite layer** on
the OpenResty side, without touching a single line of Anubis:

page content lives in SQLite → the syncer renders it to files on the `om_data` volume → Lua reads
the disk and rewrites, with a TTL (1 s by default).

| Requirement | How it is met |
| --- | --- |
| Persistence | SQLite is the source of truth, disk files are derived; accidental deletion, container recreation or a new host all restore automatically |
| User-editable | Editor at *Security → Challenge page* (安全防护 → 挑战页): one global default page + optional per-site overrides |
| Real-time | **zero reload, zero restart** — live everywhere ~1 s after saving (bound = `page_cache_ttl`) |

Two modes:

- **native (recommended)**: **insert-only** on top of the official page. Override `<title>`, inject
  `head_html` before `</head>`, `body_top` after the `<body>` tag, `body_foot` before `</body>`, plus
  an overriding `css` block. Least likely to break across Anubis upgrades. Note that `title` only
  changes the **browser tab**: the visible headline (`<h1 id="title">`) is rewritten repeatedly by the
  official JS at runtime, so editing it statically has no lasting effect.
- **custom (full takeover)**: you write the whole document, and it **must contain both** placeholders
  `{{ANUBIS_HEAD}}` (inner `<head>` of the original) and `{{ANUBIS_BODY}}` (inner `<body>`). **Neither
  can be omitted**: the four `anubis_challenge`-style JSON script blocks and the `main.mjs` entry live
  inside `{{ANUBIS_HEAD}}`, the progress DOM inside `{{ANUBIS_BODY}}`. Drop either and the PoW can
  never be solved — while the console still reports "saved". So the API rejects such a template, and
  the rewrite layer validates again at runtime (disk-mode templates bypass the API check).

A runnable custom example (keeps the native progress DOM, replaces branding and palette):

```html
<!doctype html>
<html lang="en">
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
  © 2026 My Company · target: {{HOST}}
</footer>
</body>
</html>
```

`{{TITLE}}` and `{{REDIR}}` are also supported; when writing CSS, the native anchors are `#status`
(message text), `#progress` (progress slot) and `.bar-inner` (fill).

**Editing on disk directly**: switch *Settings → Human verification (Anubis) → Challenge page
customization → Content source of truth* (设置 → 人机验证(Anubis) → 挑战页定制 → 内容真相源) to `disk`,
then edit `/opt/om/data/human/pages/global.html` and `site-<id>.html` yourself.
Saving from the console **will not overwrite** existing files (it only seeds missing ones); switching
back to `db` re-renders the disk immediately from the database. `disk` suits teams that want the
templates under git.

**Your own images / fonts / CSS**: drop them into `/opt/om/data/human/assets/` (bind mount or
`docker cp`; v1 has no upload UI) and reference them as `/.om-challenge/assets/logo.svg` —
**the file works as soon as it is there**, no sync, no restart. Directory listing is disabled.

**Changed it but see nothing?** First check that *Rewrite layer* (改写层) is not `off` (off means the
page is never intercepted, so saving obviously does nothing); then check whether *Content source of
truth* was switched to `disk`. If both are fine, wait at least *Page cache TTL* (页面缓存 TTL) seconds.

> Full authoring guide and propagation chain: `docs/anubis-challenge-page.md`.
> Rollout / rollback / error codes / keep-last-good: `docs/anubis-runbook.md`.

## ⚠️ Scope & limitations

- This path covers uuWAF's **open-source Lua rule DSL** (including anti-CC samples); it does **not** include the closed-source semantic / AI / RASP engines of the official image.
- If you need the full uuWAF product, use the official MySQL-based setup; this project targets **no MySQL, single SQLite image**.
- On first run a "Local engine" node is auto-seeded (`config_dir=/opt/om/nginx/lua`), so it works out of the box; the data plane `nginx/lua/waf.lua` always reads `/opt/om/nginx/lua/om_waf/index.txt`, so don't change the local engine's `config_dir`.
- GeoIP stats are **optional**, relying on `libmaxminddb` and `geoip.mmdb`; when absent, worker init degrades gracefully (pcall-guarded) and **never affects** site reverse-proxying or WAF blocking.
- Human verification is **not a hard dependency either**: when the Anubis process is unreachable the
  default is fail-open (configurable to block), and a failed page rewrite falls back to the official
  page — we would rather ship an unstyled challenge than a white screen. Full boundaries, rollout path
  and troubleshooting live in `docs/anubis-human-verification.md` and `docs/anubis-runbook.md`.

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
- **[Anubis](https://github.com/TecharoHQ/anubis)** (MIT, © Xe Iaso) — the Proof-of-Work human verification engine. We integrate it as an
  unmodified upstream binary in subrequest mode and add the page customization on our side, so upstream stays fork-free and followable.

## 📄 License

Inherited from openresty-manager: **GNU Affero General Public License v3.0 (AGPL-3.0)**. Please also respect the licenses of the upstream projects and uuWAF components.
