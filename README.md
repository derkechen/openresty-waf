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
- **One-click deploy**: images built by GitHub Actions to GHCR; run on the target server from a `docker-compose.yml`.

## 🏗️ Architecture

```
client ──▶ OM OpenResty (80/443, WAF engine merged in)  ── reverse proxy ──▶ backends
              │ access_by_lua: waf.run() executes rendered rules
              ▲
     SQLite (single source) ── sites/certs/policies/rules/bindings
              │
   syncer (pkg/waf): renders nginx/lua/om_waf/{index.txt,rules/*.lua} → reload
```

- **Control plane**: Go + Echo + GORM (SQLite) with an embedded unified UI (Vue 3 + Vite).
- **Data plane**: OM's own OpenResty, extended with `nginx/conf/waf_access.conf` and `nginx/lua/waf.lua`.
- **Syncer** (`pkg/waf`): derives rule files from the DB, sha256 fingerprint for idempotency and drift cleanup.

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
| `./om_data` → `/opt/om/data` | SQLite DB, `config.json`, issued certificate PEM | **Yes** |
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

## ⚠️ Scope & limitations

- This path covers uuWAF's **open-source Lua rule DSL** (including anti-CC samples); it does **not** include the closed-source semantic / AI / RASP engines of the official image.
- If you need the full uuWAF product, use the official MySQL-based setup; this project targets **no MySQL, single SQLite image**.
- On first run a "Local engine" node is auto-seeded (`config_dir=/opt/om/nginx/lua`), so it works out of the box; the data plane `nginx/lua/waf.lua` always reads `/opt/om/nginx/lua/om_waf/index.txt`, so don't change the local engine's `config_dir`.
- GeoIP stats are **optional**, relying on `libmaxminddb` and `geoip.mmdb`; when absent, worker init degrades gracefully (pcall-guarded) and **never affects** site reverse-proxying or WAF blocking.

## 🧑‍💻 Local development

```bash
# Backend (Go 1.24+; pure-Go SQLite driver, CGO off)
CGO_ENABLED=0 go build -o oms .

# Frontend (Vue 3 + Vite; output goes to frontend/dist for go:embed)
cd frontend/web && npm install && npm run build
```

## 🙏 Acknowledgements

Built on the shoulders of two great open-source projects:

- **[openresty-manager](https://github.com/Safe3/openresty-manager)** — the powerful OpenResty control plane this project is based on.
- **[uuWAF](https://github.com/Safe3/uusec-waf)** — for the open-source Lua rule engine and rule DSL reference.

## 📄 License

Inherited from openresty-manager: **GNU Affero General Public License v3.0 (AGPL-3.0)**. Please also respect the licenses of the upstream projects and uuWAF components.
