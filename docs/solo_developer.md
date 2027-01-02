# Solo Developer Handbook

Pingap is designed so a single binary and built-in Web Admin replace an entire stack of reverse proxies, cron-driven cert scripts, log rotators, and custom dashboards. This handbook walks through the five most common solo-developer setups end to end.

---

## 1. One Small VPS, Multiple Side Projects

Running several apps on a `1 vCPU / 1 GB` (`1C1G`) VPS requires tight memory limits, automated TLS, brute-force protection, alerting, and unattended backups.

### 1.1 Apply the Low-Memory Hardware Preset

Compiled Pingap defaults are untouched out of the box so larger servers keep full concurrency. On a `1C1G` VPS, opt in to the **Low-Memory / 1C1G VPS** preset from Web Admin:

1. Open **Basic** in Web Admin.
2. In the **Hardware Resource Presets** card at the top, confirm the detected CPU/RAM badge (hosts with `<= 1536 MiB` RAM or `1` CPU automatically highlight `low_memory` as **Recommended for this host**).
3. Click **Review & Apply** on `low_memory`, inspect the exact 9-field diff and restart notice, and confirm.

The `low_memory` preset writes these `[basic]` tuning values:

```toml
[basic]
threads = 1
work_stealing = false
max_blocking_threads = 16
upstream_keepalive_pool_size = 32
log_buffered_size = "32KB"
log_compress_algorithm = "zstd"
log_compress_days_ago = 1
grace_period = "30s"
graceful_shutdown_timeout = "10s"
```

> `log_compress_algorithm` and `log_compress_days_ago` hot-reload in place; the runtime/thread/buffer/grace fields require a process restart (or graceful handoff via `--autorestart` on Linux daemons) to take effect. Choose **Pingap Defaults (Unset)** anytime to clear all 9 keys.

### 1.2 Manage Multi-Domain Apps with Sites & Quick Site Wizard

Use **Sites** (`/sites`) to inspect every hosted domain's listener, routes, upstreams, health ratios, and TLS certificate expiry in one view.

To deploy a frontend SPA alongside a backend API under one domain (`spa_api`), launch **Quick Site Wizard**:

- Scenario: **SPA + /api Proxy** (`spa_api`)
- Domains: `app.example.com`
- Static directory: `/var/www/app/dist` (with SPA `index.html` fallback enabled)
- API Prefix: `/api/` -> Upstream: `127.0.0.1:3000`
- TLS Mode: **Auto HTTPS (Let's Encrypt)** (`acme`)

For standard reverse proxies (`proxy` scenario), **Quick Site Wizard** provisions the upstream, location, optional ACME certificate, compression/security-header plugins, and server binding atomically via `POST /api/configs/quick-site`.

### 1.3 Run HTTPS / ACME Pre-Flight Diagnostics Before Ordering

Before saving an ACME certificate (Let's Encrypt `http-01` or `tls-alpn-01`), click **Pre-flight Check** inside **Certificates** or **Quick Site Wizard** (`POST /api/certificates/preflight`). Pingap verifies 5 conditions without mutating config:

1. `acme_enabled` — confirms `PINGAP_DISABLE_ACME` is unset.
2. `domain_eligibility` — rejects empty lists, wildcards under `http-01`/`tls-alpn-01`, and local/IP targets (flagging `recommend_local_ca = true` when appropriate).
3. `listener_readiness` — checks `:80` availability (`http-01`) and a `:443` listener with `global_certificates = true` (`tls-alpn-01` requires `:443`).
4. `dns_provider_credentials` — validates `dns_provider` / `dns_service_url` in memory when `dns_challenge = true` (never echoes tokens/secrets).
5. `dns_resolution` — checks public A/AAAA records and warns if your domain resolves to loopback or RFC1918 IPs under `http-01`/`tls-alpn-01`.

See [ACME Flow](./acme_chart.md) and [pingap-acme](../pingap-acme/README.md) for challenge details.

### 1.4 Enable `auto_ban`, Phone Alerts, and Scheduled Backups

Attach [`auto_ban`](../pingap-plugin/docs/auto_ban.md) to public locations to drop credential stuffers and path scanners automatically, send alerts to your phone or chat room, and enable encrypted daily backups pruned automatically:

```toml
[basic]
# Webhook destination & format:
# Supported types: "telegram", "bark", "ntfy", "wecom", "dingtalk",
#                  "feishu", "lark", "slack", "discord", "serverchan", "normal"
# Note: `$ENV:NAME` / `$FILE:/path` expands only when written as the entire string value:
# e.g. TG_WEBHOOK_URL="https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>"
webhook = "$ENV:TG_WEBHOOK_URL"
webhook_type = "telegram"
webhook_min_level = "warn"
webhook_notifications = [
    "abnormal_exit",
    "auto_ban",
    "auto_backup_fail",
    "backend_status",
    "lets_encrypt",
    "reload_config_fail",
    "restart_fail",
    "tls_validity",
]

# Scheduled local backup with retention pruning (Config -> Backup -> Scheduled Automatic Backups)
auto_backup_interval = "24h"
auto_backup_dir = "/opt/pingap/backups" # default: ~/.pingap/backups
auto_backup_max_count = 7                 # default: 7 retained files
auto_backup_passphrase = "$ENV:BACKUP_PASSPHRASE"

[plugins.autoBan]
category = "auto_ban"
ban_duration = "30m"
window = "1m"
max_errors = 20
error_statuses = "401,403,404"
block_paths = ["/.env", "/wp-admin", "/wp-login.php", "/phpmyadmin"]
block_path_threshold = 1
whitelist = ["127.0.0.1", "10.0.0.0/8"]
```

Channel tips (see [pingap-webhook](../pingap-webhook/README.md)):

- `telegram`: pass `?chat_id=<ID>` (and optional `&message_thread_id=<TID>`) on your Bot `/sendMessage` URL; Pingap extracts them into the JSON payload and strips the query string from the POST URL.
- `bark`: `webhook = "https://api.day.app/<DEVICE_KEY>"` with `webhook_type = "bark"`.
- `ntfy`: `webhook = "https://ntfy.sh/<PRIVATE_TOPIC>"` with `webhook_type = "ntfy"` (or self-hosted topic URL + `webhook_headers = ["Authorization: Bearer tk_..."]`).
- `wecom` / `dingtalk` / `feishu` (`lark`): point `webhook` to the bot URL (set `webhook_secret` for signed DingTalk / Feishu v2 bots).

Trigger an on-demand server backup anytime from **Config → Backup → Backup Now to Server** (`POST /api/backup/auto/run`), or inspect status and retained files via `GET /api/backup/auto`.

---

## 2. Homelab / NAS & Local Docker Containers

### 2.1 One-Click Container Discovery via Docker Socket

Mount the host Docker socket read-only when running Pingap in a container (or run Pingap directly on the Docker host):

```yaml
services:
  pingap:
    image: vicanso/pingap:full
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./pingap_data:/opt/pingap
      - /var/run/docker.sock:/var/run/docker.sock:ro
    environment:
      - PINGAP_CONF=/opt/pingap/conf
      - PINGAP_ADMIN_ADDR=0.0.0.0:3018
      - PINGAP_ADMIN_USER=admin
      - PINGAP_ADMIN_PASSWORD=<YourSecurePassword>
    command: ["pingap", "--autoreload"]
```

Then in Web Admin:

- Click **Sites → Discover Docker Containers** (`GET /api/docker/containers`) to view every running container's name, image, status, published/network ports, suggested upstream, and whether an existing upstream already matches (**Already Exposed**). Click **Expose** to pre-fill **Quick Site Wizard**.
- Inside **Quick Site Wizard** (`proxy` or `docker` scenario), expand **Pick Running Container** to fill fields inline.

### 2.2 Automated Zero-Config Routes via `pingap.*` Container Labels

If you prefer infrastructure-as-labels over manual clicks, enable Docker label discovery in `[basic]` (see [`pingap-discovery`](../pingap-discovery/README.md)):

```toml
[basic]
docker_labels_enabled = true
docker_labels_server = "http_edge"     # fallback HTTP server
docker_labels_tls_server = "https_edge" # fallback HTTPS server when pingap.tls = "acme" or "true"
```

Supported labels on application containers:

| Label | Example | Effect |
| --- | --- | --- |
| `pingap.enable` | `"true"` / `"1"` | Opts the container into dynamic route synthesis |
| `pingap.name` | `"grafana"` | Logical location & upstream base name (shared by replicas) |
| `pingap.host` | `"grafana.home.arpa"` | Comma-separated virtual hostnames |
| `pingap.path` | `"/api"` | Optional location path prefix |
| `pingap.port` | `"3000"` | Target container port when multiple ports exist |
| `pingap.tls` | `"acme"` / `"true"` / `"false"` | Routes to TLS server / requests ACME cert when `"acme"` |
| `pingap.plugins` | `"autoBan, securityHeaders"` | Comma-separated plugin names to attach |
| `pingap.server` | `"lan_https"` | Explicit target server name |
| `pingap.weight` | `"1024"` | Optional location priority weight |

### 2.3 Wildcard DNS-01 for Public Domains vs Local CA for `.home.arpa` / `.local`

- **Public domains behind CGNAT / NAS**: use DNS-01 wildcard ACME so port 80 does not need to be exposed publicly. Supported `dns_provider` values: `cf` (`cloudflare`), `ali` (`aliyun`), `tencent`, `huawei`, `webhook`, and `manual`:

```toml
[certificates.homelab_public]
domains = "*.home.example.com,home.example.com"
acme = "lets_encrypt"
dns_challenge = true
dns_provider = "cf"
dns_service_url = "https://api.cloudflare.com?token=$ENV:CF_TOKEN"
buffer_days = 30
```

- **LAN-only domains (`*.home.arpa`, `*.local`, `*.lan`, private IPs)**: set `local_ca = true` to auto-issue certificates signed by Pingap's built-in Root CA:

```toml
[certificates.homelab_lan]
domains = "*.home.arpa,nas.local"
local_ca = true
```

Export `rootCA.pem` from **Certificates → Download Root CA** (`GET /api/certificates/local-ca`) or `pingap --local-ca-export ./rootCA.pem` and trust it once per client device.

### 2.4 Public Status Page & Service Portal

Mark locations with `portal_*` metadata and expose a public [`status_page`](../pingap-plugin/docs/status_page.md) endpoint; the same metadata populates Web Admin's **Service Portal** cards:

```toml
[locations.grafana]
host = "grafana.home.arpa"
upstream = "grafana"
portal_show = true
portal_name = "Grafana"
portal_description = "Homelab metrics & alerts"
portal_icon = "activity"
portal_url = "https://grafana.home.arpa"

[plugins.statusPage]
category = "status_page"

[locations.status]
host = "status.home.arpa"
path = "/"
plugins = ["statusPage"]
```

No public IP at all? Pair Pingap with `cloudflared` or `frp` as shown in [Homelab Tunneling](./tunneling.md).

---

## 3. Smooth Migration from Nginx / Caddy

### 3.1 Import & Diff Preview

Pingap translates existing Nginx configs and Caddyfiles into Pingap TOML/HCL/KDL:

- **Web Admin**: Go to **Config → Import**, choose **Nginx** or **Caddy**, paste your configuration or click **Load File…** / **Load Folder…** (to resolve `include` / `import` across multiple files), and click **Preview Diff** to inspect conversion warnings and exact entity additions/changes before applying.
- **CLI**: pass either a single file or a directory (e.g., `/etc/nginx` or `/etc/nginx/conf.d`) to recursively expand `include` globs and preview conversion to stdout without touching running state (optionally combine with `--to-hcl` or `--to-kdl`):

```bash
pingap --from-nginx /etc/nginx > /opt/pingap/conf/app.toml
pingap --from-nginx /etc/nginx/conf.d/app.conf > /opt/pingap/conf/app.toml
pingap --from-caddy /etc/caddy/Caddyfile > /opt/pingap/conf/caddy.toml
pingap -c /opt/pingap/conf -t
```

The Nginx importer translates `http` and Layer-4 `stream` blocks (`upstream` algorithms/backup/circuit-breaker settings, `map $ssl_preread_server_name` SNI routing, `proxy_pass`/`grpc_pass`, TLS/mTLS, `proxy_protocol`, `set_real_ip_from`, `gzip`/`brotli`, `proxy_cache*`, `limit_req`/`limit_conn`/`limit_rate`, `allow`/`deny`, `auth_basic` with bcrypt/argon2 `.htpasswd`, `auth_request`, `mirror`, `sub_filter`, `root`/`alias` static sites, `return`/`rewrite`, and `stub_status`), while emitting actionable `# TODO:` guidance for non-translatable directives such as `fastcgi_pass`, dynamic `$var` targets, or Lua/njs scripts.

Use the **Simple / Pro** mode switch in Web Admin to keep day-to-day views focused on **Sites**, **Certificates**, and **Basic**, switching to **Pro** whenever you need **Streams**, **Storages**, or low-level **Servers** / **Locations** / **Upstreams** tuning.

### 3.2 `--autoreload` vs Restart-Required Settings

When running with `--autoreload`, Pingap watches etcd immediately and polls file storage every few seconds:

- **Hot-reloaded in place (zero connection drop)**: upstreams (`addrs`, weights, health/circuit parameters), locations, plugins, certificates (including disk PEM/CA/CRL changes), `access_log` sinks, `basic.name`, `basic.labels`, `basic.log_level`, `basic.trusted_proxies`, `basic.auto_backup_*`, and `basic.log_compress_*`.
- **Require restart (or Linux daemon `--autorestart` socket handoff)**: changing listener `addr`, `protocol`, `threads`, `reuse_port`, toggling `global_certificates`, adding/removing `[servers.*]` or `[streams.*]`, and `[basic]` runtime settings such as `threads`, `work_stealing`, `max_blocking_threads`, `upstream_keepalive_pool_size`, `log_buffered_size`, `grace_period`, and `graceful_shutdown_timeout`.

---

## 4. Running Behind Cloudflare CDN (Verified Client IP & Origin Hardening)

### 4.1 How Pingap Resolves Verified Client IPs

When `basic.trusted_proxies` is configured, Pingap inspects the direct TCP peer against `trusted_proxies`; if trusted, it walks `X-Forwarded-For` from **right to left** (picking the first hop outside `trusted_proxies`), falls back to `X-Real-IP`, and otherwise uses the direct TCP peer IP (`remote_addr`). (Without `trusted_proxies`, Pingap reads the leftmost `X-Forwarded-For` entry on forwarded headers.) Pingap does **not** automatically parse `CF-Connecting-IP` into `$client_ip`.

Because Cloudflare Edge automatically sets and appends to `X-Forwarded-For` on proxied origin requests, listing Cloudflare's published IPv4/IPv6 CIDR ranges in `basic.trusted_proxies` makes Pingap resolve the real visitor IP safely:

```toml
[basic]
# Cloudflare IPv4 + IPv6 ranges (check https://www.cloudflare.com/ips/ for current list)
trusted_proxies = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
]
```

With `basic.trusted_proxies` active:

- **Spoofing protection**: if a scanner connects directly to your VPS IP bypassing Cloudflare and sends a fake `X-Forwarded-For: 127.0.0.1`, Pingap sees the TCP peer is not in `trusted_proxies`, ignores the forged header, and resolves the scanner's real TCP peer IP!
- **All IP-aware consumers agree**: `$client_ip` request headers, `{client_ip}` access-log placeholders, [`auto_ban`](../pingap-plugin/docs/auto_ban.md), [`ip_restriction`](../pingap-plugin/docs/ip_restriction.md), [`geo_restriction`](../pingap-plugin/docs/geo_restriction.md), [`limit`](../pingap-plugin/docs/limit.md), [`token_quota`](../pingap-plugin/docs/token_quota.md), and Top-N Client IP analytics all evaluate the verified client IP.
- If an upstream application explicitly needs `CF-Connecting-IP`, ensure direct origin connections are blocked (below) and forward `"CF-Connecting-IP: $http_cf_connecting_ip"` via `proxy_set_headers`.

### 4.2 Origin Hardening (Prevent Direct-to-Origin Bypass)

1. **Firewall ports `80` / `443`** at the VPS/cloud firewall (or `[servers.*]` `allow_ips`) to Cloudflare's CIDR ranges (plus your admin IP/SSH).
2. **Enable Cloudflare Authenticated Origin Pulls (mTLS)**: upload Cloudflare's Origin Pull CA certificate and set `tls_client_ca` + `tls_client_auth = "require"` on your HTTPS listener (or per `[certificates.*]` on OpenSSL builds) alongside a Cloudflare Origin CA certificate so only Cloudflare Edge can complete a TLS handshake with your origin:

```toml
[servers.origin_https]
addr = "0.0.0.0:443"
global_certificates = true
enabled_h2 = true
tls_client_ca = "/opt/pingap/certs/cloudflare-origin-pull-ca.pem"
tls_client_auth = "require"
locations = ["app"]

[certificates.origin]
domains = "app.example.com"
tls_cert = "/opt/pingap/certs/origin-cert.pem"
tls_key = "/opt/pingap/certs/origin-key.pem"
```

---

## 5. Local `*.localhost` HTTPS Development

When testing secure cookies, `WebAuthn`, Service Workers, HTTP/2, or OAuth redirects locally, editing `/etc/hosts` and generating self-signed certificates is unnecessary:

1. Open **Sites → Quick Site** (or **Home → Quick Start**) and pick **Local Dev (`*.localhost`)** (`local_dev`).
2. Keep the defaults or pick a port chip:
   - **Domains**: `app.localhost` (`*.localhost` resolves to `127.0.0.1` automatically without touching `/etc/hosts`; `.local`, `.test`, and `.home.arpa` are also supported by `local_ca`).
   - **Upstream port chips**: `127.0.0.1:5173` (Vite), `127.0.0.1:3000` (Next/Node), `127.0.0.1:8080` (Go/Rust), `127.0.0.1:8000` (Python).
   - **Listen address**: `127.0.0.1:8443` (default, runs without root privileges) or `127.0.0.1:443`.
   - **TLS Mode**: `local_ca` (auto-signed by Pingap's local Root CA).
   - **Compression**: off by default so Vite/Next HMR WebSockets and SSE responses are never buffered; **Reverse Proxy Headers** remain on so WebSocket/HMR `Upgrade` headers pass cleanly.
3. Click **Create Site**. The confirmation screen displays the **Download & Trust Local Root CA** panel (`GET /api/certificates/local-ca` -> `rootCA.pem`), the local URL (`https://app.localhost:8443`), and copyable trust commands for macOS (`security add-trusted-cert`), Linux (`update-ca-certificates`), and Windows (`certutil -addstore`).

Once trusted once on your workstation, every new `*.localhost` project you add in Pingap gets browser-trusted HTTPS automatically.
