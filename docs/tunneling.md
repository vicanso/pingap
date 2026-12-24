# Exposing Homelab Pingap via Tunnels (No Public IP)

If your homelab or NAS sits behind CGNAT, a dynamic residential IP, or an ISP that blocks ports `80` and `443`, an outbound tunnel lets Pingap serve public domains without opening inbound ports on your router.

Pingap stays your local edge router and policy gateway behind the tunnel: it routes by hostname and path, enforces rate limits and IP/auth plugins, caches responses, and dispatches to local upstreams.

```mermaid
flowchart LR
    Visitor["Visitor (HTTPS)"] --> Edge["Cloudflare Edge or VPS frps"]
    Edge -->|Outbound Encrypted Tunnel| Agent["cloudflared or frpc (Homelab / NAS)"]
    Agent -->|HTTP / HTTPS / PROXY v2| Pingap["Pingap Proxy"]
    Pingap --> Apps["Homelab Services"]
    Operator["Admin (LAN / SSH / Access)"] -.->|Restricted| Admin["Pingap Admin UI (:3018)"]
```

Choose the right tool for your setup:

| Option | Public edge | TLS ownership | Real visitor IP transport | Best for |
| --- | --- | --- | --- | --- |
| **Cloudflare Tunnel (`cloudflared`)** | Cloudflare Edge | Cloudflare terminates public TLS (optional TLS to origin) | `X-Forwarded-For` + `CF-Connecting-IP` | Zero-config DNS, DDoS protection, Cloudflare Access |
| **`frp` (`frps` + `frpc`)** | Your own VPS | Pingap (`type = "tcp"`) or `frps` (`type = "http"`) | PROXY protocol v1/v2 (`tcp`) or `X-Forwarded-For` (`http`) | Full control of TLS certs, mTLS, JA4, gRPC/TCP streams |

---

## Method 1: Cloudflare Tunnel (`cloudflared`)

`cloudflared` maintains an outbound-only connection from your homelab host or NAS to Cloudflare's edge and forwards incoming requests to a local Pingap listener.

### HTTP vs TLS origin handoff

Because the Argo Tunnel between Cloudflare Edge and `cloudflared` is already encrypted, choose how the final hop between `cloudflared` and Pingap runs:

1. **Local HTTP handoff (`http://127.0.0.1:6188` or `http://pingap:6188`) — simplest on one host or Docker network.**
   - Cloudflare Edge terminates public HTTPS; `cloudflared` sends plain HTTP over loopback or an isolated Docker bridge network to Pingap.
   - Pingap needs no port `80`/`443` binding and no origin certificate on that tunnel listener.
   - Always configure `basic.trusted_proxies` and forward `$forwarded_proto` / `$forwarded_port` so backend apps know the visitor connected over HTTPS and do not enter `http -> https` redirect loops.

2. **HTTPS origin handoff (`https://127.0.0.1:6443`) — when the hop crosses a LAN or you want end-to-end TLS.**
   - Enable `global_certificates = true` on Pingap's tunnel listener and configure a Cloudflare Origin CA certificate (or internal CA cert) in `[certificates.*]`.
   - Set `originRequest.originServerName` (and `caPool` if using a private CA) in `cloudflared` rather than leaving `noTLSVerify: true` enabled in production.
   - Set Cloudflare SSL/TLS encryption mode to **Full (strict)** when presenting a trusted or Origin CA certificate on the origin.

### Preserving real visitor IPs (`$client_ip` and `CF-Connecting-IP`)

When `cloudflared` forwards a request, Pingap sees the TCP connection coming from `127.0.0.1` (same host) or the `cloudflared` container IP.

Pingap resolves `$client_ip` in [`basic.trusted_proxies`](../pingap-proxy/README.md#behind-a-load-balancer) by checking whether the **direct TCP peer** is listed in `trusted_proxies`, then reading `X-Forwarded-For` from **right to left** (skipping trusted hops) or falling back to `X-Real-IP`. See [`ip_restriction`](../pingap-plugin/docs/ip_restriction.md#client-ip-resolution) and [`limit`](../pingap-plugin/docs/limit.md).

Two ways to propagate the real visitor IP to your upstreams:

- **Standard `$client_ip` (recommended):** Add `cloudflared`'s IP (for example `127.0.0.1` / `::1`, or the specific Docker container IP) to `basic.trusted_proxies` so Pingap logs `{client_ip}`, [`ip_restriction`](../pingap-plugin/docs/ip_restriction.md), and [`limit`](../pingap-plugin/docs/limit.md) all evaluate the visitor IP instead of `127.0.0.1`.
- **Using `CF-Connecting-IP` explicitly:** Cloudflare always sets the `CF-Connecting-IP` header to the connecting client IP at its edge. Because Pingap exposes request headers as `$http_<name>` in [`request_headers`](../pingap-plugin/docs/request_headers.md) and `proxy_set_headers`, you can pass `"X-Real-IP: $http_cf_connecting_ip"` to upstreams — **provided the Pingap tunnel listener only accepts connections from `cloudflared`** (bound to `127.0.0.1:6188` or guarded with `allow_ips`). Never trust `CF-Connecting-IP` on an unrestricted listener where a direct client could spoof the header.

### Example `cloudflared` + Pingap configuration

`cloudflared` (`config.yml`):

```yaml
tunnel: <YOUR-TUNNEL-UUID>
credentials-file: /etc/cloudflared/<YOUR-TUNNEL-UUID>.json

ingress:
  # Public homelab services routed to Pingap's isolated HTTP tunnel listener
  - hostname: app.example.com
    service: http://127.0.0.1:6188
    # For HTTPS origin handoff instead:
    # service: https://127.0.0.1:6443
    # originRequest:
    #   originServerName: app.example.com
  - hostname: files.example.com
    service: http://127.0.0.1:6188
  # IMPORTANT: Do NOT route Admin UI here without Cloudflare Access (see Admin UI section below)
  - service: http_status:404
```

Pingap (`/etc/pingap/conf/tunnel.toml` or `/opt/pingap/conf/tunnel.toml`):

```toml
[basic]
# Trust only the local cloudflared process / container IP (never broad untrusted subnets)
trusted_proxies = ["127.0.0.1", "::1"]

[upstreams.homelab_app]
addrs = ["127.0.0.1:8080"]

[upstreams.homelab_files]
addrs = ["127.0.0.1:8090"]

[locations.app]
host = "app.example.com"
path = "/"
upstream = "homelab_app"
enable_reverse_proxy_headers = true
proxy_set_headers = [
    "X-Real-IP: $client_ip",
    "X-Forwarded-Proto: $forwarded_proto",
    "X-Forwarded-Port: $forwarded_port",
    # Optional: pass Cloudflare's dedicated edge header when listener is isolated to cloudflared
    "CF-Connecting-IP: $http_cf_connecting_ip",
]

[locations.files]
host = "files.example.com"
path = "/"
upstream = "homelab_files"
enable_reverse_proxy_headers = true
proxy_set_headers = [
    "X-Real-IP: $client_ip",
    "X-Forwarded-Proto: $forwarded_proto",
    "X-Forwarded-Port: $forwarded_port",
]

[servers.tunnel_http]
# Bind to loopback (or use allow_ips in Docker bridge setups) so direct callers cannot bypass cloudflared
addr = "127.0.0.1:6188"
access_log = "combined"
locations = ["app", "files"]
```

> **Docker / NAS tip:** When `cloudflared` and Pingap run in separate Docker containers on the same custom bridge network, use `service: http://pingap:6188` in `cloudflared`, bind Pingap to `0.0.0.0:6188` (without publishing `6188` to the host), and restrict `allow_ips` and `basic.trusted_proxies` to the `cloudflared` container's static Docker IP.

---

## Method 2: `frp` (`frps` + `frpc`)

If you have a small cloud VPS with a public IP, `frp` forwards traffic over a persistent encrypted tunnel from `frps` (on the VPS) to `frpc` (in your homelab) and then into Pingap.

### HTTP vs TLS origin handoff

1. **`frp` `type = "tcp"` (TLS passthrough — recommended when Pingap owns TLS):**
   - `frps` forwards port `443` (and optionally `80`) at Layer 4 straight to `frpc` -> Pingap's TLS listener (`global_certificates = true`).
   - Pingap terminates TLS locally: your private keys never leave your homelab, and you keep full support for HTTP/2, mTLS (`tls_client_ca`), `strict_sni`, JA4 fingerprinting (`ja4 = true`), and automatic ACME certificates (prefer **DNS-01** via `dns_challenge = true` when port `80` is not forwarded).
2. **`frp` `type = "http"` / `"https"` (L7 proxy on `frps`):**
   - `frps` handles domain matching or TLS on the VPS and sends plain HTTP to `frpc` -> Pingap (`127.0.0.1:6188`).
   - Simpler if `frps` already shares port `80`/`443` with other VPS apps, but Pingap cannot see client TLS handshakes (no mTLS/JA4/ACME HTTP-01) and relies on HTTP `X-Forwarded-For` from `frps`.

### Preserving real visitor IPs with PROXY protocol

In `type = "tcp"` mode, TCP forwarding normally masks the visitor IP behind `frpc`'s local address (`127.0.0.1`). Enable **PROXY protocol** between `frpc` and Pingap so Pingap recovers the original source IP before TLS handshakes and HTTP parsing:

- On `frpc`: set `transport.proxyProtocolVersion = "v2"` (or `"v1"`).
- On Pingap:
  1. List `frpc`'s source IP in `[basic].trusted_proxies` (configuration validation refuses `proxy_protocol = true` without `trusted_proxies`).
  2. Set `proxy_protocol = true` on the `[servers.<name>]` listener (or `[streams.<name>]` for L4 TCP/SNI passthrough).
  3. If Pingap itself forwards traffic to a downstream backend or proxy that also expects PROXY protocol (for example nginx `listen ... proxy_protocol;` or another Pingap instance), set `send_proxy_protocol = "v2"` (or `"v1"`) on `[upstreams.<name>]` or `[streams.<name>]`. See [PROXY protocol](../pingap-proxy/README.md#proxy-protocol) and [pingap-upstream](../pingap-upstream/README.md).

Once `proxy_protocol = true` is active, `$remote_addr`, `$client_ip`, `{remote}` in access logs, [`ip_restriction`](../pingap-plugin/docs/ip_restriction.md), [`limit`](../pingap-plugin/docs/limit.md), and server `allow_ips` / `deny_ips` all use the real visitor IP automatically.

### Example `frp` + Pingap configuration (TCP + PROXY protocol v2)

On VPS (`frps.toml`):

```toml
bindPort = 7000
auth.method = "token"
auth.token = "replace-with-strong-shared-secret"
```

On homelab (`frpc.toml`):

```toml
serverAddr = "203.0.113.10"
serverPort = 7000
auth.method = "token"
auth.token = "replace-with-strong-shared-secret"

[[proxies]]
name = "pingap-https"
type = "tcp"
localIP = "127.0.0.1"
localPort = 8443
remotePort = 443
transport.proxyProtocolVersion = "v2"
```

On homelab Pingap (`/etc/pingap/conf/frp.toml`):

```toml
[basic]
# Must include frpc's local IP; Pingap rejects proxy_protocol = true without trusted_proxies
trusted_proxies = ["127.0.0.1", "::1"]

[certificates.app_tls]
domains = "app.example.com"
acme = "lets_encrypt"
dns_challenge = true
dns_provider = "cf"
dns_service_url = "https://api.cloudflare.com?token=$ENV:CF_TOKEN"

[upstreams.homelab_app]
addrs = ["127.0.0.1:8080"]
# Optional: only enable if the downstream backend/proxy also reads PROXY protocol
# send_proxy_protocol = "v2"

[locations.app]
host = "app.example.com"
path = "/"
upstream = "homelab_app"
enable_reverse_proxy_headers = true

[servers.frp_tls]
addr = "127.0.0.1:8443"
global_certificates = true
enabled_h2 = true
proxy_protocol = true
access_log = "combined"
locations = ["app"]
```

If you use `frp` `type = "http"` instead of `type = "tcp"`, omit `proxy_protocol = true` on the Pingap server, forward to a plain HTTP listener (`127.0.0.1:6188`), keep `trusted_proxies = ["127.0.0.1"]`, and set `X-Real-IP: $client_ip` and `X-Forwarded-Proto: $forwarded_proto` on the location.

---

## Securing the Admin UI (`--admin` / `PINGAP_ADMIN_*`)

Pingap's Admin UI can inspect and overwrite your entire configuration—including TLS private keys, API secrets, and upstream endpoints. Treating it like a regular proxied app behind a public tunnel is dangerous.

### Why non-loopback HTTP Admin UI is especially risky

As documented in [the `admin` plugin guide](../pingap-plugin/docs/admin.md#without-credentials):

1. **Unauthenticated warning & missing non-loopback Host guard:**
   If you start `--admin` without credentials (`authorizations`, `readonly_authorizations`, `tokens`, or `readonly_tokens`), Pingap logs a startup warning:
   > `the admin has no credentials: whoever reaches this address can read and replace the configuration, private keys included.`
   Pingap's built-in DNS-rebinding (`Host`) and cross-site guards for credential-less admins only inspect connections arriving on a **loopback** interface (`127.0.0.1` or `::1`). When Admin UI binds to a non-loopback address (`0.0.0.0:3018`, a LAN IP, or inside a Docker container even if published to host `127.0.0.1`), that loopback Host check does **not** apply. Even worse, if `cloudflared` or `frpc` forwards public internet traffic to `127.0.0.1:3018`, Pingap sees a local connection—exposing an unauthenticated Admin UI directly to the internet.
2. **Bearer tokens over plaintext HTTP:**
   The Admin API authenticates requests with a timestamped SHA-256 token (`Authorization: <token>:<unix-seconds>`). It is a bearer credential—never send it over unencrypted HTTP across untrusted networks.

### Recommended Admin deployment patterns

1. **Keep Admin UI off public tunnels completely (recommended):**
   - Bind Admin UI to loopback on the host (`--admin=user:StrongPassword@127.0.0.1:3018`) or LAN-only in NAS/Docker setups (`PINGAP_ADMIN_ADDR=0.0.0.0:3018` with `PINGAP_ADMIN_USER` and a strong `PINGAP_ADMIN_PASSWORD` + firewall rule restricting `3018` to your LAN).
   - Do **not** add a `cloudflared` ingress entry or `frpc` proxy pointing to port `3018`.
   - Manage remotely over an SSH tunnel (`ssh -L 3018:127.0.0.1:3018 user@homelab`), WireGuard, or Tailscale.

2. **If you must reach Admin UI through Cloudflare Tunnel:**
   - Put the admin hostname (for example `pingap-admin.example.com`) behind **Cloudflare Access** (Zero Trust IdP / email / mTLS policy) so unauthenticated visitors are blocked at Cloudflare's edge before reaching your tunnel.
   - Keep Pingap's own credentials enabled (`PINGAP_ADMIN_USER` + `PINGAP_ADMIN_PASSWORD` or `[plugins.admin]` `authorizations`) for defense in depth.
   - Optionally mount `[plugins.admin]` on a dedicated location protected with [`ip_restriction`](../pingap-plugin/docs/ip_restriction.md) (allow-listing only your tunnel/LAN IPs) rather than exposing a separate unguarded port, and never match the admin location under a wildcard public ingress rule.

---

## Verification checklist

1. **Validate configuration strictly before starting tunnels:**

   ```bash
   pingap -c /etc/pingap/conf -t --strict
   ```

2. **Confirm real client IP propagation:**
   Check Pingap's access logs (`{client_ip}` and `{remote}`) or test an echo upstream to verify your visitor IP appears instead of `127.0.0.1` or the tunnel container's bridge IP.

3. **Confirm Admin UI isolation:**
   Verify from an outside network (such as mobile data) that your public domains do not serve `/api/basic` or the Admin login screen unless explicitly protected by Cloudflare Access or VPN.

4. **Check platform deployment guides:**
   - [NAS deployment (Synology DSM & Unraid)](https://github.com/vicanso/pingap/tree/main/packaging/nas)
   - [macOS LaunchDaemon](https://github.com/vicanso/pingap/tree/main/packaging/macos)
   - [Configuration reference](../pingap-config/README.md) · [Examples](../examples/README.md)
