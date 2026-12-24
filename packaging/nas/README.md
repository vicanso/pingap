# NAS Deployment (Synology DSM & Unraid)

This directory contains ready-to-use container definitions for running Pingap on NAS platforms with persistent storage, hot config reload (`--autoreload`), and authenticated Admin UI access:

- [`synology-docker-compose.yml`](./synology-docker-compose.yml) — Synology DSM Container Manager project template
- [`unraid-pingap.xml`](./unraid-pingap.xml) — Unraid Docker / Community Applications XML template

> **Security note on Admin UI in containers:** Inside a Docker container, `PINGAP_ADMIN_ADDR=0.0.0.0:3018` listens on a non-loopback interface (and even publishing `127.0.0.1:3018:3018` delivers traffic on the container's bridge address rather than loopback). **Always set both `PINGAP_ADMIN_USER` and a strong `PINGAP_ADMIN_PASSWORD`**, and restrict port `3018` to your trusted LAN, VPN, or SSH tunnel. Never expose an unauthenticated or plaintext HTTP Admin UI to the public internet.

## Synology DSM (Container Manager)

### 1. Prepare persistent directories

In DSM **File Station** (or via SSH), create the Pingap folder under `/volume1/docker`:

```bash
mkdir -p /volume1/docker/pingap/conf
```

### 2. Edit and import the Compose project

1. Copy [`synology-docker-compose.yml`](./synology-docker-compose.yml) and replace `PINGAP_ADMIN_PASSWORD` (`change-me-strong-password`) with a strong password.
2. Open **Container Manager** → **Project** → **Create**.
3. Name the project `pingap`, set the path to `/volume1/docker/pingap`, and paste or upload `synology-docker-compose.yml`.
4. Start the project and verify the container status turns healthy (the Admin UI will be reachable at `http://<nas-ip>:3018`).

### 3. Handling Synology's ports 80 and 443

Synology DSM binds host ports `80` and `443` by default for its own WebUI / built-in reverse proxy. The template maps `8080:80` and `8443:443` so the container starts without conflicts. Choose one of these options to handle web traffic:

- **No public ports (recommended for homelabs):** Run `cloudflared` or `frpc` alongside Pingap and route tunnel traffic directly to Pingap without opening WAN ports. See the [Tunneling Guide](../../docs/tunneling.md).
- **Router port forwarding:** Forward external `80`/`443` on your router to your NAS's `8080`/`8443`.
- **Dedicated LAN IP (`macvlan`):** Attach the Pingap container to a `macvlan` Docker network on your LAN so Pingap can bind `80` and `443` directly on its own IP.

### 4. Optional: automatic Docker label discovery

If you want Pingap to synthesize routes automatically from other containers' `pingap.*` labels, mount `/var/run/docker.sock:/var/run/docker.sock:ro` and enable `docker_labels_enabled = true` in `[basic]` (read-only socket access still grants container metadata inspection, so only enable when needed).

---

## Unraid

### 1. Import the template

1. Copy [`unraid-pingap.xml`](./unraid-pingap.xml) to `/boot/config/plugins/dockerMan/templates-user/my-pingap.xml` on your Unraid flash drive, **or** open **Docker** → **Add Container** and create a container using the fields from the template.
2. Set **`PINGAP_ADMIN_PASSWORD`** to a strong password before clicking **Apply**.
3. By default, persistent files are stored in `/mnt/user/appdata/pingap` (mounted to `/opt/pingap`), with configuration files in `/mnt/user/appdata/pingap/conf`.

### 2. Unraid WebGUI port conflict (80 / 443)

Unraid's WebGUI binds host ports `80` and `443` on `bridge` mode by default. The template defaults to host ports `8080` (`-> 80`) and `8443` (`-> 443`) to prevent port-binding errors:

- Keep `8080`/`8443` when pairing Pingap with Cloudflare Tunnel or `frp` (no WAN port forwarding required).
- Or switch the container **Network Type** to **`Custom : br0`** and assign Pingap a dedicated LAN IP so it can serve directly on `80` and `443`.

### 3. Verify and configure

1. Open the Web Admin UI at `http://<unraid-ip>:3018` and sign in with `PINGAP_ADMIN_USER` and `PINGAP_ADMIN_PASSWORD`.
2. Add your upstreams, locations, and servers via the UI (or drop `.toml` files directly into `/mnt/user/appdata/pingap/conf`; `--autoreload` picks them up automatically within seconds).
3. See the [Tunneling Guide](../../docs/tunneling.md) to expose homelab services safely over Cloudflare Tunnel or `frp` without a public IP.
