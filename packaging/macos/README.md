# macOS LaunchDaemon Setup

This directory provides the reference `launchd` daemon definition ([`io.pingap.daemon.plist`](./io.pingap.daemon.plist)) for running Pingap on macOS.

Under `launchd`, Pingap runs in the foreground without `-d` / `--daemon` and uses `--autoreload` so configuration changes apply without a restart (zero-downtime `--autorestart` socket handover is Linux-only).

## Quick install via `install.sh`

```bash
curl -sSL https://raw.githubusercontent.com/vicanso/pingap/main/install.sh | PINGAP_SERVICE=1 sh
# Or install the -full variant (metrics, OpenTelemetry, image optimization):
curl -sSL https://raw.githubusercontent.com/vicanso/pingap/main/install.sh | PINGAP_FULL=1 PINGAP_SERVICE=1 sh
```

When `PINGAP_SERVICE=1` is set on macOS, `install.sh`:

1. Installs `pingap` to `/usr/local/bin/pingap`.
2. Installs `/Library/LaunchDaemons/io.pingap.daemon.plist` (`root:wheel`, `0644`).
3. Creates `/usr/local/etc/pingap/conf/basic.toml` (only if `/usr/local/etc/pingap/conf` is empty) and `/var/log/pingap`.
4. Leaves the daemon **unloaded** so you can add servers before starting it.

## Manual setup

1. Install the `pingap` binary to `/usr/local/bin/pingap`.
2. Create the configuration and log directories:

   ```bash
   sudo mkdir -p /usr/local/etc/pingap/conf /var/log/pingap
   ```

3. Add your configuration under `/usr/local/etc/pingap/conf/` (for example `pingap --template` or `conf/basic.toml` plus a `[servers.*]` section), then validate it:

   ```bash
   /usr/local/bin/pingap -c /usr/local/etc/pingap/conf -t --strict
   ```

   > **Tip:** If you want to enable the embedded Web Admin UI, either add `--admin=pingap:YourStrongPassword@127.0.0.1:3018` to `ProgramArguments` or set `PINGAP_ADMIN_ADDR`, `PINGAP_ADMIN_USER`, and `PINGAP_ADMIN_PASSWORD` in an `EnvironmentVariables` dictionary inside the plist. Never bind the Admin UI to `0.0.0.0` without credentials.

4. Install and verify the plist:

   ```bash
   sudo cp packaging/macos/io.pingap.daemon.plist /Library/LaunchDaemons/io.pingap.daemon.plist
   sudo chown root:wheel /Library/LaunchDaemons/io.pingap.daemon.plist
   sudo chmod 644 /Library/LaunchDaemons/io.pingap.daemon.plist
   plutil -lint /Library/LaunchDaemons/io.pingap.daemon.plist
   ```

5. Bootstrap and enable the daemon:

   ```bash
   sudo launchctl bootstrap system /Library/LaunchDaemons/io.pingap.daemon.plist
   sudo launchctl enable system/io.pingap.daemon
   ```

6. Check status and logs:

   ```bash
   sudo launchctl print system/io.pingap.daemon
   tail -f /var/log/pingap/pingap.log /var/log/pingap/pingap.err.log
   ```

## Upgrade

1. Re-run `install.sh` (with `PINGAP_SERVICE=1` if you also want to refresh the plist) or replace `/usr/local/bin/pingap` with the new release binary.
2. Validate existing configuration against the new binary:

   ```bash
   /usr/local/bin/pingap -c /usr/local/etc/pingap/conf -t
   ```

3. Restart the running LaunchDaemon:

   ```bash
   sudo launchctl kickstart -k system/io.pingap.daemon
   ```

## Uninstall

```bash
sudo launchctl bootout system /Library/LaunchDaemons/io.pingap.daemon.plist
sudo rm -f /Library/LaunchDaemons/io.pingap.daemon.plist /usr/local/bin/pingap
# Optional: remove configs and logs
# sudo rm -rf /usr/local/etc/pingap /var/log/pingap
```
