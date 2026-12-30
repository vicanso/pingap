# AGENTS.md

This file provides guidance to coding agents when working with code in this repository.

## Project Memory (`~/.gemini/projects/pingap/memory/`)

- `MEMORY.md` — index of historical decisions, local environment facts, and verification recipes:
  - `no-commit-draft-messages-only.md` — the user commits, stages, pushes, and posts to GitHub themselves; draft commit messages only when asked
  - `pingap-local-environment.md` — cargo target dir (`/Users/tree/cargo-target`), etcd on 2379, no docker, Go-built Pebble / TLS etcd for e2e, zsh and e2e script pitfalls
  - `pingap-review-triage.md` — keep real bugs apart from design trade-offs; cache does not judge by request `Cookie`; group findings as bug/高/中/低
  - `pingap-nginx-parity-defaults.md` — defaults and variables modelled on nginx are deliberate; add an opt-in and ask rather than changing them
  - `pingap-local-gates-scope.md` — run fast, change-specific checks locally; leave the full matrix to CI and read its result after push
  - `pingora-brotli-workaround.md` — #256 `BrotliTail` in `pingap-core`; remove when pingora finishes `br` streams (tripwire test)
  - `pingora-tokio-cap.md` — historical: tokio was pinned `<1.54` until pingora 0.9.1 (pingora#1059). The pin is gone.

## Project

Pingap is a Cloudflare-Pingora-based reverse proxy. The binary lives in `src/`; all reusable logic is split across `pingap-*` workspace crates. MSRV is `1.96.0` (Rust edition 2024). Pingora is `0.9.1` from crates.io; only the `lb`/`cache` features are enabled there, and the TLS backend feature (pingora's `openssl` or `rustls`) is added by pingap's own top-level `openssl` / `tls-rustls` features. The three `pingora*` entries in `[workspace.dependencies]` must always name the same version, or cargo resolves two copies of `pingora-core`.

**Build the pingora `Server` with `Server::new_with_opt_and_conf`, never `Server::new` followed by assigning `my_server.configuration`.** Since 0.8.1 the constructor snapshots the configuration into a private `Bootstrap`, and that snapshot — not `Server::configuration` — is what the receiving half of a hot upgrade reads `upgrade_sock` from. A later assignment silently leaves the two halves on different sockets.

### Workarounds waiting on pingora

Each one is code or a pin that goes once pingora fixes the bug. A workaround in code has a tripwire test that fails on the first pingora that does: when it fails, take the workaround out rather than adjusting the test. A pin cannot have one, so look at its issue whenever pingora is upgraded.

- **brotli streams are never finished** (pingora 0.9.1; cloudflare/pingora#1013, fix in #1021; pingap#256). `Compressor::encode` ends with a flush and never a finish, so every `br` body lacks its last meta-block: browsers take it, a strict decoder (`brotli -t`, Node's `fetch`) does not. `pingap-core/src/compression.rs` wraps pingora's `ResponseCompressionCtx` in a module of its own (`ResponseCompression` / `ResponseCompressionBuilder`, a wrapper rather than a second module because the outputs of `response_done_filter` are not chained) and appends one byte through `BrotliTail`; the plugin's upstream mode puts the same `BrotliTail` behind its own encoder. It is on only while `brotli_needs_tail()` finds pingora's encoder leaving the stream unfinished, so a fixed pingora turns it off by itself before anyone removes it. Tripwire: `test_pingora_still_leaves_brotli_unfinished`. To remove:
  - delete `pingap-core/src/compression.rs` and its `mod`/`pub use` in `pingap-core/src/lib.rs`;
  - in `pingap-proxy/src/server.rs`, import `ResponseCompression` and `ResponseCompressionBuilder` from `pingora::modules::http::compression` again, in place of the `pingap_core` import and the comment above it;
  - in `pingap-plugin/src/compression.rs`, import `ResponseCompression` from there again (with the builder in the tests), and drop `tail` from its `Compressor`;
  - drop `brotli` from `[workspace.dependencies]`, from `pingap-core`'s dependencies and from `pingap-plugin`'s dev-dependencies. That takes `test_upstream_mode_brotli_is_a_whole_stream` with it, or that test keeps a decoder of its own;
  - take out the sentence on it in the downstream mode of `pingap-plugin/docs/compression.md` / `docs/zh/plugins/compression.md`, and the `compression` entry of the modules in `pingap-core/README.md` / `docs/zh/crates/core.md`;
  - in the section of that release in `docs/upgrading.md` / `docs/zh/guide/upgrading.md`, tell crate users that the module is pingora's `ResponseCompression` again;
  - remove this item.

  Keep `is_empty_body` in the plugin, `test_downstream_compression_module_is_the_plugins` in pingap-proxy and the `compression` case of the e2e script: none of them depends on the workaround.

- **pingora H1 client panics on non-UTF-8 response headers at `log::Level::Trace`** (pingora 0.9.1 `protocols/http/v1/client.rs:818`). `HttpSession::read_response_task` executes `log::trace!("Raw Response header: {:?}", str::from_utf8(self.get_headers_raw()).unwrap())`. Because `log` macros check `log::max_level()` and eagerly evaluate `format_args!` before dispatching to `LogTracer::enabled`, keeping `log::max_level()` at `Trace` crashes Pingap on any H1 upstream response carrying non-UTF-8 bytes (e.g., `Vary: *, \xff`) regardless of `log_level`. `pingap-logger/src/writer.rs` synchronizes `log::max_level` with `EnvFilter`'s maximum level on init and runtime reload (`reload_log_filter`) and caps it at `Debug` (`log_max_level_for_filter`). Tripwire: `test_pingora_h1_client_still_panics_on_non_utf8_header_at_log_trace` in `pingap-logger/src/writer.rs`. To remove:
  - map `Some(LevelFilter::TRACE)` back to `tracing_log::log::LevelFilter::Trace` in `log_max_level_for_filter`, drop the `Debug` clamp in `init_log_tracer`, and keep `sync_log_max_level` / `reload_log_filter` syncing exact levels;
  - remove the `Debug` cap sentence from `pingap-logger/README.md`, `docs/zh/crates/logger.md`, and `pingap-logger/src/writer.rs`;
  - keep `test_log_max_level_sync_reload_and_non_utf8_h1_header_safety` (updating `"trace"` / `"info,pingap=trace"` expectations to `Trace`), delete `test_pingora_h1_client_still_panics_on_non_utf8_header_at_log_trace`, and remove this item.

### Versioning

The binary and every crate share one version, declared once in `[workspace.package]`; members inherit it with `version.workspace = true`. External crates and internal `pingap-*` siblings both live in `[workspace.dependencies]`; every `pingap-*` member depends on them with `{ workspace = true }` (including `dev-dependencies` and `target.'cfg(...)'.dependencies`).

**Bumping the version means editing two places in the root `Cargo.toml`**: `workspace.package.version`, and the `version = "..."` on each `pingap-*` entry in `[workspace.dependencies]` — cargo has no way to inherit the package version into a dependency requirement.

**Publishing to crates.io must go through `./publish.sh` (or `make publish`)**, never `cargo publish -p pingap` alone. The root package depends on `pingap-acme = "^<version>"` (and the other members); cargo rewrites path deps to version deps at publish time, so the matching `pingap-*` versions have to already be on crates.io. `publish.sh` publishes members in dependency order, waits until each version is fetchable, then publishes the root package. Use `./publish.sh --dry-run` to rehearse, `--members` / `--root` to publish only one half. Already-published crate/version pairs are skipped (safe to re-run after a partial failure).

The root package's `[package].include` force-packs `dist/**` (gitignored admin UI assets from `make build-web`) so `rust-embed` can compile when cargo verifies the tarball. `make publish` runs `build-web` first; if you publish the root by hand, run `make build-web` yourself or verification fails with `folder '.../dist/' does not exist`.

## Common commands

```bash
# Bacon-driven dev loop (uses --autoreload + admin UI on :3018)
make dev                 # bacon run -- --features=full -- -c=... --admin=...

# Lint (CI gate — runs typos + clippy --features=full --all-targets -- -D warnings)
make lint

# Format
make fmt

# Full test suite (requires the `full` feature set)
make test                # cargo test --workspace --features=full, then pingap-plugin with --features=geo
make test-rustls         # same suite built with the rustls TLS backend (also: make lint-rustls)

# One package / one test (use cargo directly, not make)
cargo test -p pingap-proxy
cargo test -p pingap-core util::tests::test_now_ms -- --nocapture

# Benchmarks (criterion)
make bench               # workspace-wide
make bench-all           # explicit list (pingap-core, pingap-logger, pingap-location)

# Release builds — see Makefile for the matrix
make release             # default features
make release-full        # tracing + imageoptim
make release-perf        # release-perf profile, includes pyroscope agent

# End-to-end checks of a built binary (scripts/e2e/run.sh, see "CI gates")
make e2e BIN=path/to/pingap     # default: target/release/pingap

# Web admin assets (rust-embed'd into the binary at build time)
make build-web           # cd web && npm install && npm run build, then cp dist ../

# Pre-commit hook (runs `make lint`)
make hooks               # cp hooks/* .git/hooks/
```

Bacon shortcuts: `bacon` (check), `bacon clippy-all`, `bacon test`, `bacon test -- some::path`, `bacon nextest`, `bacon doc-open`.

## Architecture

The dependency layering (see `docs/modules.md` for the full mermaid graph) is roughly:

```
util -> core -> {discovery, config, logger, location, cache, certificate, upstream, plugin, health}
                        |
                        v
              acme, performance, otel, sentry, pyroscope, imageoptim, webhook
                        |
                        v
                     proxy <- top binary (`src/main.rs`)
```

- `pingap-core` — `HttpResponse`, `Ctx`, plugin traits, clock helpers (`now_sec`/`now_ms`), `BackgroundTaskService`. Every other crate depends on it.
- `pingap-core::identity` — who the process is: `basic.name` and `basic.labels`, set once in `main.rs` (`set_identity`) and read by what says where it is from: the webhook (`name`, `labels`, `version` in every format), the access log (`{$name}`, `{$label:<key>}`), the tracer's resource attributes. Not by the metrics: a label there changes what a series is. A label's value is the one place a `$ENV:NAME` reference is a part of a string (`resolve_label_values` in `pingap-config/src/reference.rs`).
- `pingap-config` — `PingapConfig` model plus storage backends (`file_storage.rs`, `etcd_storage.rs`) chosen at runtime by URL prefix (`file://`, `etcd://`). Supports TOML, HCL (`hcl.rs`), and KDL (`kdl.rs`) input formats.
- `pingap-proxy` — implements pingora's `ProxyHttp`. The request lifecycle in `pingap-proxy/src/server.rs` calls (in order) `early_request_filter` -> `request_filter` -> `proxy_upstream_filter` -> `upstream_request_filter` -> `upstream_response_filter` -> `logging`. Each step matches the `PluginStep` enum in `pingap-core/src/plugin.rs` (`EarlyRequest`, `Request`, `ProxyUpstream`, `UpstreamResponse`, `Response`); a plugin runs at most one step per request.
- `pingap-plugin` — built-in plugins. Add new ones by implementing the `Plugin` trait from `pingap-core`, giving the module its `register` with `register_plugin!` and calling that from `register_builtin_plugins` in `pingap-plugin/src/lib.rs` (a module left out is dead code, which `make lint` refuses). The factory is filled with them the first time `get_plugin_factory()` is called, so there is no order to keep. The binary's own plugins (`admin`, `health`, `stats`) and `image_optim` are added in `plugin_factory()` (`src/plugin/mod.rs`), once, before it hands the factory out: the binary uses the factory through that function only, never `get_plugin_factory()` directly, or a plugin of its own could be missing at that point. Nothing runs before `main` (no `ctor`).
- `pingap-upstream` — pingora `Backends` + load-balancing wiring; gets its backend set from `pingap-discovery` (static / DNS / Docker labels / transparent) and `pingap-health` for active checks.
- `src/main.rs` — argument parsing, config bootstrap, daemonization, server assembly. The `src/process/` and `src/plugin/` modules handle hot reload + the admin plugin.
- `build.rs` — uses `vergen = "10.0.3"` + `vergen-git2 = "10.0.3"` to embed `VERGEN_GIT_SHA` into the binary's `--version`. **Both crates must stay on matching majors**; if you see `Add` trait-bound errors from `vergen_lib`, the lockfile has pulled mismatched versions — refresh it. The emitter runs with `default_on_error()`: vergen 10 otherwise leaves `VERGEN_GIT_SHA` unset when there is no `.git` (source export, crates.io tarball) and `env!()` stops compiling; with it the value is `VERGEN_IDEMPOTENT_OUTPUT`, which `git_hash()` in `src/main.rs` reports as `unknown`.
- `examples/` — working configs to copy from: `api-gateway`, `grpc-web`, `static-serve`, `transparent-proxy`, `web-socket`.

### Hot reload vs auto-restart

`src/main.rs` branches on `pingap_config::ConfigManager::support_observer()`. **etcd** returns `true` and pushes changes via a `WatchStream` (`pingap-config/src/etcd_storage.rs`) wired through `new_observer_service`. **File** storage returns `false` and is polled by `new_auto_restart_service` (`src/process/auto_restart.rs`) on a fixed interval. Both feed the same `reload_handle` — the difference is only the delivery mechanism. `--autoreload` keeps the process and swaps config in place; `--autorestart` performs a zero-downtime graceful restart for changes that need a fresh listener.

The restart hand-over (`src/process/common.rs::restart_now`) is readiness-driven, not timer-driven, and the channel is pingap's own. `restart_now` binds a unix socket at `<upgrade_sock>.ready`, spawns the replacement with `-d -u` and `PINGAP_READY_SOCK` in its environment, and waits: the new process runs `ReadyNotifyService` (added in `main.rs`, and made a dependency of the bootstrap service) which connects to that socket right before bootstrap asks the old process for the listening sockets. Only then does the old process send itself SIGQUIT; if the spawned process exits non-zero, the daemon it forked disappears (watched through the shared pid file), or `basic.restart_ready_timeout` passes, the restart is abandoned and the old process keeps serving. This cannot deadlock because the report precedes `load_fds`. It relies on `Server::bootstrap_as_a_service()`: every listening service is added with `.add_dependency(&bootstrap_handle)` so it builds its sockets from the inherited fds instead of binding fresh ones.

Two things are settled in `restart_now` before the replacement is spawned, because the replacement only meets them after its readiness report, when the old process has already signalled itself. `check_listen_addresses` loads the stored configuration, works out what it listens on with the same function a start uses (`servers_to_run` in `main.rs`: the servers, the admin, the port-80 server added for http-01) and binds every address the running process does not hold (`unbindable`: `SO_REUSEADDR`, `SO_REUSEPORT` as the server sets it, never `listen`); a failure refuses the restart. An `AddrInUse` where the running process gives an address up with the restart (same port, overlapping address: `overlaps`) is let through, since pingora hands sockets over by the address text and the same socket may be spelt differently. And the upgrade socket: the replacement is told the path in use through `PINGAP_UPGRADE_SOCK` and uses it over `basic.upgrade_sock` when started with `-u` (`upgrade_sock_path`), so a value changed while pingap runs only applies to a cold start.

A restart is only made by a daemon on Linux (`process::no_restart`, set from `args.daemon` in `main.rs`): the replacement is started with `-d -u` and the running process exits, which to a container (pingap as PID 1), a service manager or a shell is the end of what they started. Anywhere else `restart_now` refuses with the reason, `/api/basic` carries it as `restart_unsupported` for the page to say instead of the button, and `--autorestart` is given `only_hot_reload`.

`--autoreload` never restarts: what a reload leaves for a restart (`left_for_restart`, the diff of the reloaded configuration against the stored one, without the log level, the certificates and the keys this build has no feature for) is logged as a warning and sent as a `reload_config_fail` notification, once per distinct set.

**Do not switch to pingora's `daemon_wait_for_ready`.** Its parent side waits on a tokio SIGUSR1 listener, and tokio's signal wake-up pipe is process-global. pingap creates a tokio runtime before the fork (config loading), so the daemon inherits that pipe (verified with `lsof`: parent and daemon hold the same unix socket pair), its runtimes drain the wake-up, and the parent never sees the signal: it waits the full timeout and exits 1 while the daemon runs fine. pingora's own `graceful_upgrade` example, which creates no runtime before the fork, works on the same machine.

### Daemonization and background threads

Pingora forks inside `Server::run()` (what `run_forever()` wraps) for daemon mode, **after** `bootstrap()` and **before** the service runtimes start. `fork()` only carries the calling thread, so **any `std::thread` started before that point does not exist in the daemon**, and any handle to it is a handle to nothing — joining one gives `EINVAL`. Long-lived threads must be started from a pingora `BackgroundService`, which runs post-fork, not from a `#[ctor]` or from `run()`.

This is why `now_sec()`/`now_ms()` read the system clock directly (`SystemTime::now()`, ~18ns) instead of caching it in a background-updated global. The coarse clock that used to back them saved ~17ns per call but needed a thread, and the only per-request caller left was `ttl_lru_limit`; the fork-safety machinery it required had already caused one real bug (admin auth reading an hours-stale timestamp in daemon mode).

`main.rs` runs the server with `Server::run(RunArgs::default())` rather than `run_forever()`: `run` returns once every runtime has exited, which is where `webhook::flush_pending_before_exit()` posts the webhook batch a fast shutdown (SIGINT, no shutdown broadcast) would otherwise drop, before `process::exit(0)`. Graceful shutdowns are covered earlier by `WebhookFlushService`, which flushes when the shutdown watch flips.

### Plugin step contract

`PluginStep` is matched to the pingora callback by `pingap-proxy/src/server.rs`. Plugins return `RequestPluginResult` (`Skipped` / `Continue` / `Respond(HttpResponse)`) or `ResponsePluginResult`. Respect the configured `step` value — running a request plugin at `Response` is silently a no-op.

A location resolves its plugin names once and caches the `Arc<[NamedPlugin]>` (`Location::plugins_for`), keyed on `PluginProvider::version()`; a request only bumps the reference count. Any `PluginProvider` whose plugins can change must return a new version after every replacement (the binary's provider bumps it in `store`), or locations keep serving the old instances.

### Config formats

The same configuration can be expressed in TOML (canonical, see `conf/*.toml`), HCL (`conf/test.hcl`), or KDL (`conf/test.kdl`). `--to-hcl` and `--to-kdl` round-trip the loaded config. The `--sync <url>` flag pushes the loaded config to a different backend (e.g. file -> etcd). `--template` prints a starter TOML and exits.

## Features and feature gates

The top-level `[features]` block in `Cargo.toml`:

- `default` = `openssl`.
- `openssl` / `tls-rustls` — the TLS backend, exactly one of them. Each forwards pingora's `openssl` or `rustls` feature plus the same-named feature of `pingap-acme`, `pingap-certificate`, `pingap-performance`, `pingap-proxy` and `pingap-upstream`; those five carry `default = ["openssl"]` themselves (so `cargo test -p <crate>` keeps working) and are depended on with `default-features = false` in `[workspace.dependencies]` so the root's choice wins. Only `pingap-certificate` (`LoadedCertificate`, `GlobalCertificate`) and `pingap-upstream` (`new_ca`) contain backend-specific code, and both `compile_error!` when neither or both features are on. Build the rustls variant with `cargo build --no-default-features --features tls-rustls[,full]`; `make lint-rustls` / `make test-rustls` are its CI gates. Under rustls the per-server `tls_min_version`, `tls_max_version`, `tls_cipher_list` and `tls_ciphersuites` are rejected by `validate_servers_tls_for_backend` at config validation (pingora's rustls listener fixes TLS 1.2/1.3 and rustls' default suites), `TlsAccept::certificate_callback` is never invoked (certificates come from `GlobalCertificate`'s `ResolvesServerCert` impl), and the rustls crypto provider is aws-lc-rs via `install_default_crypto_provider()` early in `main`. `pingap_certificate::TLS_BACKEND` names the backend at runtime (`--version`, startup log, admin `/basic` features).
- `tracing` — turns on `pingap-otel` + `pingap-sentry`, and the `tracing` feature on `pingap-cache`, `pingap-core`, `pingap-performance`, `pingap-proxy`, and pingora's `sentry`. **`pingap-cache/tracing` also pulls in `prometheus`** — needed for any code touching cache metrics.
- `imageoptim` — `pingap-imageoptim` (png/jpeg/webp/avif). The palette of a png is NeuQuant's (`color_quant`, from image-rs); `pingap-imageoptim/src/quantize.rs` counts the colours, picks the size of the palette for `png_quality`, dithers and keeps clear pixels clear. The dithering is its own because `image::imageops::dither` indexes past an image one pixel wide: a release build is `panic = "abort"`, so anything that is handed an image an upstream sent has to be read for what it does at the edges before it is used. No build links code under a copyleft license (`imagequant`, GPL-3.0-or-later, was in `full` until 0.16; `dirs` brought `option-ext`, MPL-2.0); look at the license of a dependency before adding it.
- `full` = `tracing` + `imageoptim`. Required by `make test` and `make lint`.
- `pyro` — pyroscope agent.
- `perf` = `pyro` + `full`, paired with the `release-perf` profile (keeps debug info, no strip).

When adding a feature-gated module, mirror the wiring in both the workspace `Cargo.toml` and the consuming crate's `Cargo.toml`, and gate the `use`/registration with `#[cfg(feature = "...")]`.

## Configuration loading and env vars

`src/main.rs::parse_arguments()` overlays CLI args with `PINGAP_*` env vars. Anything not on the CLI falls back to env: `PINGAP_CONF`, `PINGAP_DAEMON`, `PINGAP_UPGRADE`, `PINGAP_LOG`, `PINGAP_ADMIN_ADDR`/`PINGAP_ADMIN_USER`/`PINGAP_ADMIN_PASSWORD` (these three combine into `--admin user:pass@addr` with base64-encoded creds). Other env vars used at runtime: `PINGAP_DISABLE_ACME`, and whatever the configuration names: a text value written as a whole `$ENV:NAME` or `$FILE:/path` is replaced in the configuration a process runs with (`PingapTomlConfig::to_running_config`, `pingap-config/src/reference.rs`), in every format, and left as written in what the admin shows and stores (`to_pingap_config`).

CLI flags worth knowing: `-c/--conf <url>`, `-d/--daemon`, `-u/--upgrade` (hot upgrade from a running instance), `-t/--test` (validate config and exit), `-a/--autorestart` (graceful restart on config change), `--autoreload` (hot reload only — preferred for containers), `--cp` (control-panel mode, admin only).

## Lint and code style notes

- `clippy.toml` allows unwrap in tests, sets `cognitive-complexity-threshold = 10`, and pins `msrv = "1.96.0"`. The lints themselves are in `[workspace.lints.clippy]` of the root `Cargo.toml`, and every crate takes them with `[lints] workspace = true` (a crate cannot add lints of its own next to that line: `pingap-core` sets `missing_docs` in `lib.rs` instead).
- CI runs `cargo clippy --features=full --all-targets --all -- --deny=warnings` plus `typos`. Run `make lint` before pushing.
- The git pre-commit hook (installed via `make hooks`) just runs `make lint`.
- `typos.toml` excludes `*.md` and `*.toml` from the spell check — typos in those file types will not be caught by `make lint`.

### Rust style

The rules of the [Google Rust style guide](https://google.github.io/styleguide/rustguide.html) that pingap follows are listed here; the guide as a whole is not the standard. Much of it is about Google's own codebases (Chromium, Android, Fuchsia), and some of it is against choices made here on purpose. What clippy can check is in `[workspace.lints.clippy]`, so `make lint` fails on it:

- No `unwrap` outside tests (`unwrap_used`, deny). A panic that documents itself is `expect("why this holds")`.
- A builder method that takes `self` and returns `Self` is `#[must_use]` (`return_self_not_must_use`).
- A parameter is `Option<&T>` (`Option<&str>`, `Option<&[T]>`), not `&Option<T>` (`ref_option`). The exception is a serde `serialize_with` function, which is handed `&Option<T>` and carries `#[allow(clippy::ref_option)]`.
- `format!` / `write!`, not `+`, to put strings together (`string_add`); a `for` loop, not `Iterator::for_each` (`needless_for_each`).
- An `unsafe` block says why it is sound in a `// SAFETY:` comment (`undocumented_unsafe_blocks`). There is none today.
- Every public item of `pingap-core` is documented (`#![warn(missing_docs)]` in its `lib.rs`).

And what no lint checks:

- A lock that is held without an `.await` in between is `parking_lot::Mutex` / `RwLock`; one held across an `.await` is tokio's. A std lock is poisoned by a panic, and `lock().unwrap_or_else(|e| e.into_inner())` reaches into a poisoned lock, which the guide rules out. Turning the poison into an `Err` is fine.
- A chain of several iterator adapters goes into a named variable before the `for` that walks it, not into the `for` header.
- Nothing runs before `main`: no `ctor` or other constructor in a link section. What has to be set up before something is used is set up on its first use (a `LazyLock`, a `Once`), as the plugin factory is.

Where pingap goes another way than the guide, deliberately:

- `max_width = 80` in `rustfmt.toml` (the guide suggests 100).
- The public API keeps its `get_*` functions, its tuple returns and its type aliases (`Upstreams`, `Locations`): renaming them breaks the crates' users for little. New code follows the guide.
- `Arc` is everywhere, and has to be: pingora runs on many threads and the configuration is swapped in place (`ArcSwap`).
- No `#[non_exhaustive]` on the public enums and structs yet: adding it breaks every crate user that matches on them or builds them.

## CI gates

`.github/workflows/test.yml` runs every gate listed below on pushes to `main`, on pull requests against `main`, and on manual dispatch (`gh workflow run test.yml --ref <branch>`); any one of them failing breaks the build. Reproduce locally with the corresponding command:

| CI step | Local equivalent |
|---|---|
| `cargo fmt --all -- --check` | `make fmt` (auto-fixes) or run the check directly |
| `make lint` (typos + clippy `--features=full -D warnings`) | `make lint` |
| `cargo machete` | `cargo install cargo-machete@0.9.1 && cargo machete` — `Cargo.toml` whitelists `hcl-rs`, `kdl` in `[package.metadata.cargo-machete]` |
| `make test` (`cargo test --workspace --features=full`) | `make test` |
| `make lint-rustls` + `make test-rustls` (rustls TLS backend; full suite on stable, `cargo check --features tls-rustls,full` on MSRV) | `make lint-rustls && make test-rustls` |
| `cargo msrv list` | `cargo install cargo-msrv --version 0.18.4 && cargo msrv list` |
| `cargo llvm-cov` | `make cov` |
| `make release-all` (builds both `pingap` and `pingap-full`) | `make release-all` |
| `make build-web` (web assets) | `make build-web` |
| `./scripts/e2e/run.sh` (stable leg, against both binaries of `make release-all`) | `make e2e BIN=<binary>` |

### End-to-end checks

`scripts/e2e/run.sh <binary>` starts the binary and looks at it from outside: the sample configurations (`conf/`, `--template`, every `examples/*`) validate with `--strict`, a request goes through and the admin page is in the binary, a `br` body is a whole brotli stream to a strict decoder in each mode of `compression` (`compression`: node or the `brotli` command, skipped without either), a key that needs a cargo feature is warned about or read (by the features the binary reports), a reload and a change that waits for a restart, a process in the foreground that is asked to restart (`foreground`: refused with the reason, and as PID 1 of a namespace of its own where `unshare` and sudo are there), a notification posted the way ntfy takes it (to `hook.py`, which writes down what it is sent), `send_proxy_protocol` against nginx where one is installed, a daemon and its signals, and - on Linux only, pingora hands sockets over nowhere else - a restart through the admin, one by `--autorestart`, the restart guards (`restart_guard`: a new address that is taken, a changed `upgrade_sock`), an upgrade with `-u`, each under a loop of requests of which none may fail, and with `E2E_SYSTEMD=1` the repository's `pingap.service` under a real systemd (`systemd`: start, the main PID across a restart, stop; it installs a unit under `/run` with sudo, which the workflow asks for and a local run does not). Each check prints `ok` or `FAIL`; the exit status is the number of failures. `E2E_ONLY="reload restart"` runs some cases, `E2E_KEEP=1` leaves the working directory. The Linux-only cases cannot be run on macOS: a change to them is only verified once the workflow has run it (`gh workflow run test.yml --ref <branch>`).

A behaviour that only shows with a running process - a second process, a signal, another server on the wire - gets a case there, next to its unit tests.

Windows has a workflow of its own, `windows.yml`: `cargo check --features=full` on a push to `main` and on a pull request (not for a change that is documentation alone), and the release build by hand (`gh workflow run windows.yml --ref <branch>`) or on a push to a `windows` branch. The `windows` jobs of `test.yml` and `publish.yml` are switched off, so no Windows binary is released. The workflows are named `test`, `windows`, `nightly` and `publish` after their files.

### Releasing

`publish.yml` runs on the push of a version tag, in this order: `draft` creates the GitHub release as a **draft** with the section of `CHANGELOG.md` for the version as its notes (`draft_release.sh`; a release that is there already is left alone, `-rc1` and the like are marked as pre-releases); the platform jobs build, pack and upload into it (`upload_asset.sh`); `docker`/`merge` push the images of the version; and `release`, which needs all of them, makes the draft public once every archive `install.sh` may ask for is in it (`publish_release.sh`). So: write the changelog (`make version VERSION=x.y.z`, which is `git cliff`), bump the version, push the tag, and do not create the release by hand - a release that is public before its assets is one `install.sh` gets a 404 from. A job that fails leaves a draft; re-run the failed job and then `release`.

`gh workflow run publish.yml --ref <branch>` is the **rehearsal**: every step that sends something somewhere has `if: github.event_name == 'push'`, so a dispatch builds and packs everything a release does, the images included, and uploads, pushes and publishes nothing. It can be dispatched once the trigger is on `main`. Run it after a change to `publish.yml` or to what it builds with, before the tag. What it does not exercise - the draft, the uploads into it, the pushes, the publishing - first runs on a tag: a pre-release tag (`v1.2.3-rc1`) goes all the way without becoming the latest release.

The images of a release are pushed per architecture as `release-{amd64,arm64}-{latest,full,rustls-full}[-distroless]` and put together by `merge` as `<version>[-full|-rustls-full][-distroless]` (along with `latest`, `full`, `rustls-full` and their `-distroless` twins when the tag is neither a pre-release nor an older release line). Rolling daily builds from `main` live in `nightly.yml`, which pushes `{amd64,arm64}-{nightly,nightly-full,nightly-rustls-full}[-distroless]` and merges them into `nightly`, `nightly-full`, `nightly-rustls-full` (plus `-distroless`) when `main` has new commits (with non-`main` dispatches rehearsing the builds without pushing).

### Release toolchain vs MSRV

The MSRV (`rust-version` in `Cargo.toml`, `msrv` in `clippy.toml`, first entry of the `test.yml` matrix) is a floor that `test.yml` proves. Release binaries are built with a **pinned recent stable**, deliberately newer: the `toolchain:` pins in `.github/workflows/publish.yml` and `.github/workflows/nightly.yml` (macOS, linux-gnu) and `FROM rust:…` in the `Dockerfile` are one setting and move together. The musl jobs build inside the `messense/rust-musl-cross` image and use whatever toolchain it ships. Every Linux job (musl and gnu, x86_64 and aarch64) publishes three tarballs per arch: the default build, `-full`, and `-rustls-full` from `make release-rustls-full` (`tls-rustls,full`, no OpenSSL); `install.sh` selects the last one with `PINGAP_TLS=rustls`. macOS and Windows ship OpenSSL builds only. The Docker matrices in `publish.yml` and `nightly.yml` carry the corresponding three variants (`latest`/`full`/`rustls-full` and `nightly`/`nightly-full`/`nightly-rustls-full`); `rustls-full` (`nightly-rustls-full`) is the entry whose name is not a cargo feature, so the `Set build args` step maps it to `--no-default-features --features=tls-rustls,full`. Each matrix job also pushes a `-distroless` image from the Dockerfile's `distroless` stage, as a second `build-push-action` step (`target: distroless`) rather than a matrix entry, so the cargo build comes from the same builder's cache. That stage must stay above the Debian one: a plain `docker build .` builds the last stage, which is the default image. Both toolchain jobs use `dtolnay/rust-toolchain`, which runs `rustup default`; the archived `actions-rs/toolchain` only installed the toolchain, so its pin never took effect on macOS. `.github/dependabot.yml` watches the workflow actions monthly in a single grouped PR, proposing a new tag once it is 7 days old. Actions are pinned to a commit SHA with the version as a trailing comment (`uses: owner/action@<sha> # vX.Y.Z`); pin new ones the same way so Dependabot keeps them current. Cargo is intentionally not covered there (Dependabot ignores `rust-version`, and pingora stays a manual pin in `[workspace.dependencies]`).

## Web admin

Before building or changing UI in `web/`, read `DESIGN.md`.

`web/` is a Vite/React app. After editing it, run `make build-web` so the compiled assets in `dist/` get embedded into the binary via `rust-embed` at compile time. `--admin user:pass@host:port[/prefix]` exposes the admin UI; in `make dev` it's on `127.0.0.1:3018`.

**Every config field must have a form item in `web/`**, and `test_admin_forms_have_an_item_for_every_key` (`pingap-config/src/unknown.rs`) fails for one that has none. The two languages of the admin have the same keys, or `tsc -b` fails (`web/src/i18n/index.ts`). A field added to a `pingap-config` struct (`BasicConf`, `ServerConf`, `LocationConf`, `UpstreamConf`, `CertificateConf`, `StorageConf`) or to a plugin's config is not done until the admin can show and edit it. For a config struct, add the field to the matching interface in `web/src/states/config.ts` and an item to the page in `web/src/pages/` (`Basic.tsx`, `Servers.tsx`, `Locations.tsx`, `Upstreams.tsx`, `Certificates.tsx`, `Storages.tsx`); for a plugin field, add it to that plugin's builder in `web/src/plugin-fields.ts`. Each item needs its label/placeholder (and a `tips` line when the semantics are not obvious) in **both** `web/src/i18n/en.ts` and `web/src/i18n/zh.ts`, under the page's section. Pick the control by the Rust type: `Option<bool>` -> `RADIOS` + `newBooleanOptions()` with `defaultValue: conf.field` (never `|| null`, that turns an explicit `false` into Unset); enum-like `Option<String>` -> `RADIOS`/`SELECT` + `newStringOptions(..., withNone = true)` with `defaultValue: conf.field || ""` so an unset field stays unset instead of being saved as the first option; `Option<Vec<String>>` of free-form entries (`name` or `name:value`) -> `TEXTS`, and only use `KV_LIST` when every entry really is `key<sep>value` (its placeholder is `"key hint : value hint"`, split on `" : "`); numbers -> `NUMBER`; durations/sizes -> `TEXT` with the `newZodDuration()`/`newZodBytes()` schema entry.

The pages save an entry by merging the form values over the loaded entry (`{ ...loaded, ...value }`) because the server replaces the whole entry with what it receives; keep that merge when touching `onSave`, and keep it before `omitEmptyArrayString` so a field cleared in the form is still removed. Verify a new item end to end in the admin (`make dev`, or `make build-web` then run the binary with `--admin`): the value renders, an edit is saved, and clearing it removes the key from the config file.

## Documentation site (`website/`)

**Any behaviour change must be reflected in the docs the site is built from.** The site is not written separately — it is assembled from files in the repo, so a feature that changes a config key, a default, a CLI flag or a plugin's behaviour is only documented once those source files are updated.

Live at <https://pingap.io/>. It is a VitePress site with clean URLs: English is the root locale (<https://pingap.io/>, e.g. `https://pingap.io/plugins/jwt`, `https://pingap.io/crates/config`), 中文 is under `/zh/` (`https://pingap.io/zh/plugins/jwt`). There is no `/en/` and no `#/` in a link: those are from the docsify site this replaced, and `https://pingap.io/en/...` answers 404 now. Do not link to `vicanso.github.io/...` or the legacy `pingap.io/pingap-en|zh/...` paths either.

Linking rules:

- **Between pages of the same language** use plain relative markdown to the source file, as it reads on GitHub: `jwt.md` from one plugin page to another, `../pingap-config/README.md` between crate READMEs, `../pingap-plugin/docs/jwt.md` from a crate README to a plugin page, `../crates/config.md` inside `docs/zh/`. `scripts/build-website.sh` rewrites these to site routes and strips the `.md` (`rewrite_links`, `strip_md_links`); a path shape it does not know is left as it is and breaks on the site.
- **In site-only content** (the two home pages and the crate index, written inline in `scripts/build-website.sh`) use root-relative routes without `.md`: `/plugins/`, `/guide/modules`, `/zh/crates/`.
- **In repo files read on GitHub** (`README.md`, `README_zh.md`, `docs/README.md`) use the absolute `https://pingap.io/...` form, since a root-relative path would resolve against github.com.
- `ignoreDeadLinks: false` is set in `website/.vitepress/config.mts`, so `npm --prefix website run docs:build` fails on any broken internal link or missing anchor.

### What to edit

| Change | Update |
| --- | --- |
| Plugin config key / default / behaviour | `pingap-plugin/docs/<plugin>.md` **and** `docs/zh/plugins/<plugin>.md` |
| New plugin | both of the above, plus the index table in `pingap-plugin/README.md` and `docs/zh/plugins/README.md`, plus the sidebar in `website/.vitepress/config.mts` (`pluginSidebar`, one list for both languages). The page itself is picked up by the build script without being listed |
| New crate | its `README.md` and `docs/zh/crates/<crate>.md`, plus the `CRATES` list in `scripts/build-website.sh` and the crate sidebar in `website/.vitepress/config.mts` |
| Crate-level feature | `pingap-<crate>/README.md` **and** `docs/zh/crates/<crate>.md` |
| CLI flag / env var / quick start | `README.md`, `README_zh.md`, and the two home pages in `scripts/build-website.sh` (both are written inline there, in `build_en` and `build_zh`; `docs/zh/README.md` is read on GitHub and is no part of the site) |
| Architecture / ACME flow / examples | `docs/modules.md`, `docs/acme_chart.md`, `examples/README.md` and their `docs/zh/guide/*` counterparts |
| Anything that can break or surprise a deployment that keeps its configuration (a value that is now refused, a changed default or status, a removed key, a changed crate API) | the section of the coming release in `docs/upgrading.md` **and** `docs/zh/guide/upgrading.md` |

The Chinese tree is a **maintained translation**, not a generated one: adding an English page without its `docs/zh/` counterpart leaves a gap in the Chinese site.

### Build and preview

```bash
./scripts/build-website.sh                # assemble the markdown under website/
npm --prefix website install              # once
npm --prefix website run docs:dev         # preview, usually http://127.0.0.1:5173/
npm --prefix website run docs:build       # what CI runs; output in website/.vitepress/dist
```

`./scripts/build-website.sh && npm --prefix website run docs:build` is the gate for a change to any of the sources.

`website/index.md`, `website/{plugins,crates,guide}/` and `website/zh/` are **generated and gitignored** — never edit them directly. Hand-maintained are `website/.vitepress/config.mts` (nav, sidebars, locales, mermaid), `website/.vitepress/theme/`, `website/public/logo.png`, `website/package.json` with its lock file, `website/.nojekyll` and `website/BUILD.md`. Mermaid blocks in the sources are rendered on the site (`vitepress-plugin-mermaid`).

`.github/workflows/pages.yml` reruns the script, builds with VitePress and deploys on pushes to `main` that touch `website/**`, `scripts/build-website.sh`, `pingap-*/README.md`, `pingap-plugin/docs/**`, `docs/**`, `examples/README.md`, `README.md`, `README_zh.md` or `asset/**`.
