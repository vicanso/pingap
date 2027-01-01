# Changelog

## [0.20.0](https://github.com/vicanso/pingap/compare/v0.19.0..v0.20.0) - 2027-01-01

### ⛰️  Features

- *(web)* Redesign admin console with dual-theme Carbon Telemetry & slate-teal UI - ([01cd05d](https://github.com/vicanso/pingap/commit/01cd05dcc884df506e0be55e9b231979567bbedc))

### 🐛 Bug Fixes

- *(cache)* Fix hot-tier eviction on oversized updates, update_meta purge race, tmp GC, and hit seek bounds - ([323f4b7](https://github.com/vicanso/pingap/commit/323f4b77a5f04b057f839e3b24b2d090ea4afacb))
- *(cache,plugin)* Fix empty-body cache hit EOF, file-cache hot eviction and atime, and range I/O errors - ([071f118](https://github.com/vicanso/pingap/commit/071f1180946dad108dc37ece462618fddc23b6a6))
- *(certificate,acme)* Unify trailing-dot SNI normalization and handle distributed ACME lock outcomes - ([cc1356e](https://github.com/vicanso/pingap/commit/cc1356e6359312b4fde2fe99b07a4912ec045165))
- *(config,admin)* Scope reference masking, omit empty include addrs, and harden MCP admin freeze - ([1bd0920](https://github.com/vicanso/pingap/commit/1bd09209f97cc954ffd384053a2df2d96862bbcf))
- *(config,admin)* Support includes-backed addresses, enforce MCP admin invariants, and tighten read-only masking - ([1c96ec1](https://github.com/vicanso/pingap/commit/1c96ec18517df84feef9b9170b50d7dd37822fb3))
- *(config,location)* Unify location rewrite rule parsing and validation - ([7655801](https://github.com/vicanso/pingap/commit/7655801602015d74e05c4ac13335bccd56eb4d02))
- *(config,runtime)* Validate HCL attribute keys, fix Caddy/Nginx import and sync checks, and bound webhook flush - ([6e0b0b5](https://github.com/vicanso/pingap/commit/6e0b0b5daf85cca5d4e1194b13a1c28c37d572b8))
- *(config,runtime)* Fix etcd cluster_sync validation, cross-build sync, Nginx/Caddy import, and HCL round-trip - ([e9756c1](https://github.com/vicanso/pingap/commit/e9756c1d8abe0439e1a9b268c11bca97317972f6))
- *(core,proxy)* Prevent cluster quota drop deadlock and tighten Vary/Server-Timing handling - ([fe4720e](https://github.com/vicanso/pingap/commit/fe4720ec765a088ec042a69e219b5bdb004dbb4b))
- *(core,proxy)* Harden Connection/Cookie/Vary header parsing and trim hot-path overhead - ([469c2d0](https://github.com/vicanso/pingap/commit/469c2d08cc4a06856c99097f10156279dd43219c))
- *(location)* Preserve regex end-anchors in single-token rewrite and decode query keys - ([62244d6](https://github.com/vicanso/pingap/commit/62244d68b0ad4f6f4082e098e68781acd6ea9f9b))
- *(location)* Prevent rewrite capture re-expansion and support flag/multi-value route predicates - ([ebb1396](https://github.com/vicanso/pingap/commit/ebb1396979e09d8d01c921067930aaab2d025149))
- *(logger,runtime)* Sync log max level on reload and cap trace against pingora non-UTF-8 header panic - ([ce36761](https://github.com/vicanso/pingap/commit/ce367612fefb59d66d9e2a41984b3abe8c7b24a7))
- *(performance,webhook,otel)* Eliminate traffic hot-shard tearing, track in-flight webhooks, and add benches - ([8383f86](https://github.com/vicanso/pingap/commit/8383f867cda83d6b9748c90c509c67f1d36dba04))
- *(plugin)* Harden jwt auth_path, directory leading slashes, and combined_auth timestamp math - ([eeb11ea](https://github.com/vicanso/pingap/commit/eeb11ea744505ccc35f6a328e71f51c19934457e))
- *(proxy)* Exclude failed UDP backend on redial and release connection slot synchronously - ([ac45e15](https://github.com/vicanso/pingap/commit/ac45e156c8345be83002124e446d79ee61b76873))
- *(proxy)* Harden Cache Slice error/range handling, TLS stream proxy_protocol reload, and UDP session abort - ([0aff4ff](https://github.com/vicanso/pingap/commit/0aff4ffce3709841f661a469dce641b50ff5f98c))
- *(upstream)* Reconcile health gate after LB rebuild and avoid ghost circuit-breaker states - ([279427a](https://github.com/vicanso/pingap/commit/279427ab6712e2b4e9d629d12dbb2023df598df8))
- *(upstream,health,discovery)* Fix discovery pruning, weight-gate race, half-open breaker, and health check URI/SNI - ([9e32502](https://github.com/vicanso/pingap/commit/9e325023bd76d27aacb128cc92fe96bcf91b6a03))
- *(web)* Unify site route weights, fix zh_CN locale startup, and refine dirty-form guards - ([5a08c18](https://github.com/vicanso/pingap/commit/5a08c1832be7e966e9b77ce91399d6ec45127a1f))
- *(web)* Align location weight sorting, guard dirty forms, fix a11y/DESIGN rules, and split initial bundle - ([9b61e0c](https://github.com/vicanso/pingap/commit/9b61e0c909cf76ec3d66e950bb372dca8ebdc26e))

### 🚜 Refactor

- Eliminate expect, unwrap, and unreachable in non-test code and deny expect_used - ([cdf51ba](https://github.com/vicanso/pingap/commit/cdf51baf0d662636b543ec18f943cf7cf0eb9f74))

### 📚 Documentation

- *(website,guide)* Fix broken site links, update upgrading release sections, and enforce dead-link check - ([011afdd](https://github.com/vicanso/pingap/commit/011afdd759b43f9dd868739ab49497159785aec2))
- Fix 0.19.0 upgrading config/API names and harden website markdown link rewrites - ([58eba45](https://github.com/vicanso/pingap/commit/58eba45ce9656ce36667e362b0e4366acac1de37))

## [0.19.0](https://github.com/vicanso/pingap/compare/v0.18.0..v0.19.0) - 2026-12-27

### ⛰️  Features

- *(admin,config,web)* Add scheduled automatic local backups with retention pruning - ([b18af30](https://github.com/vicanso/pingap/commit/b18af308dc9b616074edc2e5c84e4c361ec5b967))
- *(admin,plugin,web)* Add atomic batch config API, auto-backup restore, and UX/a11y fixes - ([cd97ecb](https://github.com/vicanso/pingap/commit/cd97ecb45d3e8e17612a9fc2694b826565f43a4e))
- *(admin,plugin,web)* Add live request tail, local CA, auto-ban, Top-N analytics, status portal, TOTP, and full backup - ([55d301f](https://github.com/vicanso/pingap/commit/55d301fb7ae2edd996d15493737dbe4798f56d64))
- *(admin,web)* Support local_ca in quick-site API and add Local Dev *.localhost wizard scenario - ([3a71674](https://github.com/vicanso/pingap/commit/3a71674da274c1237a9db8e43ccf8b08264cfd46))
- *(admin,web)* Add HTTPS ACME pre-flight diagnostics for domains, DNS, challenges, and listeners - ([84ede3b](https://github.com/vicanso/pingap/commit/84ede3bd43cba5405dd99aef32a55c5e0dbbde9a))
- *(ai-gateway,perf)* Add LLM token telemetry, credential pool health alerts, and token_quota stream/weight options - ([46a393b](https://github.com/vicanso/pingap/commit/46a393b11d7063f906f6b78d3e6d5b238a3ed474))
- *(cache,admin,web)* Add cache management console, lookup probe, and full backend clear - ([529b9f3](https://github.com/vicanso/pingap/commit/529b9f312735a7a87701ce27e6c08a2d1e299ca8))
- *(config,admin,plugin)* Persist config snapshots, add admin cache purge and upstreams status, extend uri_block - ([dbf946d](https://github.com/vicanso/pingap/commit/dbf946d8310e4db46c01ea84cb3f37d829251c1d))
- *(discovery,admin,web)* Add local Docker container discovery API and one-click site exposure - ([8c0d6a2](https://github.com/vicanso/pingap/commit/8c0d6a209dddba77d6674c2431200bc05c0e0b21))
- *(discovery,upstream,config)* Add native HTTP, Consul, and Kubernetes EndpointSlice discovery - ([f6bb31b](https://github.com/vicanso/pingap/commit/f6bb31b34bf92986af4292bb40875187a59d8bab))
- *(performance,admin,web)* Add multi-window traffic stats console, snapshot persistence, and live backend status - ([9ec396e](https://github.com/vicanso/pingap/commit/9ec396eb8239dc99b5ef6620b83b513b46d43e59))
- *(plugin,core,logger,proxy)* Add llm_router plugin, virtual model rewriting, and llm_model logging - ([3ad779b](https://github.com/vicanso/pingap/commit/3ad779b7e4594a2757a12945b65b03800f8989d0))
- *(stream,plugin,prom)* Add L4 fallback_upstream, error_page mtime reload, and hot-reloadable push metrics - ([5633a0e](https://github.com/vicanso/pingap/commit/5633a0ea90faacb60dba6f7eee7877c070a5d9bf))
- *(upstream,location,proxy)* Add per-upstream Host override and opt-in non-idempotent retry/status fallback - ([293c6e3](https://github.com/vicanso/pingap/commit/293c6e3c1532b04e0fd4ae4bd476f0d96dbdc96f))
- *(upstream,reload)* Hot-reload on-disk upstream TLS files - ([f68c46d](https://github.com/vicanso/pingap/commit/f68c46d3d033fb408db965d8c58bf66a22133410))
- *(web)* Add opt-in low-memory VPS and balanced hardware tuning presets on Basic page - ([8737279](https://github.com/vicanso/pingap/commit/873727992f730adfb8340e93616890dec8264ceb))
- *(web)* Add global Simple and Pro UI mode for sidebar, forms, and plugin picker - ([9636b36](https://github.com/vicanso/pingap/commit/9636b36e8db36baf092309229cb8e358e7034cef))
- *(web)* Add unified domain-centric Sites view for one-screen site management - ([2e9f2cd](https://github.com/vicanso/pingap/commit/2e9f2cd7bfbe6a4674a8b61aeae8ed17ce80a50d))
- *(web)* Refine Admin UI micro-interactions, guided onboarding, and config relation guards - ([fe77e70](https://github.com/vicanso/pingap/commit/fe77e70b73124e54332bca3d10782f33327e1ef3))
- *(web,admin)* Add interactive first-run setup and security checklist on Home - ([b1f04aa](https://github.com/vicanso/pingap/commit/b1f04aa14425359d2ad65d25bd46ec2cb824e4c1))

### 🐛 Bug Fixes

- *(admin,plugin,certificate,web)* Harden local CA, TOTP, auto-ban, live SSE, backup restore, and add e2e coverage - ([57036a1](https://github.com/vicanso/pingap/commit/57036a1d2dd663bc4e6e684ab8f1a3d9b7ac802c))
- *(cache)* Cap memory cache raw bytes and discard oversized misses early - ([61c630c](https://github.com/vicanso/pingap/commit/61c630c0a9e7716eb4c5ca6b113eba32fb6db138))
- *(config,admin)* Harden secret masking, MultiByItem repair, preset unmasking, preflight, and KDL TableList - ([ab3b29e](https://github.com/vicanso/pingap/commit/ab3b29e2f14322b884ea5c8cc920a3721601e03f))
- *(core,cache,plugin,proxy)* Fix CacheKey parsing, cluster purge broadcast, and Cache Slice subrequest lifecycle - ([e9c210e](https://github.com/vicanso/pingap/commit/e9c210e5fafc1c61c52aaca53217633d77c4a613))
- *(discovery,lint)* Use cross-platform bollard local connector and implement FromStr for Rust 1.101 clippy - ([b2a7cac](https://github.com/vicanso/pingap/commit/b2a7cac09711b3032199b43d768fc047430453c3))
- *(performance)* Prune removed stream series and reset seen counts on recreation - ([5e7d07a](https://github.com/vicanso/pingap/commit/5e7d07a3254cea7d6817b6495b95afaa776c9b60))
- *(plugin)* Bound mirror body buffering with inflight permits and memory budget - ([cc6c624](https://github.com/vicanso/pingap/commit/cc6c6248fb093da32abd013d6325f7ed536b59ec))
- *(plugin,proxy)* Scope credential_pool to configured upstreams - ([2ee62eb](https://github.com/vicanso/pingap/commit/2ee62eb9f24e7e73f99fe1dc522ad4590787a8a1))
- *(proxy,config,plugin,test)* Fix post-0.18.0 edge-case regressions and complete unit/e2e test coverage - ([cf1e3aa](https://github.com/vicanso/pingap/commit/cf1e3aac9b1b332ac5b8b28e0d49d867c9b7ea7d))
- *(proxy,performance)* Stabilize Top-N heavy-hitter assertions under parallel test execution - ([4d958d2](https://github.com/vicanso/pingap/commit/4d958d274eaf59063f4b2e7fb3dfc38ef55ea8de))
- *(proxy,test)* Wake and drain Linux EPOLLERR on connected UDP sockets and harden cluster_quota boundary assertions - ([e3f97a0](https://github.com/vicanso/pingap/commit/e3f97a0134cf34da36dfa2e2d155cc2ef10b4f6b))
- *(runtime)* Restore hot-reload structured logs, upgrade_sock cold-start warning, and TLS file notifications - ([d40b1c2](https://github.com/vicanso/pingap/commit/d40b1c294310cc7d53ab0c0b468cbe87de67fe9f))
- *(runtime,certificate,proxy)* Fix CertificateStore lookup, Host dot 421 guard, UDP circuit breaker, and reload atomicity - ([bf54481](https://github.com/vicanso/pingap/commit/bf54481018689eb89fad521a30b40aa5ecba3992))
- *(web)* Fix weightless upstream addrs, Docker label/IPv6 formatting, cert source switching, presets, and backup restore refresh - ([03bcc7b](https://github.com/vicanso/pingap/commit/03bcc7b243cb49b72a8e1d2d0a94bda1e003de92))
- *(web)* Unify pointer cursor across interactive controls and base UI primitives - ([619cf02](https://github.com/vicanso/pingap/commit/619cf02c05575931138bf84282c5da88a3805471))
- *(web,config)* Refine card plate padding, surface hierarchy, and design guardrails - ([f8f913f](https://github.com/vicanso/pingap/commit/f8f913fb3b4955138c82c225915ab5961e02d15a))

### 🚜 Refactor

- *(certificate,core,proxy)* Seal Client Auth Policy verification and unify TLS config validation - ([ee2da47](https://github.com/vicanso/pingap/commit/ee2da472029dea111912fb0313afec318fe7f49a))
- *(config,admin)* Unify transactional config mutations, delta CAS, and crc32 secret unmasking - ([9618e21](https://github.com/vicanso/pingap/commit/9618e21807fb9260a3a73e512fe0b188c5b7f4e5))
- *(core,cache,proxy)* Consolidate Cache Keyspace addressing, variants, and Cache Slice invalidation - ([3b397f2](https://github.com/vicanso/pingap/commit/3b397f2dd2533e9c73a96d32ed008e4f9025fce8))
- *(core,proxy)* Deepen UpstreamAttempt state machine for retries, failover, and Slow Outlier - ([b7e2e90](https://github.com/vicanso/pingap/commit/b7e2e90532e651f70fa12780d4d825ed1bc12620))
- *(core,upstream,proxy)* Unify L4 dialing, failover, and PROXY protocol codecs - ([ad04489](https://github.com/vicanso/pingap/commit/ad04489179ff279235800ff4ddddc9ab82e18a85))
- *(plugin,config,runtime)* Inject PluginBuildCtx, static PluginSchema, and Cluster Quota Sync event seam - ([3529c21](https://github.com/vicanso/pingap/commit/3529c2152c40dbe80ea4ea2bee8de42d98cb71aa))
- *(runtime,proxy)* Unify hot-reload projection and instance-owned ProxyRuntime - ([34d99f6](https://github.com/vicanso/pingap/commit/34d99f6b5643dd12a7751c80ec4335eab545e6a4))

### 📚 Documentation

- *(guide)* Add bilingual solo developer handbook for VPS, homelab Docker, Nginx migration, and Cloudflare - ([909c058](https://github.com/vicanso/pingap/commit/909c0586e1d89021e0428424c49e9d853cf1ba55))

### ⚡ Performance

- *(allocator)* Enable mimalloc across Linux and macOS builds - ([9112cc2](https://github.com/vicanso/pingap/commit/9112cc2744d5721435a54cadc377fc9909a7b668))
- *(cache)* Single-pass cold hits, pread readahead, and touch queue cap - ([8395d45](https://github.com/vicanso/pingap/commit/8395d451794257768e0d4610596361a7aa102837))
- *(certificate)* Fast-path non-mTLS ClientHello and lock-free PolicyContextCache - ([f357cc8](https://github.com/vicanso/pingap/commit/f357cc89bcb42d4fcc30ce8374474548d8cc832c))
- *(core,logger,location,proxy)* Cut Arc contention, add ZST keepalive, and precompute plugin flags - ([41ecb02](https://github.com/vicanso/pingap/commit/41ecb0257c4413f56e782c32ce4805c7f8ef3946))
- *(core,logger,proxy,upstream)* Zero-alloc client_ip/headers, aligned shards, and larger log buffer - ([d28ab01](https://github.com/vicanso/pingap/commit/d28ab01292e50e5f40b3213c886b9afaa4451d42))
- *(imageoptim)* Cap buffer prealloc, bound global pixels, and add webp_quality - ([c91d03c](https://github.com/vicanso/pingap/commit/c91d03cdc3eb63714394913fd85ae69cfeefd45f))
- *(otel,proxy)* Cache provider tracer and avoid unsampled heap allocations - ([8703be4](https://github.com/vicanso/pingap/commit/8703be44bf4b19b457f90e51c629351fb3c13dc2))
- *(plugin,proxy)* Avoid plugin/stream hot-path allocations and bound auth body buffers - ([f511f31](https://github.com/vicanso/pingap/commit/f511f31c2be0cdb2d2653533f5f9ed28d81f936d))
- *(proxy)* Optimize UDP session idle memory and packet hot path - ([48fc772](https://github.com/vicanso/pingap/commit/48fc7727a8ae1572959ecdf4e418691f7bcfaf5d))

### 🧪 Testing

- *(ci,e2e)* Run web unit tests in CI and cover new admin APIs in v020 e2e - ([83342ca](https://github.com/vicanso/pingap/commit/83342ca2d854841eb38ab34dfd1d6bcf0320ef2b))
- *(process)* Gate prometheus push reload test on tracing feature - ([f0bca71](https://github.com/vicanso/pingap/commit/f0bca71c94cd0d71d137b1faa348724f82f5d823))
- *(proxy,admin)* Isolate parallel live-tail broadcast and global settings assertions - ([5f1fbd9](https://github.com/vicanso/pingap/commit/5f1fbd95a1c5126cbca4f3c6a971fe0fbe195b54))

## [0.18.0](https://github.com/vicanso/pingap/compare/v0.17.0..v0.18.0) - 2026-12-20

### ⛰️  Features

- *(admin,config)* Add per-entry digest optimistic concurrency across API, UI, and MCP - ([f370414](https://github.com/vicanso/pingap/commit/f3704144267f012e44c3b9e3042e73466e15a267))
- *(cache,proxy)* Add bypass_range and segmented cache slice support - ([4cb4647](https://github.com/vicanso/pingap/commit/4cb4647240e2bdd8b7f1eb7709bba9ecbc126702))
- *(core,logger,otel,reload)* Support hot reload for basic.name and basic.labels - ([50d64d1](https://github.com/vicanso/pingap/commit/50d64d17a0ffe5f09790dec83d5d7cd56c1ad837))
- *(core,plugin)* Add etcd-backed async cluster quota delta sync - ([ec5f214](https://github.com/vicanso/pingap/commit/ec5f214eef5afc4a5b6ba6fec4ee844c456b5bb4))
- *(location,config)* Add match_methods predicate and tie-break equal weights by predicate count - ([298f5e7](https://github.com/vicanso/pingap/commit/298f5e7774c54bbb57d4172790b35371cc951ced))
- *(otel,core)* Isolate recent event rings by kind and hot-reload otlp_exporter - ([c9281bc](https://github.com/vicanso/pingap/commit/c9281bc62a787df47638f45cd6d6f7bbbb36988f))
- *(plugin,proxy)* Add token_quota and credential_pool AI gateway plugins - ([011fd78](https://github.com/vicanso/pingap/commit/011fd78fbef649c4063f0c2158aeee5fb130f06c))
- *(proxy)* Support hot reload for server.keepalive_request_limit - ([ca66045](https://github.com/vicanso/pingap/commit/ca66045004c1c0c56ce32c638d05ce859aff942a))
- *(proxy)* Support hot reload for pull-mode server.prometheus_metrics - ([3f538af](https://github.com/vicanso/pingap/commit/3f538af7a641d335a54f5d4b433a5fceb60fdd02))
- *(proxy)* Support hot reload for server.modules (grpc-web) - ([46cc8c2](https://github.com/vicanso/pingap/commit/46cc8c24693630d54028d826f43777ed174a58ff))
- *(proxy,lib)* Add Layer 4 UDP stream proxy and custom plugin library entry point - ([1433ae6](https://github.com/vicanso/pingap/commit/1433ae64168fb6c20fe7b18026829d5a1b32f33c))
- *(proxy,logger,reload)* Support hot reload for server and stream access_log sinks - ([51d7ac0](https://github.com/vicanso/pingap/commit/51d7ac09f8780f158e21feb4d56cb76eafc33a71))
- *(proxy,reload)* Support hot reload for server.ja4 on TLS listeners - ([218d7fb](https://github.com/vicanso/pingap/commit/218d7fb14ea6b8a12f1339fe06ea5f821f950493))
- *(reload)* Support hot reload for basic.log_compress_* settings - ([de69aab](https://github.com/vicanso/pingap/commit/de69aabdac94cd49087212075b37de408395c5c6))
- *(reload)* Support hot reload for docker label routing settings - ([50dfb6a](https://github.com/vicanso/pingap/commit/50dfb6ab4310460718981a7e0ebf8fcadabee92d))
- *(reload)* Support hot reload for basic.auto_restart_check_interval - ([4fe9cf9](https://github.com/vicanso/pingap/commit/4fe9cf9d0ffb88a18d8908828357e110005414a8))
- *(reload)* Support hot reload for basic.restart_ready_timeout - ([39d39be](https://github.com/vicanso/pingap/commit/39d39be5c341242c7bd51aa94bc3ae76b3292735))
- *(tls,proxy)* Support per-SNI client certificate auth and mTLS hot reload - ([84e0035](https://github.com/vicanso/pingap/commit/84e003517fb2f31ba87268c0ce7bd8da037cb1a0))
- *(upstream,discovery)* Refresh static endpoints in place and migrate state on rebuild - ([de6f990](https://github.com/vicanso/pingap/commit/de6f990c927f7fbf4aa0f6f02ae35c923db91d5d))
- *(upstream,proxy)* Add slow outlier header threshold and H2 ping keep-alive - ([2e7bfb6](https://github.com/vicanso/pingap/commit/2e7bfb6bd540a3b8d3b4a317c8853be99cd13035))

### 🐛 Bug Fixes

- *(config)* Require global_certificates for server TLS cipher and version options - ([7a05559](https://github.com/vicanso/pingap/commit/7a05559d7dc482959744824a6975a06b7c0dca2c))
- *(core)* Keep a custom Cache-Control on streamed responses - ([cd75d62](https://github.com/vicanso/pingap/commit/cd75d6292ad967f257b7874505c33df466a79074))
- *(process)* Watch target pid_file from stored config during graceful restart - ([81b644c](https://github.com/vicanso/pingap/commit/81b644c72976df68a703038e4e143140df0fde91))
- *(proxy,config,test)* Fix v0.17.0 edge-case regressions and complete release test coverage - ([175a18d](https://github.com/vicanso/pingap/commit/175a18d96425c51d5c217590af5cf607e550c382))
- *(proxy,tls,core)* Harden UDP stream handover, per-SNI mTLS, cluster quota sync, and library entry - ([4a13c38](https://github.com/vicanso/pingap/commit/4a13c387004b07828e38d62ab29c5d874148b932))
- *(reload)* Avoid futile graceful restart when basic.upgrade_sock changes - ([6a1fb1c](https://github.com/vicanso/pingap/commit/6a1fb1c861cbef513557f35c5ef48b40eae928c9))

### 🧪 Testing

- *(cache)* Make cache timing histogram test resilient to parallel runs - ([010f35d](https://github.com/vicanso/pingap/commit/010f35df1a5a727806412741473d94d117ba7fbf))
- *(cache)* Make cold-read single-flight test deterministic under preemption - ([c8ebb9e](https://github.com/vicanso/pingap/commit/c8ebb9e29bb1a2bc735d9c3102f9c26f58acb20c))
- *(e2e)* Cover expanded config hot reload and TLS listener validation - ([522373f](https://github.com/vicanso/pingap/commit/522373f66d2645b4e18a0ac5a22fc2a4c8220a96))
- Fill missing unit tests across workspace crates - ([6c48696](https://github.com/vicanso/pingap/commit/6c48696786ee0294aa060d464a37fefda270b3a5))

### ⚙️ Miscellaneous Tasks

- Pin nightly actions, refresh SHAs, and group Dependabot monthly - ([cc1252b](https://github.com/vicanso/pingap/commit/cc1252bfa7fc0a737e9d309da3c7bb7e3ede77b4))
- Pin actions to commit SHAs - ([0cba0df](https://github.com/vicanso/pingap/commit/0cba0df1f480d9cf3f87bb021452c473551eaa5a))

## [0.17.0](https://github.com/vicanso/pingap/compare/v0.16.2..v0.17.0) - 2026-12-04

### ⛰️  Features

- *(acme)* Add Let's Encrypt staging preset in WebUI and warn on staging orders - ([0fd587c](https://github.com/vicanso/pingap/commit/0fd587c47bbd667857a7f1dd5800b11737e31f2e))
- *(acme,certificate,config,web)* Add webhook DNS-01, TLS-ALPN-01, and etcd renewal lock - ([2893975](https://github.com/vicanso/pingap/commit/28939750b44f4008da19639637560e9441ec7431))
- *(admin)* Add opt-in MCP server endpoint for configuration management - ([f1d7565](https://github.com/vicanso/pingap/commit/f1d7565a4b6fed2815587b4b6781e50f4f7b1189))
- *(admin,cli,web)* Add quick site wizard and quick-start --save-conf - ([0137ce5](https://github.com/vicanso/pingap/commit/0137ce5b8ec82735cfbc81d947868627307d0f53))
- *(process,health)* Add opt-in basic.shutdown_drain_delay for two-phase SIGTERM draining - ([0b242c6](https://github.com/vicanso/pingap/commit/0b242c6942f47aa090038cb2961ace91e2a88608))
- *(validate,web)* Warn when upstream port 443 is configured without sni - ([9da984b](https://github.com/vicanso/pingap/commit/9da984b19923a34581d05f04511c3777db5672a0))
- *(web)* Overhaul Admin UI layout resilience, mobile ergonomics, and motion polish - ([38e4879](https://github.com/vicanso/pingap/commit/38e4879ed05c26fa217276112ad1cb81ea1e65e6))
- *(web)* Refine dark/light theme depth, section cards, and sidebar badges - ([4a0e77e](https://github.com/vicanso/pingap/commit/4a0e77e0c7408b0f83e7052b0d78c8402a426f6e))
- *(web)* Overhaul admin console navigation, form controls, and pages - ([526bd66](https://github.com/vicanso/pingap/commit/526bd669076c5f30d199e0fe41e47cac3a68ad98))
- Add L4 TLS offload, stream access logs, PROXY v2 TLVs, mTLS CRL, and pre-TLS guards - ([7ebc568](https://github.com/vicanso/pingap/commit/7ebc56820494fdd63898faa38050282a5846303a))
- Add Web Admin config diff previews, KDL/snapshot management, and live telemetry - ([4e24c3b](https://github.com/vicanso/pingap/commit/4e24c3b3d82c0b5fe39ddbfe47e4825d2b8dec60))
- Add upstream status retries, backend slow start, and advanced HTTP cache controls - ([d0b979b](https://github.com/vicanso/pingap/commit/d0b979b5eab77a86e673704dabbfbb29ba6c0dcf))
- Add graceful drain readiness, runtime hot-reload, readonly masking, and DiskHit cache I/O - ([e559e43](https://github.com/vicanso/pingap/commit/e559e438a62840ac6fca8dbf8dec4133f8f96ff3))
- Add native L4 TCP and TLS SNI passthrough proxy ([streams.*]) - ([de6aed7](https://github.com/vicanso/pingap/commit/de6aed7460e8a8d5cdf1d75f32e290cdcdec03ca))
- Add uri_block presets, cluster cache purge sync, admin plugin presets, and 6-tier benchmark suite - ([e6f402e](https://github.com/vicanso/pingap/commit/e6f402ef3d72219c7c2e1dc5f9ba86bdce075ef5))
- Add Docker label routing, diagnostics, exact limit mode, config importers, AI gateway example, and harden timing tests - ([a2c7975](https://github.com/vicanso/pingap/commit/a2c7975b1573afc8480efae58167bd0a362ed53c))

### 🐛 Bug Fixes

- *(acme)* Return Result instead of panicking on invalid HMAC key in tencent dns - ([fe6fc41](https://github.com/vicanso/pingap/commit/fe6fc41327bc536813b3969a7249bcab7698e941))
- *(admin)* Resolve includes and preserve masked TOML in read-only config snapshots - ([7385f35](https://github.com/vicanso/pingap/commit/7385f351ff2a4bb35df4e711909dc546ca4565d6))
- *(cache)* Retain opened file handle in DiskHit to prevent update_meta and eviction races - ([0e911f0](https://github.com/vicanso/pingap/commit/0e911f0984afb9c5794491df60924e2d69d4241e))
- *(ci)* Create nightly release with assets directly and stagger cron - ([549e9cc](https://github.com/vicanso/pingap/commit/549e9cc288c6e0f68b06382969843978deadc35c))
- *(config)* Merge same-address vhosts and preserve case-insensitive regex in importers - ([5ce2976](https://github.com/vicanso/pingap/commit/5ce2976209c68dc63906a432455729c29be7182a))
- *(core)* Increment ExactInflight counter inside shard lock and bound active_keys atomically - ([736d1d9](https://github.com/vicanso/pingap/commit/736d1d9824ca68bc861944ab1ea7dc13d65e9db5))
- *(core)* Bound background task shutdown drain with timeout and log results - ([b584c9f](https://github.com/vicanso/pingap/commit/b584c9fce27306a4efb9accb01dbcbe363d98581))
- *(process)* Abort ConfigObserverService error backoff immediately on shutdown - ([2ae6947](https://github.com/vicanso/pingap/commit/2ae6947beb186f3d98eb655f92593dd9772d6624))
- *(proxy)* Scale ProxyProtocolTlvStore shard sweep threshold dynamically - ([e09db0c](https://github.com/vicanso/pingap/commit/e09db0cedc782cb86ce7ba3064f5d4d4b2219487))
- *(proxy)* Clear upstream status on retry so subsequent transport failures update circuit breaker - ([1bf34c4](https://github.com/vicanso/pingap/commit/1bf34c4096f013524b405ad4b67188744d44baa3))
- *(proxy)* Treat rustls TLS close without close_notify as clean EOF in L4 streams - ([1d76837](https://github.com/vicanso/pingap/commit/1d76837845da34f666b91e7b1a282ab1d39d12b4))
- *(proxy)* Flush L4 stream writes and disable Pingora L4 write buffering - ([4e3977f](https://github.com/vicanso/pingap/commit/4e3977f002f62ffeb9f4a58f7d3c8ed04c083f86))
- *(reload)* Ignore certificate remark in ACME restart check and add server remark reload tests - ([0894e0f](https://github.com/vicanso/pingap/commit/0894e0f582989d2002e5f7f38e471e47423a629d))
- *(upstream)* Use independent weighted sampling in P2C least_conn - ([d385c14](https://github.com/vicanso/pingap/commit/d385c146947035ad66634e8e0d9bc0cb0b30db9d))
- *(upstream,plugin,imageoptim)* Restore missing test imports and use AtomicUsize::try_update - ([ad8fe28](https://github.com/vicanso/pingap/commit/ad8fe28458ddcb200de9e7ec0c57cec078023ede))
- *(version)* Set package version from binary crate on startup - ([014d6b7](https://github.com/vicanso/pingap/commit/014d6b7f086d4c9efd6edb4ef6200f290d316058))
- *(web)* Disable dirty navigation guard in read-only ExForm - ([3b8c7cf](https://github.com/vicanso/pingap/commit/3b8c7cfd702f5c57465150ea53eeee51121b6932))
- Enforce retry budgets, sync hot-reload fields, isolate OTel propagators, and harden cache/JWKS - ([a82fb69](https://github.com/vicanso/pingap/commit/a82fb696eee9b16fe0ae35f978b7883a2a33d960))

### 📚 Documentation

- *(admin)* Reflect secret masking for read-only accounts and tokens - ([98b5edf](https://github.com/vicanso/pingap/commit/98b5edf2aaeb1255bff1657901f2b8fbd4e16209))
- Complete pre-release upgrading, admin API, config, and example docs - ([6832d4d](https://github.com/vicanso/pingap/commit/6832d4d59e99630e724376f0a622f85ac6dc61dc))

### ⚡ Performance

- *(cache)* Scale memory cache safely, partial-select disk eviction, and unlock init - ([321e45d](https://github.com/vicanso/pingap/commit/321e45d37ddb92b096bd3d808718c5c227dc716c))
- *(core,location,performance,proxy)* Optimize request hot path and expose keepalive_request_limit - ([3a9bc40](https://github.com/vicanso/pingap/commit/3a9bc408320dd5ca49a84aad53019c146ae39e88))
- *(core,upstream,logger)* Eliminate hot-path allocations, cache transparent DNS, and memoize RFC3339 timestamps - ([d6b3822](https://github.com/vicanso/pingap/commit/d6b38221b9f6a8625ee0dd34b62c803711d0506d))
- *(imageoptim)* Use bounded rayon pool, cap in-flight conversions, and avoid pixel copies - ([d9ed6aa](https://github.com/vicanso/pingap/commit/d9ed6aa1f668689b9fa7f2d73628a10b5c97434a))
- *(plugin)* Stream literal sub_filter and bound buffered body memory - ([6cd1041](https://github.com/vicanso/pingap/commit/6cd10411f414302257a2bf2cfb8a2114644cae70))
- *(proxy,upstream)* Inline proxy protocol header, p2c least_conn, and non-blocking log drop - ([2e87d4a](https://github.com/vicanso/pingap/commit/2e87d4a7d2c9447cb106969dae5b6591a994c6b6))
- *(upstream)* Default max_h2_streams to 100 for HTTP/2 multiplexing - ([ac462c4](https://github.com/vicanso/pingap/commit/ac462c482292de69f01ce7a92ee94cd553201a22))
- Shard Prometheus histograms, stream FileCache misses, and trim proxy hot-path allocations - ([cb251ab](https://github.com/vicanso/pingap/commit/cb251ab9ea39ddfca84594bfa6e794da42e5abe8))
- Shard hot-path counters, optimize FileCache I/O, and streamline L4/plugin execution - ([8213a43](https://github.com/vicanso/pingap/commit/8213a4397ff291dca79d5c172deba92fbbce81c6))

### 🧪 Testing

- *(core,upstream,cache,plugin)* Add P1 concurrency, drain, eviction, and preset regression tests - ([996c6cb](https://github.com/vicanso/pingap/commit/996c6cb89abadf911f1d7010974992381beccd1c))
- *(e2e,ci)* Cover readonly masking, importers, save-conf, web lint, and rustls E2E - ([1e2ee52](https://github.com/vicanso/pingap/commit/1e2ee5222edded155e6b794e52d7e3d7671a9050))
- *(etcd)* Add live etcd lock contention and multi-node cache purge sync tests - ([a6caa8e](https://github.com/vicanso/pingap/commit/a6caa8e2eac2fddcf67d1e019068cda396daffea))
- *(tls,proxy,discovery)* Add ALPN-01, optional mTLS, PP2 SSL TLV, and Docker socket tests - ([985a28a](https://github.com/vicanso/pingap/commit/985a28aac0deef55724422d137f7a3e308727ab7))
- *(upstream)* Update proxy protocol idle_timeout assertion to 60s default - ([9503d4f](https://github.com/vicanso/pingap/commit/9503d4f6d7e39cdeffdbb6814842d0b418a718e5))

### ⚙️ Miscellaneous Tasks

- *(proxy)* Simplify request plugin boolean return for clippy - ([9d18375](https://github.com/vicanso/pingap/commit/9d18375a0c7a577a696626e6b31ead2aa87d6f76))
- *(release)* Add rolling nightly prerelease workflow and installer support - ([673adb6](https://github.com/vicanso/pingap/commit/673adb6c6570e3692545264635330608cb920ccf))
- *(security)* Replace humantime and chrono, and update libz-sys (#284, #285, #286) - ([9e326a1](https://github.com/vicanso/pingap/commit/9e326a19c519abbc8eee0b70cdfa01f7802588ee))
- *(workflows)* Pass GITHUB_TOKEN to setup-protoc to avoid API rate limits - ([6621b9b](https://github.com/vicanso/pingap/commit/6621b9b82d91cad4ef320ce670f9eb15517dd924))
- Version 0.16.3 - ([b78de02](https://github.com/vicanso/pingap/commit/b78de024742c5918b8c3b95595b1d1c325b7e96c))
- Install libprotobuf-dev alongside protobuf-compiler - ([8df5d17](https://github.com/vicanso/pingap/commit/8df5d1794ac25a99edf5513659840e7c988955e8))

## [0.16.2](https://github.com/vicanso/pingap/compare/v0.16.1..v0.16.2) - 2026-11-08

### ⛰️  Features

- *(proxy)* Add server `strict_sni` (421 Misdirected Request) and `tls_server_name` ([#279](https://github.com/vicanso/pingap/issues/279)) - ([1779a39](https://github.com/vicanso/pingap/commit/1779a395ecc2f2cce639654facf31dc3573b77ad))
- Accept unix sockets for static upstreams and listeners - ([8ba9556](https://github.com/vicanso/pingap/commit/8ba95567f5967417b15cc9941cd40e5ee60c840c))

### 🐛 Bug Fixes

- *(compression)* Finish brotli streams that pingora leaves open ([#256](https://github.com/vicanso/pingap/issues/256)) - ([0f7a981](https://github.com/vicanso/pingap/commit/0f7a981b6943b949810a18e52896e979ee8b95c6))
- *(plugin)* Refuse a plugin category that is already registered - ([8082ab8](https://github.com/vicanso/pingap/commit/8082ab84b62d5d758662f2bd54e825ec093bea75))
- Match an ipv4-mapped prefix as the ipv4 network - ([22d4196](https://github.com/vicanso/pingap/commit/22d4196aefe688efcf2d86ca9cb4597770e972e9))

### 🚜 Refactor

- *(acme)* Register each DNS provider once - ([73a5a61](https://github.com/vicanso/pingap/commit/73a5a61d562cc2601b05bb786b21694bc684deb6))
- *(web)* Restyle the admin as a framed sheet - ([a074e62](https://github.com/vicanso/pingap/commit/a074e625c0603b025df103d7ef107be6642c1213))
- Start the control panel with the same server construction - ([1b2a61c](https://github.com/vicanso/pingap/commit/1b2a61c6dce2e1c8756bbcdf9fe0de18758b03d0))
- Register plugins without ctor; workspace lints for the style rules - ([c23b491](https://github.com/vicanso/pingap/commit/c23b491d5890e8177d7fb75bdb7cf5104b85f2e4))
- Follow more of the Google Rust style guide - ([a32a248](https://github.com/vicanso/pingap/commit/a32a2484626550e2171b57c38fc9c56258098128))

### 📚 Documentation

- Link the CLA by full URL in the pull request template - ([3afbbd0](https://github.com/vicanso/pingap/commit/3afbbd06e67d142074a312f96db2df7286a41f1f))
- Correct steps, examples, and the module graph - ([821cd87](https://github.com/vicanso/pingap/commit/821cd874f80c1e295eb8daac3f29c6000ef25b03))
- Rename CLAUDE.md to AGENTS.md - ([f734d49](https://github.com/vicanso/pingap/commit/f734d49f46eb2b115c69c84cba78dc03de64a873))
- Changelog - ([a9d4358](https://github.com/vicanso/pingap/commit/a9d435836f47843c8edccfad56801dfa7a269915))

### ⚡ Performance

- *(proxy)* Call plugins only at their step, and weigh cache meta - ([fa786da](https://github.com/vicanso/pingap/commit/fa786dac84018050e8bd3d348ba60c3e8ff5a13e))

### 🧪 Testing

- *(acme)* Cover the dns providers that had no tests - ([847b2c7](https://github.com/vicanso/pingap/commit/847b2c76f204c3f97c4905c0c6faf9de9cf8c706))
- *(cache)* Cover error text, max size edges, and seek bounds - ([ad723cd](https://github.com/vicanso/pingap/commit/ad723cd4183cb401ed3b65b8b4948de73a4451ee))
- *(certificate)* Cover a blank tls setting - ([4b618d3](https://github.com/vicanso/pingap/commit/4b618d33a45e2dd545a5418a1f57183b4a996f61))
- *(config)* Cover category names, duplicate blocks, and separation - ([c6c2ff0](https://github.com/vicanso/pingap/commit/c6c2ff05288ab53603289125c77c9650a9d645a4))
- *(core)* Cover notification, identity, and service edges - ([3ab963e](https://github.com/vicanso/pingap/commit/3ab963ed14db806a7ebdad6f2104b37ef765277f))
- *(discovery)* Cover default ports, dns servers, and docker ports - ([e1da37e](https://github.com/vicanso/pingap/commit/e1da37e310c28f1ffd8d77276a9f9ea00b105012))
- *(e2e)* Allow one dropped request per hand-over - ([cfdf5f7](https://github.com/vicanso/pingap/commit/cfdf5f763010492f63b9b1170b5d0ee51b5ecf88))
- *(health)* Cover url edges, peer options, and status callbacks - ([cf1bbd0](https://github.com/vicanso/pingap/commit/cf1bbd09795e51ed93548b4e11eb61c072fa2728))
- *(location)* Cover a regex that does not compile - ([f22406b](https://github.com/vicanso/pingap/commit/f22406b2e3c139f423aad2be6a9a9e9ab078130e))
- *(logger)* Cover a level that is not one - ([38fccbc](https://github.com/vicanso/pingap/commit/38fccbcc5d18e9d2338f80fbac9fde4b9ef2c923))
- *(otel)* Cover compression, propagator flags, and defaults - ([acb7e44](https://github.com/vicanso/pingap/commit/acb7e44c8605cf3230b726bdb1a2685e110952cd))
- *(proxy)* Cover tracing when no provider is set - ([3e15733](https://github.com/vicanso/pingap/commit/3e15733889c323278b25c2b5af05a2080fa7d0d5))
- *(pyroscope)* Cover a url that does not parse - ([20e0f6c](https://github.com/vicanso/pingap/commit/20e0f6cacee49c4e2785b9adca523ad1aaf4f6c0))
- *(sentry)* Cover the dsn and the options left at their defaults - ([5f35f5c](https://github.com/vicanso/pingap/commit/5f35f5c04282b5fc62ebb851019597a57cde180b))
- *(util)* Cover pem, paths, ip networks, and aes edges - ([8d7f1dd](https://github.com/vicanso/pingap/commit/8d7f1dd3f4734dee84bd58a0a87f4a947a173494))
- *(webhook)* Cover a quiet url and a batch of one - ([ca37d18](https://github.com/vicanso/pingap/commit/ca37d181c6501789cc1d51d2f644b0ff3a93a1a2))

### ⚙️ Miscellaneous Tasks

- *(security)* Fix RustSec advisories, hold tokio below 1.54 - ([6e565ab](https://github.com/vicanso/pingap/commit/6e565ab92668a27e49549d436bc87bfd389e6d43))
- Drop the unused FullyReplaced response result - ([1bf8979](https://github.com/vicanso/pingap/commit/1bf89795ac3258dada10deaa645a002a5787e02c))

## [0.16.1](https://github.com/vicanso/pingap/compare/v0.16.0..v0.16.1) - 2026-10-19

### ⛰️  Features

- *(plugin)* Bound dry-run logging, warn about JA4 plugins without ja4 - ([4d7354f](https://github.com/vicanso/pingap/commit/4d7354fccbd4473795bd1d9649530bbfc8eb7b04))
- *(plugin)* Limit by JA4 fingerprint, ja4_restriction, dry_run mode; upstream first body time - ([bf4a89c](https://github.com/vicanso/pingap/commit/bf4a89c825d2a791fe9dd92fca15d8cbb2853b1e))
- Tell a start after an abnormal exit - ([1158043](https://github.com/vicanso/pingap/commit/1158043236933e12c7bf9e6411de221ed5537ebc))
- Mirror status comparison, fallback upstream, traffic dashboard - ([f1d3d86](https://github.com/vicanso/pingap/commit/f1d3d866057e97811f6d8121a67528214053bad7))

### 🐛 Bug Fixes

- *(deps)* Pyroscope 2.1.2, for ruzstd 0.9.1 ([#249](https://github.com/vicanso/pingap/issues/249)) - ([e7bbe0f](https://github.com/vicanso/pingap/commit/e7bbe0fb1c89d0bad3ab647197e007ea4a6f7ace))
- Follow-ups of the fallback upstream, mirror compare and JA4 checks - ([fe23121](https://github.com/vicanso/pingap/commit/fe2312116e50e2d20507aafd5774ac69583eebb6))

### 🚜 Refactor

- Drop the copyleft dependencies imagequant and dirs ([#248](https://github.com/vicanso/pingap/issues/248)) - ([ee19a67](https://github.com/vicanso/pingap/commit/ee19a675bcbcd2f0399ced453df2192b0d989be4))

### ⚙️ Miscellaneous Tasks

- *(security)* Rustls 0.23.46 and audit-ignore RUSTSEC-2025-0134 - ([12f67c3](https://github.com/vicanso/pingap/commit/12f67c34edf3235fac27698116bfd3ba7be47952))
- *(security)* Audit ignore RUSTSEC-2024-0449; bump quinn-proto to 0.11.18 - ([3bf09ee](https://github.com/vicanso/pingap/commit/3bf09ee149834fac7cdf811243b5d8716c0707f4))
- Version 0.16.1 - ([695538b](https://github.com/vicanso/pingap/commit/695538b2745dcf9df812d2fa8f2e4ad8c7cbb1fb))

## [0.16.0](https://github.com/vicanso/pingap/compare/v0.15.0..v0.16.0) - 2026-10-12

### ⛰️  Features

- *(install)* Optional systemd service, stop the unit with SIGTERM - ([35caf86](https://github.com/vicanso/pingap/commit/35caf86188c2195082de3d42690d0eda5bf04f72))
- *(logger)* JSON access log, stdout/stderr and remote syslog targets - ([7058b1c](https://github.com/vicanso/pingap/commit/7058b1ce7cbf769b5c026ea89030dae4ccfb89bf))
- *(upstream)* Send the PROXY protocol header to backends - ([af17765](https://github.com/vicanso/pingap/commit/af177659658fb929b9a69f694a4178be6047675c))
- *(webhook)* "*" in webhook_notifications is every category - ([424fd80](https://github.com/vicanso/pingap/commit/424fd8015ec7f2adf8c927ac3a698b9760fb6feb))
- *(webhook)* Notifications to ntfy - ([98f2bff](https://github.com/vicanso/pingap/commit/98f2bfff5314fca56469b117e122598102f2a63d))
- A name and labels for a deployment, in notifications, access log and traces - ([f803780](https://github.com/vicanso/pingap/commit/f803780ed25d4414c1601aa41504b3e3d0718990))
- Add expect_body health checks, config history for every file layout, more accounts for --admin - ([d26b403](https://github.com/vicanso/pingap/commit/d26b4032cf2905e18e62710b939fb0c35ea8088c))
- Add DNS SRV discovery, RSA+ECDSA certificate pairs, OCSP stapling and the oidc plugin - ([77ba8bf](https://github.com/vicanso/pingap/commit/77ba8bfebe658827a7bff92acfd05068eb8bb954))
- Add PROXY protocol, least_conn and fail_open, ACME directory and EAB, etcd over TLS, admin roles and API tokens - ([688c6c6](https://github.com/vicanso/pingap/commit/688c6c6214292b19f91379d967123bf219ea1de5))
- Add cache controls, hashed basic auth, access log filters, upstream and listener mTLS - ([9913d01](https://github.com/vicanso/pingap/commit/9913d01b8f24f009d42158a7315ca756e90ed7d5))
- Add jwt claim rules, compression types and skip, $ENV/$FILE config references, --diff, more metrics - ([e058074](https://github.com/vicanso/pingap/commit/e058074a436dfeef1a81a8d786921450180f5c44))
- Add maintenance and health plugins, redirect rules, cors origin list, forwarded headers behind trusted proxies - ([4b51d32](https://github.com/vicanso/pingap/commit/4b51d32de44a0cdee9f9693bb30535fe520023e1))
- Add request_headers and uri_block plugins, directory fallback, limit quota headers, strict mode - ([7909f94](https://github.com/vicanso/pingap/commit/7909f94a4ead81fb518055d21d36b9201601427d))

### 🐛 Bug Fixes

- *(acme)* Go on with a challenge record that is already there - ([8852b92](https://github.com/vicanso/pingap/commit/8852b92a9e91562ba6895551519dda8dddd87017))
- *(acme)* Bound CA requests, accept ready orders, fix DNS zones - ([b29acc1](https://github.com/vicanso/pingap/commit/b29acc179fb56fbc20687aa363821decc7c21583))
- *(plugin)* Redirect port, jwt nbf, stacked limits and body filters - ([e034c14](https://github.com/vicanso/pingap/commit/e034c140e562ba7c10ea3a774ce6c4218c5508ae))
- *(proxy)* Keep private responses out of the cache, harden error pages - ([ec13ba2](https://github.com/vicanso/pingap/commit/ec13ba29db739339c7052a2b75e44de154da2499))
- No hand-over restart from a foreground process; releases start as drafts - ([e4bc1be](https://github.com/vicanso/pingap/commit/e4bc1bea03bbc873759005b086a37174815a8e71))
- Say what waits for a restart, and keep a restart from ending with no process - ([598464b](https://github.com/vicanso/pingap/commit/598464b1aa1043ac69a4de0a56cd0c6192361def))
- Compression and cache seams, in-flight gauge, client aborts, log level default - ([b7fe521](https://github.com/vicanso/pingap/commit/b7fe52110f6ff4c4db990d76b600294b0a131bd8))
- Control panel trusted proxies, cache skip, stray config files, match_query, location metrics - ([f6070b3](https://github.com/vicanso/pingap/commit/f6070b3b48c9cd5c652be51a683178cc65bd3d9e))
- Tighten jwt leeway, admin token and certificate listing, forward_auth headers - ([fc86a38](https://github.com/vicanso/pingap/commit/fc86a387652901298d781ea06a12f5ba8995d8d9))
- Resolve suspected issues in acme, cache, reload and plugins - ([e3aeab2](https://github.com/vicanso/pingap/commit/e3aeab276a6f0a1e936604b3f3827d3993d47f85))
- Harden metrics, rewrite, jwt expiry, admin and certificate reload - ([56ee9ed](https://github.com/vicanso/pingap/commit/56ee9ed9dcbede050d7d30cf0d0d53718ddbcaba))
- Harden ip-based plugins, rate limit, config warnings and secrets - ([2e43876](https://github.com/vicanso/pingap/commit/2e43876269fb8f724d50c00dce468f541c0ee371))
- Close bugs across admin, config, proxy and plugins - ([2d895b2](https://github.com/vicanso/pingap/commit/2d895b212a48ab70558dcdd07b7b584188249f50))
- Close the last two access-control gaps - ([a8d8196](https://github.com/vicanso/pingap/commit/a8d8196cfad167b0cce99be227b349f3551ae32a))
- Low-severity findings across plugins, logging and restart - ([8aa7f85](https://github.com/vicanso/pingap/commit/8aa7f8532333f46e4b2c9b5127cafbd8df3e386e))
- Config storage, cache purge and upstream validation - ([4b40236](https://github.com/vicanso/pingap/commit/4b4023625fd2e30f00fed42e14158294eb971386))
- Catch config values that only failed at runtime - ([dc2a540](https://github.com/vicanso/pingap/commit/dc2a540e142bd819306324847cf8e7447ad8a2bf))
- Close three access control gaps - ([fd6fe1a](https://github.com/vicanso/pingap/commit/fd6fe1a32d0ef5758fcae2df0fa1008c9a464bba))
- Follow-up fixes from the review of the severe findings - ([44e75ed](https://github.com/vicanso/pingap/commit/44e75ed594acebc96290a8ed8ae3d1cb8219ead2))
- Close the 16 severe findings of the code review - ([cc2e68a](https://github.com/vicanso/pingap/commit/cc2e68a085238da67df5cfef596f61f5ab55425f))

### 📚 Documentation

- Shorter readme, lead with what sets pingap apart - ([26bb6ff](https://github.com/vicanso/pingap/commit/26bb6ff0428ea1a9763d068230cb587fa80156a2))
- Upgrading from 0.15 to 0.16 - ([b36d34b](https://github.com/vicanso/pingap/commit/b36d34bfc9d37aee93c32b3e678d746faf3db18f))
- Welcome pull requests, animated diagrams in the readme - ([24a2213](https://github.com/vicanso/pingap/commit/24a22135fcd379e84eb5198441196137a29d5d7b))

### ⚡ Performance

- Cut hot-path costs in error pages, cache eviction, access log, acme and reload - ([2a5ca4c](https://github.com/vicanso/pingap/commit/2a5ca4c03ef8d5bfdd025e11d95bd1bfbf7a3be9))
- Cut per-request lookups and unblock health checks - ([5c04e35](https://github.com/vicanso/pingap/commit/5c04e357b84ba5ff87a4b26f201e255b118cbc03))

### ⚙️ Miscellaneous Tasks

- *(cache)* Replace deprecated AtomicU64::fetch_update with update - ([624b7f1](https://github.com/vicanso/pingap/commit/624b7f13f1d094973229c74a078f7416346f27df))
- Check the Windows build on every push and pull request - ([d808572](https://github.com/vicanso/pingap/commit/d80857244ceca9bb131f0b43af0d72bf3bd2e10b))
- End-to-end checks, admin form coverage, i18n key parity - ([74250fa](https://github.com/vicanso/pingap/commit/74250fa5d4b4c74af74797107f05080b90317914))
- Replace free-disk-space and docker-run-action with shell steps - ([f687924](https://github.com/vicanso/pingap/commit/f68792428c7c3e866e22ad096a8641787c7cc2e0))
- Narrow where the GITHUB_TOKEN can be read - ([23710b9](https://github.com/vicanso/pingap/commit/23710b98cd02e5d630d5915ca9b2143760a62d99))
- Require the CLA box to be ticked on pull requests - ([3743209](https://github.com/vicanso/pingap/commit/37432094d56604c344bfa8c303f70925fda0a368))

### Build

- Add a distroless image variant - ([65c10e8](https://github.com/vicanso/pingap/commit/65c10e8ebbe2832cb0de51a6a31763f21e3c6493))
- Run the Docker image on the builder's Debian release - ([a47888f](https://github.com/vicanso/pingap/commit/a47888f4e75e95fea6efc698ada7e1e772e6a1f9))

## [0.15.0](https://github.com/vicanso/pingap/compare/v0.14.3..v0.15.0) - 2026-10-01

### ⛰️  Features

- *(cache)* Support stale revalidation - ([cdd2262](https://github.com/vicanso/pingap/commit/cdd22621185b558db4f02668b411de96d2e99764))
- *(plugin)* Block client IPs after repeated basic_auth failures - ([a8f700e](https://github.com/vicanso/pingap/commit/a8f700e0c30d6460dbb935eedd56fab0060d1236))
- *(proxy)* JA4 TLS client fingerprint as $ja4 and {:ja4} ([#232](https://github.com/orhun/git-cliff/issues/232)) - ([ab8b1c4](https://github.com/vicanso/pingap/commit/ab8b1c4170ace78be1efcd2b11cfbdabd5d8c1c1))

### 🐛 Bug Fixes

- *(acme)* Reuse the ACME account, sweep manual TXT entries, correct DNS provider details - ([67d738c](https://github.com/vicanso/pingap/commit/67d738c648ba1507fe516b2e9e2337e71ab05a0c))
- *(cache)* Refresh h2 stale entries inline - ([e1ec42c](https://github.com/vicanso/pingap/commit/e1ec42ca3713c8bc3cefa7897cd5bbb438894b0c))
- *(plugin)* Close auth and CORS holes, validate config, faster hot paths - ([015d3f3](https://github.com/vicanso/pingap/commit/015d3f3d4ca86448c7ca351978094fe2761b95a8))
- *(proxy)* Keep location counters straight, classify downstream errors - ([e5ed818](https://github.com/vicanso/pingap/commit/e5ed81816793cecf1a3da4e9aaa86e8732aa3b9e))
- *(upstream)* Make an upstream's first health check round decisive - ([adc8433](https://github.com/vicanso/pingap/commit/adc8433bec766e9c5bb843f202b347896e6f88d6))
- Fix tls handshake ([#231](https://github.com/orhun/git-cliff/issues/231)) - ([9e15edd](https://github.com/vicanso/pingap/commit/9e15edd56d3d21a6fd2d81f9cebee68faf92af8a))

### 📚 Documentation

- *(proxy)* Move the error template placeholders into a code block - ([170c677](https://github.com/vicanso/pingap/commit/170c6770b657bf764a5a3aa3124e72498cbf63bc))
- Align webhook, TLS, geo and sentry notes with current behaviour - ([ffac153](https://github.com/vicanso/pingap/commit/ffac153053b2af95e5c8a713073a738a88219bc9))
- Document the access log context keys and how to log JA4 - ([d9f1952](https://github.com/vicanso/pingap/commit/d9f1952db539a35dc591d32946a93c7c7e0e88db))

### ⚡ Performance

- *(certificate)* Reuse unchanged certificates on reload, fail on bad TLS settings - ([f44ca39](https://github.com/vicanso/pingap/commit/f44ca39841d22cd5bdc48ec103434e07143ccd1b))
- *(location)* Plain match for capture-less regexes, single-pass rewrite - ([5762a1a](https://github.com/vicanso/pingap/commit/5762a1af4502f88e7bb3e15c19c4971351c3e779))
- *(performance)* Cache process info, stop leaking metric labels, count every request - ([99705eb](https://github.com/vicanso/pingap/commit/99705eb56cbed32b2f758e63e53d579dc4a33556))
- *(proxy)* Parse the error template once, trim listen addresses, drop dead config code - ([add2fab](https://github.com/vicanso/pingap/commit/add2fab4cdf9e76ec6b368eb5599a66358357f49))

### ⚙️ Miscellaneous Tasks

- *(cache)* Link upstream pingora h2 swr issue - ([6c9fac0](https://github.com/vicanso/pingap/commit/6c9fac0a077b92c28e3a6bb2e325e433c9a67166))
- *(plugin)* Drop the unused substring dependency - ([71c4aa9](https://github.com/vicanso/pingap/commit/71c4aa98aadecb36ca2d66bb60f58dd03be6d924))
- Version 0.15.0 - ([f84c298](https://github.com/vicanso/pingap/commit/f84c298a17cb33b3ab9537313a96d8c8ab27b374))
- Let typos accept pingora's esource - ([f5ee7ef](https://github.com/vicanso/pingap/commit/f5ee7ef020ba55b1338cf1896700a9dd55aa4eab))
- Adjust change swap space - ([cc6888a](https://github.com/vicanso/pingap/commit/cc6888af4ba655362b9e394b536958be29529853))

### Build

- Move the Docker image to node 24 and rust 1.98.1 - ([50e7cb6](https://github.com/vicanso/pingap/commit/50e7cb6c4e1e49d44d036bc3760f3582925ebc74))

## [0.14.2](https://github.com/vicanso/pingap/compare/v0.14.1..v0.14.2) - 2026-09-12

### ⛰️  Features

- *(webhook)* Hot-reload webhook settings under autoreload/autorestart - ([bb5b222](https://github.com/vicanso/pingap/commit/bb5b222c90fc5a23dc0ca0f9dc6da59b1b744b6e))

### 🐛 Bug Fixes

- *(tls)* Harden openssl/rustls backend split and surface it in admin - ([6d601b9](https://github.com/vicanso/pingap/commit/6d601b93d97455ba053ada4257e9d1c4d6085156))
- *(web)* Keep admin form saves from dropping or rewriting config - ([f9e5a02](https://github.com/vicanso/pingap/commit/f9e5a022d6047de8889bdced1a8bf6ece0597c4d))

### 🚜 Refactor

- *(web)* Densify admin forms and hide empty certificate noise - ([8d8e7e5](https://github.com/vicanso/pingap/commit/8d8e7e52d0cd7ee373957745d0189d3cd243517d))

### 📚 Documentation

- *(tls)* Sync proxy/certificate/admin docs with rustls validation - ([679f081](https://github.com/vicanso/pingap/commit/679f08150b8fe8a435d8505e9b44014ffe2aecf6))

### ⚙️ Miscellaneous Tasks

- *(docker)* Publish a rustls-full image variant - ([69f4a8a](https://github.com/vicanso/pingap/commit/69f4a8ad7a2a8551d55087ae3a797b064512b540))

### Build

- *(deps)* Move pingora from the main git pin to crates.io 0.9.0 - ([2d5be1d](https://github.com/vicanso/pingap/commit/2d5be1debdf76a7346563bd2c33cf01c120a5f59))
- *(deps)* Bump docker/login-action from 3 to 4 - ([a693c36](https://github.com/vicanso/pingap/commit/a693c367355b862c37df1f0e2f900e98904c354b))
- *(deps)* Bump actions/checkout from 4 to 7 - ([b150d47](https://github.com/vicanso/pingap/commit/b150d4723a5cfe2d7cfc43828eb8efbf01a5db0d))
- *(deps)* Bump actions/setup-node from 4 to 7 - ([fa8a0b9](https://github.com/vicanso/pingap/commit/fa8a0b96aaa8518a72f1718d6d1682bfdb3ce8bc))
- *(deps)* Bump actions/deploy-pages from 4 to 5 - ([19a016a](https://github.com/vicanso/pingap/commit/19a016a92883b37e174e2db5ee9eb686d8d222fd))

## [0.14.0](https://github.com/vicanso/pingap/compare/v0.13.10..v0.14.0) - 2026-09-06

### ⛰️  Features

- *(cache)* Honour the origin's Vary header through cache_vary_filter - ([9a7a5dc](https://github.com/vicanso/pingap/commit/9a7a5dc0a93442d88ade12d8eef13f60ef4423b1))
- *(health)* Add ws:// and wss:// WebSocket health checks - ([e07b813](https://github.com/vicanso/pingap/commit/e07b813b5c8603d7497019277e3e152de4733034))
- *(metrics)* Export backend refresh timings and keep-alive pool evictions - ([bd1915e](https://github.com/vicanso/pingap/commit/bd1915e292d238409bf773d6fac0a2a4487270fa))
- *(restart)* Hand over on readiness reported by the new process - ([b8dfc5c](https://github.com/vicanso/pingap/commit/b8dfc5c7b95eb219a02fd780e3a11c90ebad1d15))
- *(server)* Expose pingora's TLS and connect offload thread pools - ([8dfa6d1](https://github.com/vicanso/pingap/commit/8dfa6d1e2e9361caf5987844be0b9190588f1302))
- *(server)* Expose downstream HTTP/2 SETTINGS per listener - ([5df838d](https://github.com/vicanso/pingap/commit/5df838d5ff2d8b715723701279f6aed5cda6c2e0))
- *(timing)* Take handshake durations and keepalive reuse from pingora - ([90a41cc](https://github.com/vicanso/pingap/commit/90a41cc9fc43d810a5f2dc7fa0b3ba4b43fdecbc))
- *(tls)* Make the TLS backend selectable, openssl by default - ([3e4efff](https://github.com/vicanso/pingap/commit/3e4efff0d338478df77d27bb6fbe867662435381))
- *(upstream)* Per-upstream CA bundle and HTTP/2 flow-control windows - ([aaff14f](https://github.com/vicanso/pingap/commit/aaff14f9e6509e0c019ac75b9b566cf95cc93f6d))
- *(upstream)* Expose pingora's request-header policy per upstream - ([d1a98cc](https://github.com/vicanso/pingap/commit/d1a98cc72d0525bfc1e1e7d731606cb029bf30c0))
- Expose blocking thread limit, cache lock retries and h1 pipelining - ([eff206f](https://github.com/vicanso/pingap/commit/eff206f7398b38eb2bc58a9a95f3db8b218d9b3b))

### 🐛 Bug Fixes

- *(deps)* Bump h2 past the empty-DATA-frame advisory - ([1e33b39](https://github.com/vicanso/pingap/commit/1e33b39c3efd2d74de27832bc60c95cec05bc969))
- *(proxy)* Answer 404 when no location matches - ([8d3774e](https://github.com/vicanso/pingap/commit/8d3774e3e217bc0a9145066a01431b43ee05abe6))
- *(web)* Make two unreadable states in the console readable - ([4720b1c](https://github.com/vicanso/pingap/commit/4720b1c9494ac75f8f51fd3fe1a0e0fd1e56cc9e))

### 🚜 Refactor

- *(web)* Polish admin console empty states, search, and routing - ([8355f94](https://github.com/vicanso/pingap/commit/8355f94ec7328d1cf89ba7386bc74545664c4c39))

### ⚙️ Miscellaneous Tasks

- *(release)* Publish rustls-full Linux builds for x86_64 and aarch64 - ([e10519d](https://github.com/vicanso/pingap/commit/e10519d1dd5322fbf99ad2450ced4c49764b93a8))
- Run the test gate on pull requests - ([d90c55f](https://github.com/vicanso/pingap/commit/d90c55f944f033422af480eecce96d8d6328e716))

### Build

- *(deps)* Bump docker/build-push-action from 6 to 7 - ([ccb8b24](https://github.com/vicanso/pingap/commit/ccb8b24bebfbe5225a17216b9b21466ffb970638))
- *(deps)* Bump actions/upload-pages-artifact from 3 to 5 - ([1aa7c34](https://github.com/vicanso/pingap/commit/1aa7c34c9675b1320744443d731c87e8a3b4de78))
- *(deps)* Bump actions/stale from 9 to 11 - ([3e93986](https://github.com/vicanso/pingap/commit/3e939860cbc2cc831d655c38c113d8ff25500c25))
- *(deps)* Bump docker/setup-buildx-action from 3 to 4 - ([f9123d9](https://github.com/vicanso/pingap/commit/f9123d9ab97a8f12ce610020276fc8b993d2b055))
- *(deps)* Bump actions/configure-pages from 5 to 6 - ([cf91c00](https://github.com/vicanso/pingap/commit/cf91c0060bf762f246462b3c3e1edcdda72a9785))
- Move to pingora main, raise MSRV to 1.96, refresh deps and release toolchain - ([19b1276](https://github.com/vicanso/pingap/commit/19b12768343e99d97a869b104d44bb4afb680164))

## [0.13.10](https://github.com/vicanso/pingap/compare/v0.13.9..v0.13.10) - 2026-08-29

### 🐛 Bug Fixes

- Fix cargo fmt - ([b322296](https://github.com/vicanso/pingap/commit/b32229657f7a331443a215f3869109649e6ff8f2))
- Unbreak the deb build and let it fail without sinking the release - ([f1d48c1](https://github.com/vicanso/pingap/commit/f1d48c125b502235bd9375b1445f51b19072726f))

### 🚜 Refactor

- *(web)* Rebuild the admin console around the request path - ([3f24018](https://github.com/vicanso/pingap/commit/3f24018c1e362ff905c9997f65aa6462bc07feb5))
- *(web)* Modernize admin console UX and fix basic auth polling - ([a112a8a](https://github.com/vicanso/pingap/commit/a112a8afa9c60309f39bc6517c6262fd5b89ae19))
- Enhance admin web - ([510c132](https://github.com/vicanso/pingap/commit/510c132466d0030cb4777794fbafbb69d7f9f70b))

### ⚡ Performance

- *(core)* Cut request-path allocations in headers, TLS digest, and limits - ([51a6afc](https://github.com/vicanso/pingap/commit/51a6afca28a3395ab5f85645cd3da2037988efe8))

## [0.13.9](https://github.com/vicanso/pingap/compare/v0.13.8..v0.13.9) - 2026-08-08

### ⛰️  Features

- Publish deb packages for linux releases ([#12](https://github.com/orhun/git-cliff/issues/12)) - ([ab4c377](https://github.com/vicanso/pingap/commit/ab4c3775e40429af08432ad36fe4d3c6a327ab57))
- Live dashboard, unsaved-changes guard and a route error boundary - ([0cc7bc7](https://github.com/vicanso/pingap/commit/0cc7bc74afddd9816d318bb661f98880ce8a22c4))
- Browse config entities as a list, then edit one - ([a030730](https://github.com/vicanso/pingap/commit/a030730673c589b3c60361eb782e99a46199fd08))
- Redesign the web admin UI - ([db1ab2e](https://github.com/vicanso/pingap/commit/db1ab2ead3e81a3b72ac121b973c983c2bd7651d))

### 🐛 Bug Fixes

- Run location plugins on upgrade requests ([#215](https://github.com/orhun/git-cliff/issues/215)) - ([29373ca](https://github.com/vicanso/pingap/commit/29373caaed1252e0162af8ed41b5dae58bc1c1ba))

### ⚙️ Miscellaneous Tasks

- Clear the security audit - ([12812d4](https://github.com/vicanso/pingap/commit/12812d4308f02ecf30510957c0b040d5d015f134))

## [0.13.8](https://github.com/vicanso/pingap/compare/v0.13.7..v0.13.8) - 2026-08-01

### ⛰️  Features

- Purge a whole cache namespace with `PURGE /*` - ([e9f574f](https://github.com/vicanso/pingap/commit/e9f574f8531406372466c37f5dc089946d7fb691))
- Host-indexed routing, disk-budgeted cache, and honest upstream metrics - ([b4c8d88](https://github.com/vicanso/pingap/commit/b4c8d88fb5ffb680541f1f95aea560fe4ec55cc5))

### 🐛 Bug Fixes

- Clear the security audit, removing tldextract for psl - ([7480575](https://github.com/vicanso/pingap/commit/74805756a71eda64252568a9d66cd1157259fea3))
- Stop losing issued ACME certificates, and make every failure say why ([#213](https://github.com/orhun/git-cliff/issues/213)) - ([79a7bda](https://github.com/vicanso/pingap/commit/79a7bdab65ae29260b2d20b2704f7c1ded4fce64))
- Three defects found auditing the request path - ([0561611](https://github.com/vicanso/pingap/commit/056161144ef0fcceb034ca0e5a1973abd48d2d10))

### 🚜 Refactor

- Drop coarsetime, read the clock directly - ([099c0ce](https://github.com/vicanso/pingap/commit/099c0ce0339f04f5f9b1c6fa7dee1670a083ca92))

### 📚 Documentation

- Migrate GitHub Pages site from docsify to VitePress - ([80a13e4](https://github.com/vicanso/pingap/commit/80a13e4f766510e8ed4877197553dc3bc811b1af))

### ⚙️ Miscellaneous Tasks

- Update dependencies - ([9ad29ed](https://github.com/vicanso/pingap/commit/9ad29ed4cdb6302481a6266f00e6a2e731f3b6a2))

## [0.13.7](https://github.com/vicanso/pingap/compare/v0.13.4..v0.13.7) - 2026-07-27

### ⛰️  Features

- Start a proxy from the command line without a config file - ([800713b](https://github.com/vicanso/pingap/commit/800713b2ffee8ce86003f7a85360d034528c3ba8))
- Expose max_h2_streams for HTTP/2 upstreams - ([3c2d6a5](https://github.com/vicanso/pingap/commit/3c2d6a5281b13bd67b571cbb0995291bd64ec38c))
- Remote JWKS verification for the jwt plugin - ([c0554b2](https://github.com/vicanso/pingap/commit/c0554b2c82f5d90502a388b494bdc6d7ede55865))
- Header/query/cookie-based location routing - ([9c9cefe](https://github.com/vicanso/pingap/commit/9c9cefe6a92c12c7653b04e20318e2d41de34d74))
- JWT asymmetric verification with static public key - ([00272be](https://github.com/vicanso/pingap/commit/00272be03cfca48002bdcfd362c7d5d9d3dc80bb))
- Add forward_auth plugin (external/forward authentication) - ([2547af5](https://github.com/vicanso/pingap/commit/2547af58cf729e658299bd02d47b7da864e01083))
- Gate X-Forwarded-For with trusted_proxies - ([5d7123f](https://github.com/vicanso/pingap/commit/5d7123f2351da493326df49b28e779bc0300d9b7))

### 🐛 Bug Fixes

- Forward --threads to the process an auto restart spawns - ([6966238](https://github.com/vicanso/pingap/commit/6966238861e637b73015fdf9e321800a4597192e))
- Decide once whether a config path is a file or a directory ([#207](https://github.com/orhun/git-cliff/issues/207)) - ([6c36415](https://github.com/vicanso/pingap/commit/6c3641502a6a9dc19651886952b9a09ea1130267))
- Make a hot restart actually hand over, and stop hiding why it did not - ([8ea8cbd](https://github.com/vicanso/pingap/commit/8ea8cbd5c1bf8116061b58d35d005f1841727573))
- Turn six quietly-ignored plugin misconfigurations into errors - ([2f77bc9](https://github.com/vicanso/pingap/commit/2f77bc94537496479b6b86d5908964b986275266))
- Five smaller defects across redirect, cache, acme, jwt and compression - ([1a3899e](https://github.com/vicanso/pingap/commit/1a3899ed97c47a872f9f78d2e01f65916b4ca8bb))
- Repair the geo feature, an admin panic and jwt signing of error responses - ([e64ecb7](https://github.com/vicanso/pingap/commit/e64ecb78c82ebac3d47c97efed99a6c1a54ea8f5))
- Fix clippy - ([ebc4415](https://github.com/vicanso/pingap/commit/ebc4415bbe3d80bd534e7ead0c0d7db7a49ec356))
- Spawn new process before signaling old on auto restart - ([a5465a4](https://github.com/vicanso/pingap/commit/a5465a48eaae4eb00615f28fc5ae3cec526ad9ed))
- Make pingap-proxy/performance tracing features self-contained - ([8b193de](https://github.com/vicanso/pingap/commit/8b193deeb0aa4dd9465b5ccb57af6a300be18217))
- Serialize ConfigManager writes to prevent lost updates - ([6829191](https://github.com/vicanso/pingap/commit/6829191e217031e89ecd752cdc6cbb096646f9b5))
- Validate ACME http-01 challenge token before storage lookup - ([df397bd](https://github.com/vicanso/pingap/commit/df397bdf2dcc8ce485d4f9f7c2be817223c5799c))
- Reject path separators in config item names (traversal) - ([fa5f1e4](https://github.com/vicanso/pingap/commit/fa5f1e4e6848326eb0a99c6adda327dd7d3cbed4))
- Fix pingap core test - ([ebced87](https://github.com/vicanso/pingap/commit/ebced870f7d603ccea29bd9e8ee11545abd25d3a))
- Fix label of prometheus - ([25f21f4](https://github.com/vicanso/pingap/commit/25f21f42061946e7999fd34f9b903d12741bc4cf))

### 🚜 Refactor

- Constant-time compares, jwt alg allowlist, csrf underflow - ([04a6173](https://github.com/vicanso/pingap/commit/04a6173cda5835bee17f66eb22dad7a602b9a5a4))
- Share HCL/KDL→TOML assembly via config_convert module - ([45d5961](https://github.com/vicanso/pingap/commit/45d5961077a588399e9975349c7bdbe7bfe570d1))
- Replace per-plugin ctor boilerplate with register_plugin! macro - ([3d8a416](https://github.com/vicanso/pingap/commit/3d8a4164ce3f4e8860ac4baeccab2883b0e0a701))
- Clean up deps and remove plugin-path allocations - ([0f0ef2a](https://github.com/vicanso/pingap/commit/0f0ef2ab8d219f14bc8192934463cfd7720dcf74))
- Fmt code - ([f0a211d](https://github.com/vicanso/pingap/commit/f0a211d6febdd98aba532a97e98a2ca64715a421))

### 📚 Documentation

- Point at the real site url and record how to link to it - ([f8e3d2d](https://github.com/vicanso/pingap/commit/f8e3d2d5f86f39d3ce15671b5a34cc379b9a0753))
- Default GitHub Pages home to English docs - ([8644ccb](https://github.com/vicanso/pingap/commit/8644ccb029013c16402845e7d9768ad21ab25258))
- Add bilingual GitHub Pages site (/en, /zh) from repo docs - ([bf58f01](https://github.com/vicanso/pingap/commit/bf58f0123a3b2a9302e159e38d04233e6c94e4d0))
- Document every crate and plugin - ([af533f6](https://github.com/vicanso/pingap/commit/af533f624b5d21615d93bcd2bc817ca799007429))

### ⚡ Performance

- Avoid per-request alloc in circuit-breaker backend check - ([8513c62](https://github.com/vicanso/pingap/commit/8513c62b48d00378ea351c06c79703605ccaa3bc))

### 🎨 Styling

- Apply cargo fmt - ([888dd8a](https://github.com/vicanso/pingap/commit/888dd8a18102ee8e122367e08e6545f4b73396c0))

### ⚙️ Miscellaneous Tasks

- Version 0.13.7 - ([a380dc5](https://github.com/vicanso/pingap/commit/a380dc53112b0568f10c7a3036b9d5cd14520590))
- Update github workflow - ([a28d0fc](https://github.com/vicanso/pingap/commit/a28d0fcae02caac09f3f2606768b32aed34448f2))
- Version 0.13.5 - ([11f95aa](https://github.com/vicanso/pingap/commit/11f95aa9933be3f33cfd3f6253213d7c75ccdfe1))
- Put every crate on one workspace version - ([b25c9dc](https://github.com/vicanso/pingap/commit/b25c9dc6dbddeee23dc6b6ba75d37e06ed20efda))
- Downgrade kdl and sysinfo - ([295217d](https://github.com/vicanso/pingap/commit/295217dc637385e7d6826f212c031ccac1e2f7fa))
- Update dependencies - ([784435c](https://github.com/vicanso/pingap/commit/784435c13ed8c02e29e37d1aa7397b2c47170637))

## [0.13.5](https://github.com/vicanso/pingap/compare/v0.13.4..v0.13.5) - 2026-07-26

### ⛰️  Features

- Start a proxy from the command line without a config file - ([800713b](https://github.com/vicanso/pingap/commit/800713b2ffee8ce86003f7a85360d034528c3ba8))
- Expose max_h2_streams for HTTP/2 upstreams - ([3c2d6a5](https://github.com/vicanso/pingap/commit/3c2d6a5281b13bd67b571cbb0995291bd64ec38c))
- Remote JWKS verification for the jwt plugin - ([c0554b2](https://github.com/vicanso/pingap/commit/c0554b2c82f5d90502a388b494bdc6d7ede55865))
- Header/query/cookie-based location routing - ([9c9cefe](https://github.com/vicanso/pingap/commit/9c9cefe6a92c12c7653b04e20318e2d41de34d74))
- JWT asymmetric verification with static public key - ([00272be](https://github.com/vicanso/pingap/commit/00272be03cfca48002bdcfd362c7d5d9d3dc80bb))
- Add forward_auth plugin (external/forward authentication) - ([2547af5](https://github.com/vicanso/pingap/commit/2547af58cf729e658299bd02d47b7da864e01083))
- Gate X-Forwarded-For with trusted_proxies - ([5d7123f](https://github.com/vicanso/pingap/commit/5d7123f2351da493326df49b28e779bc0300d9b7))

### 🐛 Bug Fixes

- Turn six quietly-ignored plugin misconfigurations into errors - ([2f77bc9](https://github.com/vicanso/pingap/commit/2f77bc94537496479b6b86d5908964b986275266))
- Five smaller defects across redirect, cache, acme, jwt and compression - ([1a3899e](https://github.com/vicanso/pingap/commit/1a3899ed97c47a872f9f78d2e01f65916b4ca8bb))
- Repair the geo feature, an admin panic and jwt signing of error responses - ([e64ecb7](https://github.com/vicanso/pingap/commit/e64ecb78c82ebac3d47c97efed99a6c1a54ea8f5))
- Fix clippy - ([ebc4415](https://github.com/vicanso/pingap/commit/ebc4415bbe3d80bd534e7ead0c0d7db7a49ec356))
- Spawn new process before signaling old on auto restart - ([a5465a4](https://github.com/vicanso/pingap/commit/a5465a48eaae4eb00615f28fc5ae3cec526ad9ed))
- Make pingap-proxy/performance tracing features self-contained - ([8b193de](https://github.com/vicanso/pingap/commit/8b193deeb0aa4dd9465b5ccb57af6a300be18217))
- Serialize ConfigManager writes to prevent lost updates - ([6829191](https://github.com/vicanso/pingap/commit/6829191e217031e89ecd752cdc6cbb096646f9b5))
- Validate ACME http-01 challenge token before storage lookup - ([df397bd](https://github.com/vicanso/pingap/commit/df397bdf2dcc8ce485d4f9f7c2be817223c5799c))
- Reject path separators in config item names (traversal) - ([fa5f1e4](https://github.com/vicanso/pingap/commit/fa5f1e4e6848326eb0a99c6adda327dd7d3cbed4))
- Fix pingap core test - ([ebced87](https://github.com/vicanso/pingap/commit/ebced870f7d603ccea29bd9e8ee11545abd25d3a))
- Fix label of prometheus - ([25f21f4](https://github.com/vicanso/pingap/commit/25f21f42061946e7999fd34f9b903d12741bc4cf))

### 🚜 Refactor

- Constant-time compares, jwt alg allowlist, csrf underflow - ([04a6173](https://github.com/vicanso/pingap/commit/04a6173cda5835bee17f66eb22dad7a602b9a5a4))
- Share HCL/KDL→TOML assembly via config_convert module - ([45d5961](https://github.com/vicanso/pingap/commit/45d5961077a588399e9975349c7bdbe7bfe570d1))
- Replace per-plugin ctor boilerplate with register_plugin! macro - ([3d8a416](https://github.com/vicanso/pingap/commit/3d8a4164ce3f4e8860ac4baeccab2883b0e0a701))
- Clean up deps and remove plugin-path allocations - ([0f0ef2a](https://github.com/vicanso/pingap/commit/0f0ef2ab8d219f14bc8192934463cfd7720dcf74))
- Fmt code - ([f0a211d](https://github.com/vicanso/pingap/commit/f0a211d6febdd98aba532a97e98a2ca64715a421))

### 📚 Documentation

- Point at the real site url and record how to link to it - ([f8e3d2d](https://github.com/vicanso/pingap/commit/f8e3d2d5f86f39d3ce15671b5a34cc379b9a0753))
- Default GitHub Pages home to English docs - ([8644ccb](https://github.com/vicanso/pingap/commit/8644ccb029013c16402845e7d9768ad21ab25258))
- Add bilingual GitHub Pages site (/en, /zh) from repo docs - ([bf58f01](https://github.com/vicanso/pingap/commit/bf58f0123a3b2a9302e159e38d04233e6c94e4d0))
- Document every crate and plugin - ([af533f6](https://github.com/vicanso/pingap/commit/af533f624b5d21615d93bcd2bc817ca799007429))

### ⚡ Performance

- Avoid per-request alloc in circuit-breaker backend check - ([8513c62](https://github.com/vicanso/pingap/commit/8513c62b48d00378ea351c06c79703605ccaa3bc))

### 🎨 Styling

- Apply cargo fmt - ([888dd8a](https://github.com/vicanso/pingap/commit/888dd8a18102ee8e122367e08e6545f4b73396c0))

### ⚙️ Miscellaneous Tasks

- Put every crate on one workspace version - ([b25c9dc](https://github.com/vicanso/pingap/commit/b25c9dc6dbddeee23dc6b6ba75d37e06ed20efda))
- Downgrade kdl and sysinfo - ([295217d](https://github.com/vicanso/pingap/commit/295217dc637385e7d6826f212c031ccac1e2f7fa))
- Update dependencies - ([784435c](https://github.com/vicanso/pingap/commit/784435c13ed8c02e29e37d1aa7397b2c47170637))

## [0.13.3](https://github.com/vicanso/pingap/compare/v0.13.2..v0.13.3) - 2026-05-12

### 🐛 Bug Fixes

- Update hickory-proto version ([#202](https://github.com/orhun/git-cliff/issues/202)) - ([df1598d](https://github.com/vicanso/pingap/commit/df1598d660c749542096f0f53b731b0c4b694019))
- Fix clippy - ([e6cde08](https://github.com/vicanso/pingap/commit/e6cde0803d3ff0d2e51bad5ce0a029af56871980))
- Fix clippy - ([6941496](https://github.com/vicanso/pingap/commit/6941496cd05e981692eb4f8e1a11e0d60e794c94))
- Correct validation of name constraints for URI names ([#190](https://github.com/orhun/git-cliff/issues/190)) - ([21bad9f](https://github.com/vicanso/pingap/commit/21bad9ffb62e17d63c4b5f0eafea2a3d4b547055))

### 🚜 Refactor

- Adjust hickory resolver - ([a678ec6](https://github.com/vicanso/pingap/commit/a678ec6ab3d30b6b3882a4d2aa6129c6af98d996))
- Add install script - ([7be5b87](https://github.com/vicanso/pingap/commit/7be5b8745198c9c86258d030957cbc8169b9aad1))

## [0.13.2](https://github.com/vicanso/pingap/compare/v0.13.1..v0.13.2) - 2026-04-12

### ⛰️  Features

- Add kdl configuration provider and parser ([#184](https://github.com/orhun/git-cliff/issues/184)) - ([79ea335](https://github.com/vicanso/pingap/commit/79ea335eec6ea781bffef0dfdae4621c8d5f5b26))

### 🐛 Bug Fixes

- Update aws-lc ([#180](https://github.com/orhun/git-cliff/issues/180)) - ([47297de](https://github.com/vicanso/pingap/commit/47297de42f5e80bf5a77e49acde2fd4f38c39755))
- Update rustls-webpki ([#181](https://github.com/orhun/git-cliff/issues/181)) - ([ebd09b2](https://github.com/vicanso/pingap/commit/ebd09b2135e7717226b9614880e134e3721ff496))
- Fix cargo machete - ([b0229ec](https://github.com/vicanso/pingap/commit/b0229ec296dabe9986630c35dee0271d10012cc6))
- Correct config loading path and enhance toml validation ([#163](https://github.com/orhun/git-cliff/issues/163)) - ([be0d2bd](https://github.com/vicanso/pingap/commit/be0d2bd4610612ba59a91a1f4230a843d0220bd3))

### ⚙️ Miscellaneous Tasks

- Update pyroscope - ([ab6e97b](https://github.com/vicanso/pingap/commit/ab6e97bf8e8e8a33668bbddb8c0e0b003fcaa983))
- Update image lib - ([1f1d060](https://github.com/vicanso/pingap/commit/1f1d060b24ad7fd93e8b9e3b24110aea974cbae1))

## [0.13.1](https://github.com/vicanso/pingap/compare/v0.13.0..v0.13.1) - 2026-03-19

### ⛰️  Features

- Add support for toml to hcl conversion - ([94dcc7d](https://github.com/vicanso/pingap/commit/94dcc7d8448df74b8e66efd4f24b3d14639518a1))
- Support custom status code in redirect plugin - ([d871b78](https://github.com/vicanso/pingap/commit/d871b7810135d66bb28f4c216ca6cdc0360dc659))
- Support hcl configuration files ([#15](https://github.com/orhun/git-cliff/issues/15)) - ([30b5bdc](https://github.com/vicanso/pingap/commit/30b5bdc50204e782a3b989a4d04589c9c5606909))

### 🐛 Bug Fixes

- Include file path in error message when log file generation fails ([#163](https://github.com/orhun/git-cliff/issues/163)) - ([59ce01e](https://github.com/vicanso/pingap/commit/59ce01e532a9740974d49995abdda721480edd07))
- Cargo machete ignore hcl-rs - ([66a3a8d](https://github.com/vicanso/pingap/commit/66a3a8d23bbc34aad6ee09deb217d1477d2a3634))
- Cargo machete ignore hcl-rs - ([f3a7da9](https://github.com/vicanso/pingap/commit/f3a7da9a4a1b038faaf2dc36e317041982955ee3))
- Fix covert bool from query string - ([6fd2501](https://github.com/vicanso/pingap/commit/6fd2501088f7cb082bebc57866c245271c89b670))
- Fix fmt - ([21216a7](https://github.com/vicanso/pingap/commit/21216a7ba1b591402db1304c41ee1b9b5c928273))

### 🚜 Refactor

- Use Docker events for service discovery instead of polling ([#175](https://github.com/orhun/git-cliff/issues/175)) - ([9800578](https://github.com/vicanso/pingap/commit/98005782d6c5e69442b94818f4141a6d1dd1ca89))
- Restrict upstream configuration to disallow broadcast addresses ([#169](https://github.com/orhun/git-cliff/issues/169)) - ([dce4f80](https://github.com/vicanso/pingap/commit/dce4f80b8e8efa34a4e8574c4512ee968aa2f7cb))
- Improve error message for missing read permissions ([#168](https://github.com/orhun/git-cliff/issues/168)) - ([ca902c0](https://github.com/vicanso/pingap/commit/ca902c058b71f2517430944da47dbaae3e993c4c))

### ⚙️ Miscellaneous Tasks

- Update dependencies - ([90920a0](https://github.com/vicanso/pingap/commit/90920a0344ec96b2a0a83f2bebe24e33d7aab7fd))

## [0.13.0](https://github.com/vicanso/pingap/compare/v0.12.8..v0.13.0) - 2026-02-22

### ⛰️  Features

- Add support for HTTP range requests and partial content responses ([#161](https://github.com/orhun/git-cliff/issues/161)) - ([aec8506](https://github.com/vicanso/pingap/commit/aec8506c2fe0f84f9c9dcb460634d39e9e33cfd0))

### 🐛 Bug Fixes

- Fix test for rust 1.85 - ([23818f0](https://github.com/vicanso/pingap/commit/23818f08553c5471929eeb18889e34eaf4810cdc))
- Fix test - ([a7240bf](https://github.com/vicanso/pingap/commit/a7240bf548b5ae387e7c4ef8d1fd613dd8b4395f))
- Fix typos - ([99052d9](https://github.com/vicanso/pingap/commit/99052d943210f38d1f6b85eab42e4bf1b060cccc))

### ⚙️ Miscellaneous Tasks

- Update pingora 0.7.0 - ([b0dc0a5](https://github.com/vicanso/pingap/commit/b0dc0a55401ab8f97db0b65dcefcc2b22e24beff))
- Update pingora - ([0f96c5b](https://github.com/vicanso/pingap/commit/0f96c5b216992e35bf20e8ae48d6cafd91edd375))
- Adjust cargo clippy - ([2558e7a](https://github.com/vicanso/pingap/commit/2558e7ae0a0b7b6ad5ef11063810272c2760d517))
- Cargo fmt - ([9af7cc4](https://github.com/vicanso/pingap/commit/9af7cc4e86971b08bbe8b367faf421d746885f51))
- Update msrv to 1.85 - ([08368dc](https://github.com/vicanso/pingap/commit/08368dc8c2823e195e04942f1af73a41a8de5df0))
- Add `query` feature of reqwest - ([c371ce2](https://github.com/vicanso/pingap/commit/c371ce2d3b7a8f4131a544ff8c1c1f51094449f6))
- Update pingora and reqwest - ([7103835](https://github.com/vicanso/pingap/commit/7103835cc2716b05eb21479961b9806113319d7b))

## [0.12.0](https://github.com/vicanso/pingap/compare/v0.11.2..v0.12.0) - 2025-08-30

### ⛰️  Features

- Support setting coarse clock interval from env - ([a264a12](https://github.com/vicanso/pingap/commit/a264a1213edfb00dfe511e7328d05e41177a52e2))
- Supports acme dns-01 challenge using the huawei cloud dns api - ([2df3a6f](https://github.com/vicanso/pingap/commit/2df3a6f32a2014dd5ec40df303552642f0d638af))
- Supports acme dns-01 challenge using the cloudflare dns api - ([46ded17](https://github.com/vicanso/pingap/commit/46ded171c56b757d9fcfd3b605c1eec53af008a5))
- Supports acme dns-01 challenge using the alibaba cloud dns api - ([7f92f6f](https://github.com/vicanso/pingap/commit/7f92f6f9235d091130c175606bbdcda7d24bba20))

### 🐛 Bug Fixes

- Fix get location plugins handle - ([ea1aa3e](https://github.com/vicanso/pingap/commit/ea1aa3edb104305929e6af75543e1c1bca4a3972))
- Fix format - ([b2ed3fa](https://github.com/vicanso/pingap/commit/b2ed3faaffba286b477afe4d82f8df6ac8488198))
- Fix now time - ([287bbf1](https://github.com/vicanso/pingap/commit/287bbf19822c282c856b42b690dd581e948819b0))
- Fix coarsetime update - ([9e73259](https://github.com/vicanso/pingap/commit/9e7325924b3adde5c95567784ea01ccb40f71f83))
- Fix ttl lru limit - ([941b2c4](https://github.com/vicanso/pingap/commit/941b2c41bcdc977ca8f03d09236dd0815d0a3c6e))
- Fix location path rewrite, #135 - ([07fd221](https://github.com/vicanso/pingap/commit/07fd2218ed4bc017d600843d756509b819f70c84))
- Fix lint - ([6a8004c](https://github.com/vicanso/pingap/commit/6a8004c15c0a4c766e6ae1c3d14ec355ba304c75))
- Fix test error - ([811f255](https://github.com/vicanso/pingap/commit/811f255a7c04943a46ac0f95c94cef5b1329f5a3))

### 🚜 Refactor

- Use include-flat = "=0.3.0" - ([b4e35b9](https://github.com/vicanso/pingap/commit/b4e35b9789a0d9fb88e9e8f4c3fb7bc42a1719c4))
- Adjust timing fields - ([fe802b5](https://github.com/vicanso/pingap/commit/fe802b5aef2eb8e15021f5067ba2588af5618e79))
- Use ahashmap to save modify body handle function - ([04efbc7](https://github.com/vicanso/pingap/commit/04efbc79ac3657608125b0d6c2776f022e630ceb))
- Adjust body response handle plugin - ([d6a19b0](https://github.com/vicanso/pingap/commit/d6a19b07f38e4c4f376ab114d823d4a8bff583e8))
- Add plugin id for upstream body handler - ([50872e8](https://github.com/vicanso/pingap/commit/50872e8bc73fa993606d78b5f16681dd8d4c0d4f))
- Adjust upstream body handler - ([91920a1](https://github.com/vicanso/pingap/commit/91920a1447db4a622b1f23df88c6a989a67f0871))
- Adjust plugin trait - ([24fdbbd](https://github.com/vicanso/pingap/commit/24fdbbdb54dec176c40070e8d54916a7c9983c9e))
- Fill access empty field with "-" - ([2f44c12](https://github.com/vicanso/pingap/commit/2f44c12e4a03bea03ff77a871f6399f093daec34))
- Adjust plugin trait - ([3b337a3](https://github.com/vicanso/pingap/commit/3b337a354c07c6e5198168b146c99f7d0b3cc334))
- Adjust new session for test - ([3b7e6e0](https://github.com/vicanso/pingap/commit/3b7e6e0aa8a7bb75ec8f62328ba28e2347a6ca77))
- Adjust image optimize plugin - ([6db923b](https://github.com/vicanso/pingap/commit/6db923ba921807e29ceab8f526cea3691734ed58))
- Adjust pingap imageoptim - ([54a7aa3](https://github.com/vicanso/pingap/commit/54a7aa329a290d2417bc5ad90066aa1694d7320b))
- Adjust plugin trait of pingap core - ([91e9cc0](https://github.com/vicanso/pingap/commit/91e9cc0e56ea7e978bf59f1ad1745cd9057b9cd4))
- Adjust pingap performance - ([8a1efc8](https://github.com/vicanso/pingap/commit/8a1efc8d59286e9f497e5e3f96991a9137d00b6d))
- Adjust pingap certificate - ([ead8605](https://github.com/vicanso/pingap/commit/ead8605dfe46bbbadfa49185cfab86d99dbeeb81))
- Adjust pingap upstream - ([dc68545](https://github.com/vicanso/pingap/commit/dc68545aede210996c5827655796109b43613eb3))
- Remove unused module - ([18858e5](https://github.com/vicanso/pingap/commit/18858e53fd4d7cc778463b50901982d78115f9ae))
- Adjust pingap location - ([185aa73](https://github.com/vicanso/pingap/commit/185aa732999af57a67803355fb038b5075a444ee))
- Adjust pingap logger - ([542f4a6](https://github.com/vicanso/pingap/commit/542f4a6fe66f761ac5617dabed171199205af5cf))
- Adjust pingap discovery - ([3a389f5](https://github.com/vicanso/pingap/commit/3a389f5e07854be1f8894da787f1cf8780f21f4f))
- Adjust pingap util - ([53278d9](https://github.com/vicanso/pingap/commit/53278d9470605b40d582b9207eaabb6396ffc3a3))
- Use ctor for coarsetime updater - ([8320184](https://github.com/vicanso/pingap/commit/832018407793d2eb0f157c6c75fb7373647018e2))
- Use coarsetime instant for better performance - ([2926d9e](https://github.com/vicanso/pingap/commit/2926d9e3fdff97c14e0205cf7e77f6ea336746e1))
- Use real now ms for accurate calculation - ([ff6eae2](https://github.com/vicanso/pingap/commit/ff6eae24f57dbeddd878358f21c8358a1d47d550))
- Set max value for coarse clock interval - ([b9fe71f](https://github.com/vicanso/pingap/commit/b9fe71f026987cd538dcdf033f471b366401c3c4))
- Adjust background service task - ([39cc5f0](https://github.com/vicanso/pingap/commit/39cc5f01dd43f6d55eae85a2a9a0a665343aa1e3))
- Adjust plugin trait - ([4321ddb](https://github.com/vicanso/pingap/commit/4321ddbad74a5b31fae6572ec567356e1755af11))
- Adjust http header function - ([7ec012c](https://github.com/vicanso/pingap/commit/7ec012c1b3a2c67ef54c2fcc5f4971384d17cb15))
- Adjust the ctx struct into a clean, composed structure - ([2f2ec91](https://github.com/vicanso/pingap/commit/2f2ec91d87a7e41aee5d8e86ca20048a22e2f907))
- Adjust dns 01 challenge handle function - ([491f02e](https://github.com/vicanso/pingap/commit/491f02e2cfa19b236c022c1b372ece0bb54407c0))

### 📚 Documentation

- Update readme of pingap location - ([14d4166](https://github.com/vicanso/pingap/commit/14d41663611fd9126722fd215fdfe9f5a3fd64c2))
- Update readme of pingap util - ([4e5bd18](https://github.com/vicanso/pingap/commit/4e5bd181770e26fa1decc7f66c5ac2b818010f07))
- Update document of core - ([4c567e0](https://github.com/vicanso/pingap/commit/4c567e02b1789356e90107b6d4cae1c51cf255a8))

### 🧪 Testing

- Bench for tinyufo - ([d4f698e](https://github.com/vicanso/pingap/commit/d4f698e8f4bda4bd8c1413e9b8ba1416647b6352))
- Add more test for file cache - ([1e55a02](https://github.com/vicanso/pingap/commit/1e55a024fbbeb34539ac2ca957e4b8521bf040dd))
- Fix test of service time - ([f4aa080](https://github.com/vicanso/pingap/commit/f4aa080c03978a43109e4f1fdbed930f4101a052))
- Adjust ttl lru limit test - ([426e42c](https://github.com/vicanso/pingap/commit/426e42c19d27bfa338a40d9f9cdd2a213d5ed0ed))
- Add more unit test - ([c643b4a](https://github.com/vicanso/pingap/commit/c643b4a5c2ca40c7fd923396edbc590cb5aab738))
- Fix test of request plugin result - ([082ea56](https://github.com/vicanso/pingap/commit/082ea56852915fabb4f6aa6e908c6d08d43e3fdc))

### ⚙️ Miscellaneous Tasks

- Add version tag for docker images - ([50bff53](https://github.com/vicanso/pingap/commit/50bff53f27080ef6300fe33b47ee16cee042aaf4))
- Update pingora - ([aae13de](https://github.com/vicanso/pingap/commit/aae13def9f7397a583f07dd077af09686e1e7341))
- Ignore machete - ([23d0047](https://github.com/vicanso/pingap/commit/23d004715b51ca739b78b49c95065d00ada55ec9))
- Update open telemetry - ([96d6746](https://github.com/vicanso/pingap/commit/96d6746023dcf813d5b3cf74245c6cce57057dd8))
- Adjust github workflow - ([e212c1b](https://github.com/vicanso/pingap/commit/e212c1b6301154596e54076c4cda253c9d413e91))
- Remove unused modules - ([9a8301d](https://github.com/vicanso/pingap/commit/9a8301d91b441f8788e7e522f6654512d5a8cb7a))
- Update github workflow - ([9ad8e05](https://github.com/vicanso/pingap/commit/9ad8e051995e7eb88942e102d0b2e9622236bd6a))
- Update github workflow - ([3bcb6ad](https://github.com/vicanso/pingap/commit/3bcb6ad3ee7e540681511560221f5cfe2a17a48d))

### Eat

- Supports acme dns-01 challenge using the tencent cloud dns api - ([f734cfb](https://github.com/vicanso/pingap/commit/f734cfba14c230aeffad5b1992a071976213bf09))

## [0.12.0](https://github.com/vicanso/pingap/compare/v0.11.2..v0.12.0) - 2025-08-16

### ⛰️  Features

- Support DNS-01 challenge - ([1ea6cf6](https://github.com/vicanso/pingap/commit/1ea6cf6ae8e177b3d3ca74a8c286704994f33869))

### 🐛 Bug Fixes

- Fix lint - ([d53020d](https://github.com/vicanso/pingap/commit/d53020db52ff88003752bc496911dd0d14e4cf29))

### 🚜 Refactor

- Adjust acme log - ([ea75b0a](https://github.com/vicanso/pingap/commit/ea75b0af32e77f8209f13458e8c42dc6dff6707c))
- Adjust enable http challenge - ([a50b22b](https://github.com/vicanso/pingap/commit/a50b22b431bb1e6c1e93b9bcda0f804f65937af6))

### ⚙️ Miscellaneous Tasks

- Version 0.12.0 - ([8e7b1e4](https://github.com/vicanso/pingap/commit/8e7b1e4514ad36741a411eafa6088ac210dc7dc0))
- Use rust 1.88.0 - ([9dc502d](https://github.com/vicanso/pingap/commit/9dc502d292dce1854f504e0b6558d604cbb71601))
- Update github workflow - ([cd42c7d](https://github.com/vicanso/pingap/commit/cd42c7d6928b1a7a5435c168479181579af0cf9b))
- Update pingora to 0.6.0 - ([9368b37](https://github.com/vicanso/pingap/commit/9368b3713acbef3bdc50721b5ba77dccaf32047b))
- Update pingora - ([cd17afd](https://github.com/vicanso/pingap/commit/cd17afd6815b548255ae0786ce535ebe952b2dcd))

## [0.11.2](https://github.com/vicanso/pingap/compare/v0.11.1..v0.11.2) - 2025-08-10

### ⛰️  Features

- Support domain and search for dns discovery - ([19c37cb](https://github.com/vicanso/pingap/commit/19c37cb65bc92cceb914997390f155451c0fc563))
- Add config option for so_reuseport - ([15d746e](https://github.com/vicanso/pingap/commit/15d746e2a4cff3164ef3069c31fd38ba53f52551))
- Support setting read and write timeout for downstream - ([c348739](https://github.com/vicanso/pingap/commit/c3487399636e4b153c6e2536954e113f240ab723))
- Support full body compress mode - ([27f8912](https://github.com/vicanso/pingap/commit/27f8912930b17ec5ab98b74c4c5c26c9ebc9e13d))
- Support setting path levels for dish cache - ([cd742d2](https://github.com/vicanso/pingap/commit/cd742d2f52daa2aa70ea6d7e842f5f9f98b6e919))
- Support setting inactive for dish cache - ([9592c45](https://github.com/vicanso/pingap/commit/9592c45299140455c3fa8739b210d50615dadfab))
- Support setting dns server for dns discovery - ([e164861](https://github.com/vicanso/pingap/commit/e16486174284b8191d5d6dc3dbd8e1de2178a686))
- Support multiple certificates in PEM format, including the certificate chain - ([eee476b](https://github.com/vicanso/pingap/commit/eee476b8d18275a0dd37ae3349e58693ca631197))

### 🐛 Bug Fixes

- Fix acme error - ([52c33d5](https://github.com/vicanso/pingap/commit/52c33d5b853fceb68c99065508584f3bcdd9095c))
- Fix reuse port error of windows - ([bf6e97e](https://github.com/vicanso/pingap/commit/bf6e97ec64aae8017c845dda987a18f2aad8c5c5))
- Fix test error - ([beadb31](https://github.com/vicanso/pingap/commit/beadb3118a94edf1ff3a2a8a70d63688dfee7fd0))
- Fix clippy - ([ce9af97](https://github.com/vicanso/pingap/commit/ce9af97fc67d2fbb4bb9c900621e0575723983cf))
- Fix test for cache key - ([28f5aef](https://github.com/vicanso/pingap/commit/28f5aefe18ee9b4b6c06c0b00e54215abd98448d))
- Fix parse pem certificate - ([f5ded46](https://github.com/vicanso/pingap/commit/f5ded46c6d14983682282ea6cd9d2d63cd9a3304))

### 🚜 Refactor

- Add key field of writing cache log - ([1572e8d](https://github.com/vicanso/pingap/commit/1572e8d1cfdcced629e1b9e9784af9bd50f07c3b))
- Support writing cache log - ([0fcb360](https://github.com/vicanso/pingap/commit/0fcb360ebeaed17afcfbdee61bc6bb46d027aa3b))
- Add modified body time to trace span - ([0965569](https://github.com/vicanso/pingap/commit/09655694b99505848cf2ed30622eb1c947fcf853))
- Remove unused dependency - ([cf2e985](https://github.com/vicanso/pingap/commit/cf2e985da100f217819be38bdf358d1756c7a66c))
- Adjust acme handle function for new instant acme - ([760b829](https://github.com/vicanso/pingap/commit/760b829744f37c4dd6cafaff4867857c033390fa))
- Update dependencies - ([2324ac9](https://github.com/vicanso/pingap/commit/2324ac9fbc378c86f504a25dcf66cb4b619d5dae))
- Skip compress when response header encoding exists - ([17471a1](https://github.com/vicanso/pingap/commit/17471a1b3acf3a141cff2903d71d56a7ef255277))
- Adjust compression level - ([c3e50d7](https://github.com/vicanso/pingap/commit/c3e50d7e6122a27205f3b62d83d2f007e00ecc81))
- Adjust algorithm level handle of compression plugin - ([27fbeed](https://github.com/vicanso/pingap/commit/27fbeeddb63a33d628673ec3aa7334f7c3048ca0))
- Adjust default inactive time for file cache - ([e85c80f](https://github.com/vicanso/pingap/commit/e85c80f46215091317cc81f395f0e5b1b9a2a983))
- Remove empty string and array of config - ([249e9cb](https://github.com/vicanso/pingap/commit/249e9cb46aaa8d55fa3f66852048f882a6dff0b4))
- Set sub menu active background color - ([954046b](https://github.com/vicanso/pingap/commit/954046b00f79869876a8e9e2d4ae6984a1f59230))
- Update pingora and adjust cache storage - ([8ae85d4](https://github.com/vicanso/pingap/commit/8ae85d4cc2199e76d786dc4866b1d9c7ed32d5c8))
- Update hickory resolver and bollard for discovery - ([493bb43](https://github.com/vicanso/pingap/commit/493bb4357e92a49c33c4dda4fde02567839bef42))

### 🧪 Testing

- Remove test of let's encrypt - ([0dd916f](https://github.com/vicanso/pingap/commit/0dd916f87bd511cd70b6019e9c89f7b253773905))

### ⚙️ Miscellaneous Tasks

- Update github action - ([0892573](https://github.com/vicanso/pingap/commit/0892573f823699c99e4db040dc201e6a909dc735))
- Update github action - ([387a294](https://github.com/vicanso/pingap/commit/387a29465fda4ec0cf5698ba180f3a024862a85a))
- Update github action - ([5aab5dd](https://github.com/vicanso/pingap/commit/5aab5dd703deadd47268ada2769e27f78713cf65))
- Remove unused module - ([446cd29](https://github.com/vicanso/pingap/commit/446cd29f6c0104203882a9238b3c1e28ca39a16c))
- Sort dependencies of cargo - ([e8014fe](https://github.com/vicanso/pingap/commit/e8014fefe66fee6d96eabfcd68b3f41160f3c377))
- Update pingora - ([9a84fb9](https://github.com/vicanso/pingap/commit/9a84fb9256f0418a86480a5140eefb12af257b03))

## [0.11.1](https://github.com/vicanso/pingap/compare/v0.11.0..v0.11.1) - 2025-07-05

### ⛰️  Features

- Add upstream healthy status and location stats - ([16c7341](https://github.com/vicanso/pingap/commit/16c73419fe3b7e2fb24fbb7b79dfcb9cbeec77f8))
- Support restart pingap from web admin - ([c805488](https://github.com/vicanso/pingap/commit/c805488ae6c879cf15990a80a159a715c1aabee2))

### 🐛 Bug Fixes

- Fix duration to strimg - ([33ab4a7](https://github.com/vicanso/pingap/commit/33ab4a7650875d2b56173b6305f850cc7f564f70))
- Fix tls cipher suites placeholder of zh, #129 - ([aae734c](https://github.com/vicanso/pingap/commit/aae734c45143b994b43fac864982e2f6c76f1570))
- Fix clippy error - ([5f37185](https://github.com/vicanso/pingap/commit/5f3718525231fb76d1bb43cf248000533ed26a5d))
- Fix clippy - ([764c1e4](https://github.com/vicanso/pingap/commit/764c1e438d3fcad2ee59ada7410ccae9b3a2da41))
- Fix cargo clippy - ([e852e57](https://github.com/vicanso/pingap/commit/e852e57d95947563901bda845d8e06251746bd96))
- Fix clippy error - ([251580d](https://github.com/vicanso/pingap/commit/251580d9168689e435718c9e1ca0b860a1754510))
- Fix generate version change log, #116 - ([6d9431f](https://github.com/vicanso/pingap/commit/6d9431fc2b8c11b3000b343719eac182fa495e6e))

### 🚜 Refactor

- Trim and filter empty domain - ([5cd3860](https://github.com/vicanso/pingap/commit/5cd3860348d23fa47d096046681bed8bdbbb5061))
- Adjust cache meta duration - ([e49e93c](https://github.com/vicanso/pingap/commit/e49e93ccdce45045f4e2c4998d5809bc4030e59b))
- Support tcp user timeout for upstream and server - ([2daee50](https://github.com/vicanso/pingap/commit/2daee50703669cf8bac84472482a3e68c03312d3))
- Update pingora - ([cbc2704](https://github.com/vicanso/pingap/commit/cbc2704efef4a32544a83f46eb3e5d45127d64da))
- Adjust remove config notification content - ([85d9ed8](https://github.com/vicanso/pingap/commit/85d9ed85bcbcc3e5a6ed98fa469aad0c52b346f3))
- Adjust key generate function for image cache - ([e8d86af](https://github.com/vicanso/pingap/commit/e8d86afb57484f0794ce982c2c8e1ce954f0baf4))
- Adjust plugin for handle upstream response - ([4af69d0](https://github.com/vicanso/pingap/commit/4af69d0518a743bb48f8a99e0f4bc4fe7d3b0432))
- Adjust vite build config - ([7ba3c40](https://github.com/vicanso/pingap/commit/7ba3c40f4ef4aed1da2449b382ccf4b793cdfa10))
- Adjust webhook notification - ([dc53b94](https://github.com/vicanso/pingap/commit/dc53b9469df300a24bc4b0ac5c2e1debcc5d967b))

### 📚 Documentation

- Add description for pingap member - ([fe61f48](https://github.com/vicanso/pingap/commit/fe61f48e5993c285509d653f6cee026d6a274f30))

### ⚙️ Miscellaneous Tasks

- Update dependencies - ([5ef8966](https://github.com/vicanso/pingap/commit/5ef8966049f8c326871dc673aa620f25b02efda4))
- Update dependencies - ([01761af](https://github.com/vicanso/pingap/commit/01761af2817d758c40cbd578526803a0cd4d7bf1))
- Update rust version of docker build - ([da79886](https://github.com/vicanso/pingap/commit/da798866da32657c00c68fd5ca377bfa58e65c7d))
- Remove unused avif decode - ([0af7796](https://github.com/vicanso/pingap/commit/0af7796cd14d5cd321a516d89958b579fa5e5a8c))
- Setup nasm for image optim plugin - ([cbad23b](https://github.com/vicanso/pingap/commit/cbad23bd5f5b6f00bb26295575d24f8b51de327b))
- Adjust cargo msrv version - ([3a22c24](https://github.com/vicanso/pingap/commit/3a22c243f99faaa625a6daa6838f6aeca38d2f03))
- Update publish script - ([5155801](https://github.com/vicanso/pingap/commit/5155801fa5e09858fef96ca72aa1e46659091142))

## [0.11.0](https://github.com/vicanso/pingap/compare/v0.10.7..0.11.0) - 2025-05-10

### 🐛 Bug Fixes

- Skip plugin for websocket, #114 - ([be345dd](https://github.com/vicanso/pingap/commit/be345dd073bb11c8d326d8b1262fe30d9258f94b))
- Fix test - ([0cbba40](https://github.com/vicanso/pingap/commit/0cbba4005068823d1945c56b22e67f31ac34afa9))
- Fix lint - ([8aa03d0](https://github.com/vicanso/pingap/commit/8aa03d0355f7de1dfa0673e577b0098b69b53113))
- Fix lint - ([eb1faa7](https://github.com/vicanso/pingap/commit/eb1faa757d2f5cc1c50c13c0f3fb78df8e0ff0bd))
- Fix byte size validate function, #112 - ([de9f9b5](https://github.com/vicanso/pingap/commit/de9f9b5e031368049eb26588a7ee427dd8f55e61))

### 🚜 Refactor

- Update pingora to 0.5.0 - ([ed443eb](https://github.com/vicanso/pingap/commit/ed443eb8f3eb6ae24e70fcd5b38eeb2a497fa09a))
- Update pingora version - ([9e93c99](https://github.com/vicanso/pingap/commit/9e93c99182ff36eca5dfbec7700fddd00ae3b246))

### ⚙️ Miscellaneous Tasks

- Set rust min version to 1.82.0 - ([30abd2e](https://github.com/vicanso/pingap/commit/30abd2e0c4706a2f9fdee943866f5aa2668736a4))

## [0.10.7](https://github.com/vicanso/pingap/compare/v0.10.6..0.10.7) - 2025-04-27

### 🚜 Refactor

- Update pingora - ([59f9822](https://github.com/vicanso/pingap/commit/59f9822ddf07f09a1ac13644890dd5ddcfad6f5f))
- Adjust app sidebar - ([01d7b6e](https://github.com/vicanso/pingap/commit/01d7b6ee72ff8a3e1f54b3ff6387f9fee6fdc9a8))
- Update dependencies - ([03c0b1e](https://github.com/vicanso/pingap/commit/03c0b1ec9535e15b3c5228b70de4f04e3f21eb22))
- Update mimalloc version ([#110](https://github.com/orhun/git-cliff/issues/110)) - ([d91592c](https://github.com/vicanso/pingap/commit/d91592c38339bec7bd54352e24547cc56e75ed5b))

### ⚙️ Miscellaneous Tasks

- Update github workflow - ([ddffa4a](https://github.com/vicanso/pingap/commit/ddffa4abd13f42d4b940bd862d00b4a753cc3d81))

## [0.10.6](https://github.com/vicanso/pingap/compare/v0.10.5..0.10.6) - 2025-04-13

### ⛰️  Features

- Add upstream status notification - ([fdd4354](https://github.com/vicanso/pingap/commit/fdd43546b363433d4a3c875188c0e0f61312914b))

### 🐛 Bug Fixes

- Fix crossbeam channel, #109 - ([45d4758](https://github.com/vicanso/pingap/commit/45d4758b83d7d0cf65205d9fe1cc88aa28929795))
- Remove unused module - ([8ba1d2a](https://github.com/vicanso/pingap/commit/8ba1d2a9cdf2852955acef693bc891454424f443))
- Fix lint - ([8c8e772](https://github.com/vicanso/pingap/commit/8c8e772472f0cd34c85d67726d99b4b9c78696d2))
- Temporarily fix sfv - ([c345985](https://github.com/vicanso/pingap/commit/c345985110b8bf53c27217b22ef72d647fe2713a))
- Fix lint of rust 1.86.0 - ([d8bb02b](https://github.com/vicanso/pingap/commit/d8bb02b6f1935744426a9b75fd4f257e5ba6f833))
- Remove syslog of windows target - ([6a58fcc](https://github.com/vicanso/pingap/commit/6a58fcc19e6433778697f4701b33a20faafdacc3))
- Fix async send notification for rust 1.81.0 - ([49e210e](https://github.com/vicanso/pingap/commit/49e210ec4a21506f6c6d356bf5ff0a58c6dad686))

### 🚜 Refactor

- Enhance dns service discovery handling when resolved fail - ([10c449b](https://github.com/vicanso/pingap/commit/10c449b0eea0713fd2f934b618a4c4ca914d09c2))
- Adjust get upstream healthy status - ([51697ba](https://github.com/vicanso/pingap/commit/51697baf69a081a9504202165345c6fe648d7024))
- Add text color for upstream status - ([614fa44](https://github.com/vicanso/pingap/commit/614fa44ff48b7f9ef921fc9ac570ac4ab2b9d872))
- Update tailwind and shadcn - ([20d8b7a](https://github.com/vicanso/pingap/commit/20d8b7a12f002833f6cafd4643cfe790f8778014))
- Adjust webhook notification sender - ([260c861](https://github.com/vicanso/pingap/commit/260c86126e99bfa3bba1b590b9e1b58702ba6dc1))
- Adjust webhook sender - ([7b634e6](https://github.com/vicanso/pingap/commit/7b634e6dd8785a50fd54ef3cdf4ee3dc44fad47f))

### ⚙️ Miscellaneous Tasks

- Update shadcn ui - ([f13f5b2](https://github.com/vicanso/pingap/commit/f13f5b284068018293b474926cd4d87acfe588c7))
- Update modules, #106 - ([6aac395](https://github.com/vicanso/pingap/commit/6aac39590dfff78e88151e555548b33bab1cb405))
- Remove unused components - ([4b02929](https://github.com/vicanso/pingap/commit/4b02929ad2578ce4d97948061662bf1df795fb57))
- Update github workflow - ([6581459](https://github.com/vicanso/pingap/commit/6581459966e6ed7c3b2b8e5ee7eefd1e0ee7b974))
- Add windows build script - ([58117fa](https://github.com/vicanso/pingap/commit/58117fa64d0358cedd7ea93549fe2f2067d5c372))
- Use baco instead of cargo watch - ([8614e25](https://github.com/vicanso/pingap/commit/8614e25b9fb9f83e13032a8e7a38fd8bc40170be))

## [0.10.5](https://github.com/vicanso/pingap/compare/v0.10.4..0.10.5) - 2025-03-23

### ⛰️  Features

- Path rewrite and upstream support variables, #104 - ([3786735](https://github.com/vicanso/pingap/commit/37867358b7569037055ec71ddc582414d2b63937))
- Add syslog writer for logger - ([113d758](https://github.com/vicanso/pingap/commit/113d758889640182e5d1d325f079d10f1fabd8d6))
- Add base64 encode and decode function - ([3d27056](https://github.com/vicanso/pingap/commit/3d27056573e1067c4aecaef614a7c58720651aa7))
- Add cache span attributes of open telemetry - ([103d6c8](https://github.com/vicanso/pingap/commit/103d6c8dcfc57c2d50a84412715d3858224f4bc0))
- Open telemetry support compression - ([36ea569](https://github.com/vicanso/pingap/commit/36ea56943e036c3c7bc5ebc31997193fbd57b0a8))
- Custom buffer days for acme renew or certificate validate - ([dde9738](https://github.com/vicanso/pingap/commit/dde9738bc8083b8e3f50097d72a6e8351f80aec0))

### 🐛 Bug Fixes

- Fix default value of upstream input - ([88fefe1](https://github.com/vicanso/pingap/commit/88fefe17b707a053564941fe337de6f24a081baa))

### 🚜 Refactor

- Adjust location weight calculation method - ([6eb396c](https://github.com/vicanso/pingap/commit/6eb396c5c0eaa1cde950fc7834c7c42af43b0209))
- Adjust sidebar navigation - ([08cc8d0](https://github.com/vicanso/pingap/commit/08cc8d045e35c28609bcaa4e3f188d2985fb986b))
- Adjust sentry core version - ([61182c4](https://github.com/vicanso/pingap/commit/61182c4cd0a437c25141aa7c2f9f6bab06edfde4))
- Remove default parameters for docker run cmd, #103 - ([654ee51](https://github.com/vicanso/pingap/commit/654ee5106c5824658a805ccae05a241ccf0a2fea))
- Update pingora version - ([b3dc30f](https://github.com/vicanso/pingap/commit/b3dc30f742d7ae409cccf1d18a1f134623c9908a))
- Use mimalloc for better performance of musl - ([45cd230](https://github.com/vicanso/pingap/commit/45cd2308a77456cfd8ca1fcb75de93235271ae42))
- Add sub title of location - ([9936ee6](https://github.com/vicanso/pingap/commit/9936ee6606c5da74bba341a265a86bbaefa5f009))
- Adjust access log format - ([85f96f9](https://github.com/vicanso/pingap/commit/85f96f99ae4d87728f180ad931d8bc20fd833895))

### 📚 Documentation

- Add web socket example - ([8a8fd7d](https://github.com/vicanso/pingap/commit/8a8fd7d59ad6197b210c9ef114b942d4c3511e61))

### 🧪 Testing

- Fix test of location weight - ([5c30952](https://github.com/vicanso/pingap/commit/5c309525cda71e73f981f24511a27f4285ee0878))

## [0.10.4](https://github.com/vicanso/pingap/compare/v0.10.3..0.10.4) - 2025-03-02

### ⛰️  Features

- Record the plugin's processing time in context and server timing header - ([17234d7](https://github.com/vicanso/pingap/commit/17234d791d343a6422db9b378ba09ed9eb49c4b8))
- Add weight for rate limit slot - ([177ad52](https://github.com/vicanso/pingap/commit/177ad523ec85663424227171c74ff2a3872f79e1))
- Support http server timing - ([be5fd74](https://github.com/vicanso/pingap/commit/be5fd7426a281b179f7b38e5a970a6f656e10d23))
- Generate server timing from context - ([163482e](https://github.com/vicanso/pingap/commit/163482eec9f6ec25aabdc9e39386b77adcb82ba9))
- Get upstream healthy status - ([3ffe796](https://github.com/vicanso/pingap/commit/3ffe7968ca539ac327f4003121a7b3abe6d72a87))

### 🐛 Bug Fixes

- Fix clippy error - ([4cb7c08](https://github.com/vicanso/pingap/commit/4cb7c0875255abe579b1bb5933071ab97c2f7e94))
- Fix test for server timing - ([b695018](https://github.com/vicanso/pingap/commit/b69501811ff814399659a5adf99c09c0867b93f2))
- Fix spelling check - ([30c0158](https://github.com/vicanso/pingap/commit/30c0158389868095a452cea209344fa187abe57d))
- Fix lint - ([c8ea679](https://github.com/vicanso/pingap/commit/c8ea679452bf8eac246338d7bdf38bfba8da8859))
- Fix sub filter loop modify response body if the data from cache - ([ce7e0ce](https://github.com/vicanso/pingap/commit/ce7e0ce852c0f0855ef0ee9d288779b9285f2b07))
- Fix regex capture - ([8c77612](https://github.com/vicanso/pingap/commit/8c77612f617571493bb600c234ace514c2998c03))
- Fix scheduled clearing of expired data - ([9acebe6](https://github.com/vicanso/pingap/commit/9acebe639d70b972c4af4793713e321277d76c9f))

### 🚜 Refactor

- Sort summary description by name - ([eac4d50](https://github.com/vicanso/pingap/commit/eac4d50580091ab52d60151508e09272da073505))
- Adjust plugin trait to add an "executed" flag that indicates whether the plugin was executed or not - ([1c1264b](https://github.com/vicanso/pingap/commit/1c1264b18635753b7f6a92d7b9eebaf1b2109046))
- Add inline to some plugin functions - ([b75e797](https://github.com/vicanso/pingap/commit/b75e797ebb4686b7b0ea04eac878c3ccce3b9565))
- Lazy formatting for timestamp - ([06386ef](https://github.com/vicanso/pingap/commit/06386ef59346020f4c025b1af00f1fddb9ad9fea))
- Improve the performance of access log format - ([295a20b](https://github.com/vicanso/pingap/commit/295a20bceef4f151cb36cbb7955b00e94f3da6c8))
- Remove not include value of server timing - ([c66c618](https://github.com/vicanso/pingap/commit/c66c618ff6263fc73c890ea8e4d0da5b24eed7c1))
- Support more path options for pid file to facilitate non-root user execution - ([6d70d48](https://github.com/vicanso/pingap/commit/6d70d4804d8a1e6a0168f33fa3425681f6829a8f))
- Adjust open telemetry service name - ([032f544](https://github.com/vicanso/pingap/commit/032f54436435c0d3fbed0566409241d3056c8999))
- Adjust dependencies of open telemetry - ([d807e11](https://github.com/vicanso/pingap/commit/d807e11ae5cc2199c39c0faf46bd5923897717ff))

### 🧪 Testing

- Fix test of generate server timing - ([b205ac0](https://github.com/vicanso/pingap/commit/b205ac0f30c735c729196d374a9cd1c5d01710a9))
- Fix test of server config - ([c1534d3](https://github.com/vicanso/pingap/commit/c1534d3705571555a30e5c5aab51d4f4f9aa17a5))

### ⚙️ Miscellaneous Tasks

- Update rust version to 1.84.0 - ([f8d789c](https://github.com/vicanso/pingap/commit/f8d789c53e2578c4599615a24df48965ac401f83))
- Update machete version for github workflow - ([9cc0495](https://github.com/vicanso/pingap/commit/9cc04957bf00d304b7b7a24fadd890feabe2f262))
- Use edition 2024 - ([609878f](https://github.com/vicanso/pingap/commit/609878ffd1a10aaff9db7bc6c5df44650af958b6))
- Update github workflow - ([862814b](https://github.com/vicanso/pingap/commit/862814b01e639e336833fcd7cc367f9c77a36abc))
- Update msrv - ([5df07a6](https://github.com/vicanso/pingap/commit/5df07a6fb6a23db40d3d11aadf47457514fa422e))
- Update github workflow for rust 1.74.0 - ([c1b9d7a](https://github.com/vicanso/pingap/commit/c1b9d7a96983f2736761517373b64a526c6e176d))
- Support aarch64 full feature release - ([89a358f](https://github.com/vicanso/pingap/commit/89a358f7d135364b759e3daa1afddf28ba580ec0))

## [0.10.1](https://github.com/vicanso/pingap/compare/v0.10.1..0.10.1) - 2025-02-22

### 🚜 Refactor

- Update pingora version - ([4e210a0](https://github.com/vicanso/pingap/commit/4e210a016255181c916d0899402604f547772507))
- Adjust log level selector - ([274f579](https://github.com/vicanso/pingap/commit/274f57905eb448a538ec5ec142d2c2128dbc4c24))
- Set x-trace-id and x-span-id response header - ([3549dd0](https://github.com/vicanso/pingap/commit/3549dd0a3f0ec54b2a8ee79c250e005dc896f27a))
- Update dependencies - ([2c0b8e7](https://github.com/vicanso/pingap/commit/2c0b8e732876e52bb25c5d0e789b87a55ea1132d))
- Use ceil for rate limit plugin - ([bc816c0](https://github.com/vicanso/pingap/commit/bc816c0e2daadaab97014ed70a924cae1fb7d872))
- Downgrade tailwindcss  to v3 - ([a2f70dc](https://github.com/vicanso/pingap/commit/a2f70dcf1e3e9c2b2f3bb9e429a1f6a48d98e98d))
- Adjust log of pingap cache - ([4f5d2cb](https://github.com/vicanso/pingap/commit/4f5d2cba0cc123758e32ec6311334166e77f673f))
- Add log of admin plugin config - ([04526b2](https://github.com/vicanso/pingap/commit/04526b264738b7379c6583bde4f981d6b2dbeb32))
- Adjust background service name - ([22d1bc9](https://github.com/vicanso/pingap/commit/22d1bc9cfe68b54ac599e4f04707fbad470c355f))

### 📚 Documentation

- Update readme - ([c362e54](https://github.com/vicanso/pingap/commit/c362e54ba0e1e73d8b0cf4ca76b1a152b400f425))

### ⚙️ Miscellaneous Tasks

- Update dependencies - ([cd129f3](https://github.com/vicanso/pingap/commit/cd129f3ee89c0667ff1946254ab5315aaf0bfa92))

## [0.10.0](https://github.com/vicanso/pingap/compare/v0.9.11..0.10.0) - 2025-02-15

### ⛰️  Features

- Support set `listener_tasks_per_fd` for server configuration - ([5a24214](https://github.com/vicanso/pingap/commit/5a24214849feb6b08c0dd320eda7a4159ae562ce))
- Support plugin factory - ([2c3c2ff](https://github.com/vicanso/pingap/commit/2c3c2ffae27ffbd672fc61b4f00f5a73cab759b4))
- Support upstream connection time for state - ([e88981d](https://github.com/vicanso/pingap/commit/e88981d1fc6405822f8a1154e2cbb42631202257))

### 🐛 Bug Fixes

- Fix hickory dns failure to verify self-signed, #91 - ([99fb7bc](https://github.com/vicanso/pingap/commit/99fb7bc21d5ae52bf1442ad034dbaad874b6f52a))
- Fix test - ([f5331b1](https://github.com/vicanso/pingap/commit/f5331b16bfc76528d8f125eb7fa6f20c256bca3f))
- Fix format - ([56d0149](https://github.com/vicanso/pingap/commit/56d0149356821aa473c0eea5309bf5df5454350f))
- Fix openssl `ssl::select_next_proto use after free`, #89 - ([938b731](https://github.com/vicanso/pingap/commit/938b731d73b12d692653b4e901ddbdc44feffa13))

### 🚜 Refactor

- Adjust cache, config, discovery, health, location and upsgream - ([c5cce43](https://github.com/vicanso/pingap/commit/c5cce43ce8288b8f22fce550b9de0b3777366a0c))
- Adjust pingap cache - ([a5fa802](https://github.com/vicanso/pingap/commit/a5fa802a35e2de6ff3535d10fc25c7499c63dd78))
- Adjust pingap certificate - ([09770e3](https://github.com/vicanso/pingap/commit/09770e3d1e59f3cc3e9009416a83eb1cf75e3398))
- Merge limit and service module into core module - ([60a7f34](https://github.com/vicanso/pingap/commit/60a7f3428bc5c736fb21b77c945996fa5c7ef6db))
- Optimize cache backend initialization - ([9b9a80f](https://github.com/vicanso/pingap/commit/9b9a80f89dd8de7b56228630dc67817cba2f8553))
- Merge the state module with the core module - ([459ba7d](https://github.com/vicanso/pingap/commit/459ba7db0e6a8ea6bbe297fa9ab9c67f25e09c39))
- Adjust pingap core - ([ce2c262](https://github.com/vicanso/pingap/commit/ce2c262baf216b4a761bd035357f0cdfc5b42488))
- Remove state's dependency on util - ([a788778](https://github.com/vicanso/pingap/commit/a788778d7e6004c612916f56659d887683464f41))
- Adjust location and upstream of ctx - ([fdaf7b0](https://github.com/vicanso/pingap/commit/fdaf7b00aeaa46e5bf37c37b1b99302e8be78bae))
- Adjust pingap workspace member - ([ebe820f](https://github.com/vicanso/pingap/commit/ebe820f70d5d2b498cce1863c9a7f9f9d8362731))
- Adjust pingap workspace member - ([beecaeb](https://github.com/vicanso/pingap/commit/beecaeb075654b323e0c7832a7bf3857332f420c))
- Adjust pingap workspace member - ([d372af3](https://github.com/vicanso/pingap/commit/d372af35e08aee01a990b48cd33341e26d66d0dc))
- Adjust pingap workspace member - ([d31293b](https://github.com/vicanso/pingap/commit/d31293bf6bb93661e61a5c7d573e8411203f3135))
- Adjust pingap workspace member - ([b7e1a56](https://github.com/vicanso/pingap/commit/b7e1a5611ad39e85a94d9a1f15d0f6b31a5ec791))
- Adjust pingap workspace member - ([cf41202](https://github.com/vicanso/pingap/commit/cf412029729e5eef35b34cd88a6b10661ffaef20))
- Adjust pingap workspace member - ([72f24ca](https://github.com/vicanso/pingap/commit/72f24ca47642ead8cbb6ba3a3d1867cb91c54e7c))
- Adjust pingap workspace member - ([6f6fb10](https://github.com/vicanso/pingap/commit/6f6fb10ccb93ee30751652d94cfcbafc0c9510a4))
- Adjust pingap workspace member - ([254432a](https://github.com/vicanso/pingap/commit/254432a55566a4a7cfa670e6834325499bc4523f))
- Adjust pingap workspace member - ([95ba42d](https://github.com/vicanso/pingap/commit/95ba42d6ccb20c331ebe872390eff106bf1400c4))
- Adjust pingap workspace member - ([670c9e1](https://github.com/vicanso/pingap/commit/670c9e1622a85ffa15738fa66945251fda2d3917))
- Adjust pingap-util as pingap workspace member - ([2553717](https://github.com/vicanso/pingap/commit/2553717f8fd1239501cf733bf7c46c7d202a9cb2))
- Adjust proxy handle function - ([226d322](https://github.com/vicanso/pingap/commit/226d32258d1b18e669242fdb9b8986e77339330c))
- Add delay for observer watch fail - ([be88a90](https://github.com/vicanso/pingap/commit/be88a906b245d212534575bc245320d28833d367))

### 📚 Documentation

- Update modules - ([f7894ea](https://github.com/vicanso/pingap/commit/f7894eae68fe71972ba9d0e374f00ad354c74125))
- Update module dependency graph - ([d6631e7](https://github.com/vicanso/pingap/commit/d6631e72a2bbe6fbeb585ecc45e7983898c97973))

### 🧪 Testing

- Remove unuse dependencies - ([7ec491a](https://github.com/vicanso/pingap/commit/7ec491aa3df56281ed3b6d10259e23218fe46a06))
- Add more test for core - ([7eba578](https://github.com/vicanso/pingap/commit/7eba5788b272dfa2b0fb9fcab7996bbd0af5a3dd))
- Add test for pingap util - ([71c316f](https://github.com/vicanso/pingap/commit/71c316fcc1dbea18dfe041af0f748f019fdeb0a4))

### ⚙️ Miscellaneous Tasks

- Set build args to github output - ([eb628f2](https://github.com/vicanso/pingap/commit/eb628f2509105586ece5eb910a2d1ae36319cc47))
- Adjust docker image tag - ([caa392d](https://github.com/vicanso/pingap/commit/caa392d2022259eb6f3429e686429bd0d5bf9a68))
- Update github action for building images with different feature - ([e9826a6](https://github.com/vicanso/pingap/commit/e9826a6867327c404c475370f61ff8a7976d7b82))
- Update dependencies - ([13a8665](https://github.com/vicanso/pingap/commit/13a8665e35b1627a0e793826999fc1e4ef2206ea))
- Support build args for dockerfile - ([22add72](https://github.com/vicanso/pingap/commit/22add72d9df1bf160ac4373d0c341a1955263653))
- Support build args for dockerfile - ([6b8b363](https://github.com/vicanso/pingap/commit/6b8b36357581c1f5303a7535d3e5b444f4ebbfb9))
- Update cargo - ([0611610](https://github.com/vicanso/pingap/commit/0611610bf37ce6e6c2e33b4b262be833b8ebfcd2))

## [0.9.10](https://github.com/vicanso/pingap/compare/v0.9.9..0.9.10) - 2025-02-02

### 🐛 Bug Fixes

- Fix loop renew certificate, #88 - ([3cbdd38](https://github.com/vicanso/pingap/commit/3cbdd38191e8f9a7c2f57c3426d1e991dbba8d54))
- Fix disable acme for pingap - ([bc5b506](https://github.com/vicanso/pingap/commit/bc5b5065ab1f1d8b04af0ce0ab4267b19730d010))
- Fix validate empty tls cert and key - ([95ef582](https://github.com/vicanso/pingap/commit/95ef58295885ab89f9acc0ecafe2a8e2abe2481d))
- Fix no native root CA certificates, #85 - ([fbef48b](https://github.com/vicanso/pingap/commit/fbef48bc5f25ce2dbc0e6b78ae9b0d84237b9e93))
- Fix empty certificate parse error - ([5ed9eca](https://github.com/vicanso/pingap/commit/5ed9eca44014e8cb7b2ebc6264342adc52797679))

### 🚜 Refactor

- Add log category for logger - ([64f5cec](https://github.com/vicanso/pingap/commit/64f5cec60a2af411724ff1436bd354fc112506ff))
- Use default port for transparent http/https, #84 - ([2543cd8](https://github.com/vicanso/pingap/commit/2543cd80258980071c4c6b452f9667f9e533f755))
- Add log category for proxy - ([ef53962](https://github.com/vicanso/pingap/commit/ef539622e75235c9ea2578d6358fc9b629026de7))
- Adjust static discovery and add test - ([140f8d2](https://github.com/vicanso/pingap/commit/140f8d20362d368e22056e9f46ccd09d56b26afd))
- Log level allow null - ([28f2cb4](https://github.com/vicanso/pingap/commit/28f2cb4598aceafcefecc920e146027d48d522fd))
- Support setting null as empty string - ([7d82026](https://github.com/vicanso/pingap/commit/7d82026e1b1a1ede2d780eeb336bc670ec63a503))
- Adjust let's encrypt service - ([759a4dc](https://github.com/vicanso/pingap/commit/759a4dc3d33325ba60bae6922c5815965643015d))
- Add log category for cache - ([51048d3](https://github.com/vicanso/pingap/commit/51048d32c11461633b40d30f56baf742c54dd13c))
- Adjust tiny ufo estimated size - ([0c153e9](https://github.com/vicanso/pingap/commit/0c153e9b0ed255146489a9ca3e3eea689bf3b070))
- Adjust let's encrypt - ([f59b204](https://github.com/vicanso/pingap/commit/f59b204a467e8521d71f24d3b89c3744c44c46ee))
- Use ubuntu 20.04 for docker - ([f785e08](https://github.com/vicanso/pingap/commit/f785e08534b119e362b88762c1cd2bc3dab8c51f))
- Some plugin use fixed step - ([64cb9e6](https://github.com/vicanso/pingap/commit/64cb9e6271b17a9aaea68d689590108da30a9855))
- Adjust certificate - ([2092c0c](https://github.com/vicanso/pingap/commit/2092c0c1635e6a21ded685f9d92c84df6967f1d5))

### 📚 Documentation

- Add comments - ([ee93523](https://github.com/vicanso/pingap/commit/ee935231e483070f1a76407529d8583c0793e515))
- Update copyright - ([df8bb50](https://github.com/vicanso/pingap/commit/df8bb50c1f1eaca8b8c2e8c07f8735a6003c2452))
- Update documents - ([82d2b07](https://github.com/vicanso/pingap/commit/82d2b077e96dab0e3fbffdffa745d98c9f48529f))
- Update toml config - ([aab3965](https://github.com/vicanso/pingap/commit/aab3965de6ad134aec788282a2fe28e92fbee2d9))
- Update documents - ([45733d4](https://github.com/vicanso/pingap/commit/45733d4480c4e5292dd8195c6a347bf4f41b2c56))
- Update proxy upstream config, #83 - ([df4f6d1](https://github.com/vicanso/pingap/commit/df4f6d1ed519df7163519a14793b5bc94535819e))

### 🎨 Styling

- Add comments for webhook - ([ac22399](https://github.com/vicanso/pingap/commit/ac22399a84eadf36a7e1406675eb52e22ec18b6a))
- Add comments for state - ([b024e55](https://github.com/vicanso/pingap/commit/b024e556acfc9b18d277078661acf04ac15f3c79))
- Add comments for service - ([53ee207](https://github.com/vicanso/pingap/commit/53ee207e98fd8fb9b60ca53b5a88393680b940fe))
- Add comments for otel - ([4e2e41a](https://github.com/vicanso/pingap/commit/4e2e41af1a3f6555fa47fa8278c37fb9ee21bb6e))

### 🧪 Testing

- Add test for crypto - ([1d614c4](https://github.com/vicanso/pingap/commit/1d614c42478350d4d329062b9a042bfdaabdc42c))
- Add test for certificate - ([8aa1d2b](https://github.com/vicanso/pingap/commit/8aa1d2b8241ffb60c487e64c3782b68e4af15edd))

### ⚙️ Miscellaneous Tasks

- Use sentry core instead of sentry - ([fa1620a](https://github.com/vicanso/pingap/commit/fa1620ad922060e6c13f03292405a83108dd3622))
- Use rust 1.83.0 - ([1e10601](https://github.com/vicanso/pingap/commit/1e10601b5ea76fa5b92d274c22ceb0405435b195))
- Update dependencies - ([e64bb71](https://github.com/vicanso/pingap/commit/e64bb71f2c32009d500df986ceed2b4fe87f8b02))
- Remove modify swap step - ([736123a](https://github.com/vicanso/pingap/commit/736123acfdd88c9ddafcd3a7d65eb854c36e5458))
- Use self hosted runner - ([8a0e602](https://github.com/vicanso/pingap/commit/8a0e60200b81c12af3298d839ad12a6a9a49de56))
- Use ubuntu latest for docker build - ([e606384](https://github.com/vicanso/pingap/commit/e60638447567c4d4cbc73b2e2cea625690e55a54))
- Set docker only build for arm64 - ([d6ed2b5](https://github.com/vicanso/pingap/commit/d6ed2b55ec8280e170f9346c6f007c16bf91c570))
- Update pingora - ([cc10122](https://github.com/vicanso/pingap/commit/cc10122f6f79c55dec3a57c05c8ecf75d53a263f))
- Remove arm64 platform - ([76596eb](https://github.com/vicanso/pingap/commit/76596ebe0bcabf54155f609abe2166725ac75d65))
- Adjust swap size - ([c6da4dd](https://github.com/vicanso/pingap/commit/c6da4dda46081a3ca50e9695f8c6d8499eaa8ca6))
- Add free disk spacke step - ([f15f3ce](https://github.com/vicanso/pingap/commit/f15f3ce05f6f803b17c6b376d4467b2422bcfb94))
- Adjust swap size - ([11e6483](https://github.com/vicanso/pingap/commit/11e6483305d7932bc08bbe26d24fb10aa6862e89))
- Update github workflow - ([14a0dea](https://github.com/vicanso/pingap/commit/14a0deab0371d3b6a95f291000da1c003d27bdbd))
- Update github action - ([309ca20](https://github.com/vicanso/pingap/commit/309ca20a2f83a5f2dcf859b2abfe813333393e4f))
- Update github action for large runner - ([2457c68](https://github.com/vicanso/pingap/commit/2457c68459de47e266079dcdec0d72b21b2508da))

### Fest

- Add test for proxy - ([d02b4d9](https://github.com/vicanso/pingap/commit/d02b4d9f85fade655f776b978274abf10a47ae65))

## [0.9.9](https://github.com/vicanso/pingap/compare/v0.9.8..0.9.9) - 2025-01-18

### ⛰️  Features

- Support getting certificate from file - ([aed1d48](https://github.com/vicanso/pingap/commit/aed1d48be8170373f2f94ee3617478e1d7d7f63a))
- Support set response header if not exists - ([2ca1366](https://github.com/vicanso/pingap/commit/2ca1366f8ef416823e04aae9385f1be4319da905))
- Add sub filter plugin, #80 - ([5ae2a9c](https://github.com/vicanso/pingap/commit/5ae2a9c54bd2e3e38fe2ae7c4eb689c30ce6321d))
- Support cache file max weight for tinyufo of file cache - ([2da5b77](https://github.com/vicanso/pingap/commit/2da5b7766601e7e3d637a05391ccfe264af51b32))

### 🐛 Bug Fixes

- Fix test - ([b137266](https://github.com/vicanso/pingap/commit/b1372664578823bb9ec2548a6d657a39f21acaf6))
- Fix empty access log format - ([ed77687](https://github.com/vicanso/pingap/commit/ed77687f891507ac2d66dbadc0b236d906fd6fe6))

### 🚜 Refactor

- Log chain certificate parse error - ([500dd41](https://github.com/vicanso/pingap/commit/500dd410d7b3b807370500df87e3b3f50404aed6))
- Update shadcn ui - ([30ffc48](https://github.com/vicanso/pingap/commit/30ffc485936735752d020ec44f39f582d4a291ff))
- Set default step for each plugin - ([47326bf](https://github.com/vicanso/pingap/commit/47326bfd0fafd04d4834554ed2018fcc61c0a82c))
- Adjust http header - ([c54db8f](https://github.com/vicanso/pingap/commit/c54db8f1ffded64feb86ccfd690133dda9c3e8ed))
- Adjust performance metrics - ([5be5359](https://github.com/vicanso/pingap/commit/5be5359914aaa61f624867ac4f791112ecb26b7e))
- Remove dhat feature - ([8bcfe7d](https://github.com/vicanso/pingap/commit/8bcfe7d572c2d70c289726e9ea63e89cc6f8e7ff))
- Adjust performance metrics - ([6c8a7e5](https://github.com/vicanso/pingap/commit/6c8a7e5ba8a52a1a4d568dbb712b3607094c6df0))
- Adjust cache storage trait - ([b08a5c0](https://github.com/vicanso/pingap/commit/b08a5c00c713d800d1aadaa9f012f1fe5824a6f3))
- Adjust performance metrics - ([bbd1faf](https://github.com/vicanso/pingap/commit/bbd1faf645e0ced36486e147f06f08b14efff2b4))
- Adjust trait of http cache storage - ([83632a5](https://github.com/vicanso/pingap/commit/83632a5ab6e410309b297e936e1af088f3d77255))
- Adjust tinyufo cache for file cache - ([5b98684](https://github.com/vicanso/pingap/commit/5b98684aa41ed978afda363f2aca976893e3821e))

### 📚 Documentation

- Update comments - ([f31b591](https://github.com/vicanso/pingap/commit/f31b59113d0d438351bf4edb84240cf2cd41e1f3))
- Update documents - ([759159e](https://github.com/vicanso/pingap/commit/759159e2b351af2d0ab8e1427fe488cabaf36a79))
- Add comments - ([b6e4219](https://github.com/vicanso/pingap/commit/b6e42191160480fcf3fb73880fd61c5a70e94b7c))
- Add comments - ([616e75f](https://github.com/vicanso/pingap/commit/616e75f4c2605ecb6419654c597a79e8acb221df))
- Add comments to service - ([2c2440d](https://github.com/vicanso/pingap/commit/2c2440de49138a48cbd4961139e3708bbf3aa5d6))
- Add comments to plugin - ([15bb6be](https://github.com/vicanso/pingap/commit/15bb6be5429093dcf56f26ae14e146703ff86229))
- Update proxy upstream example - ([ab07a99](https://github.com/vicanso/pingap/commit/ab07a99bacf378cc7ff40003cf2f8f78ff351b43))

## [0.9.8](https://github.com/vicanso/pingap/compare/v0.9.7..0.9.8) - 2025-01-04

### ⛰️  Features

- Support set default reverse proxy header, #77 - ([2a4d198](https://github.com/vicanso/pingap/commit/2a4d1984c08aedd764845d27083505cd15f4795d))

### 🐛 Bug Fixes

- Fix test - ([0489480](https://github.com/vicanso/pingap/commit/0489480027f8c4dfc04080cb757a3c58299fb508))
- Fix format - ([cf9ddb8](https://github.com/vicanso/pingap/commit/cf9ddb8cd5f06c3260f2de89c25beb7a431341c8))

### 🚜 Refactor

- Update dependencies - ([248c32f](https://github.com/vicanso/pingap/commit/248c32fda5ae8fa0073a0e6ccaaf3d5789178930))
- Update upstream health check - ([7fa172c](https://github.com/vicanso/pingap/commit/7fa172c28ab97365c0a193a4be20aa5760410daa))
- Adjust upstream discovery - ([fc3414e](https://github.com/vicanso/pingap/commit/fc3414ea2286e5c1ebfcdc84029230faa5cdf9d0))
- Add comments - ([b6454cb](https://github.com/vicanso/pingap/commit/b6454cb15d42717278d83ac99d0af4445046e582))
- Adjust label name of config - ([c724a87](https://github.com/vicanso/pingap/commit/c724a8705c107908705f4ec176bcc920cf4c6448))
- Add more comments - ([7fe8e20](https://github.com/vicanso/pingap/commit/7fe8e20049a0c588e3be9957caef66e909e5ad9a))
- Adjust the code of service - ([788e86e](https://github.com/vicanso/pingap/commit/788e86e7fcd0373eb87b552a66a90e8baaeaa813))
- Adjust acme handle function - ([fba764b](https://github.com/vicanso/pingap/commit/fba764ba540fccabc789b1e7985cb613f1b1e431))
- Use crc32 hash for secret description - ([a5ef9c1](https://github.com/vicanso/pingap/commit/a5ef9c1c0e0293d98b430887eaa56241d7f990f2))

### 📚 Documentation

- Update documents - ([776c293](https://github.com/vicanso/pingap/commit/776c29321d52288b7dfe3caf32000d155e3e66d1))
- Update reademd - ([492405b](https://github.com/vicanso/pingap/commit/492405b9ce5adeb5302a766f83db9da56746e782))

## [0.9.7](https://github.com/vicanso/pingap/compare/v0.9.5..0.9.7) - 2024-12-28

### ⛰️  Features

- Add performance metrics log task - ([7dbe176](https://github.com/vicanso/pingap/commit/7dbe176d4a1c0e1580ddd093cdc8c6f768e0856e))

### 🐛 Bug Fixes

- Fix format - ([8493bfc](https://github.com/vicanso/pingap/commit/8493bfc3881b001083d347319efd670d6bd7b4a6))
- Fix validate certificate of let's encrypt - ([bfc88af](https://github.com/vicanso/pingap/commit/bfc88af74151254409f61e1b5aefa62fc55002e6))
- Fix test of prometheus - ([4e39e26](https://github.com/vicanso/pingap/commit/4e39e2602c3cc7b56866ad8c4d6b175bfa36fd97))

### 🚜 Refactor

- Adjust ua restriction plugin exec step - ([34c47f9](https://github.com/vicanso/pingap/commit/34c47f9540bf69f911ce01f472c2895efe229f1a))
- Adjust ip and referer restriction plugin exec step - ([733de57](https://github.com/vicanso/pingap/commit/733de57aeacb56ad0931a5660b26147f287017fa))
- Adjust comibined auth plugin exec step - ([9db1bd3](https://github.com/vicanso/pingap/commit/9db1bd3865df6dedbde6995399c5ede88aa59d5d))
- Adjust jwt auth plugin exec step - ([c53a1eb](https://github.com/vicanso/pingap/commit/c53a1eb4330664b938e8be5af08f7f38ed3f76d1))
- Adjust grpc health check - ([1757aa7](https://github.com/vicanso/pingap/commit/1757aa7e337c7b4e0a725bb73c04d3678a82789e))
- Adjust redirect for admin prefix path - ([761f043](https://github.com/vicanso/pingap/commit/761f043c63f121604d9e9786c397020788c8c2f8))
- Adjust background service log - ([b908d07](https://github.com/vicanso/pingap/commit/b908d07a6f2324a78216881a4c28902a61634f85))
- Adjust log of background service task - ([918afd3](https://github.com/vicanso/pingap/commit/918afd3f3d242fe337d01aac73fa0a0fe106f787))
- Adjust async webhook notification - ([252c7c3](https://github.com/vicanso/pingap/commit/252c7c3173558ff0c518a5f2c45aea72ca3483b7))
- Adjust prometheus metrics - ([fefb2f3](https://github.com/vicanso/pingap/commit/fefb2f3d446d1a7d71d921b3bd12e5f93c9dc125))
- Merge prometheus push service to simple background service - ([3c27551](https://github.com/vicanso/pingap/commit/3c275510d67d9207ed4c554be8bb1e19cfc4306f))
- Merge let's encrypt and log compress to simple background service - ([6100d36](https://github.com/vicanso/pingap/commit/6100d364252e8466ee98954d7d38fef0050dae0d))

### 📚 Documentation

- Update documents - ([34028d0](https://github.com/vicanso/pingap/commit/34028d065b5952b61ff5c849b6ad30f760b17d2b))

### ⚙️ Miscellaneous Tasks

- Version 0.9.6 - ([3027d71](https://github.com/vicanso/pingap/commit/3027d71e7f5af6ddb5358645c79860d2e355fd69))
- Add ignore for mechete - ([de22dd0](https://github.com/vicanso/pingap/commit/de22dd06b610ca182d125b3f1686747f708c65f2))
- Add cargo machete - ([6a42f39](https://github.com/vicanso/pingap/commit/6a42f39f42ca4f8b5e37d9391584998e8f8215e8))

## [0.9.6](https://github.com/vicanso/pingap/compare/v0.9.5..0.9.6) - 2024-12-28

### ⛰️  Features

- Add performance metrics log task - ([7dbe176](https://github.com/vicanso/pingap/commit/7dbe176d4a1c0e1580ddd093cdc8c6f768e0856e))

### 🐛 Bug Fixes

- Fix test of prometheus - ([4e39e26](https://github.com/vicanso/pingap/commit/4e39e2602c3cc7b56866ad8c4d6b175bfa36fd97))

### 🚜 Refactor

- Adjust ua restriction plugin exec step - ([34c47f9](https://github.com/vicanso/pingap/commit/34c47f9540bf69f911ce01f472c2895efe229f1a))
- Adjust ip and referer restriction plugin exec step - ([733de57](https://github.com/vicanso/pingap/commit/733de57aeacb56ad0931a5660b26147f287017fa))
- Adjust comibined auth plugin exec step - ([9db1bd3](https://github.com/vicanso/pingap/commit/9db1bd3865df6dedbde6995399c5ede88aa59d5d))
- Adjust jwt auth plugin exec step - ([c53a1eb](https://github.com/vicanso/pingap/commit/c53a1eb4330664b938e8be5af08f7f38ed3f76d1))
- Adjust grpc health check - ([1757aa7](https://github.com/vicanso/pingap/commit/1757aa7e337c7b4e0a725bb73c04d3678a82789e))
- Adjust redirect for admin prefix path - ([761f043](https://github.com/vicanso/pingap/commit/761f043c63f121604d9e9786c397020788c8c2f8))
- Adjust background service log - ([b908d07](https://github.com/vicanso/pingap/commit/b908d07a6f2324a78216881a4c28902a61634f85))
- Adjust log of background service task - ([918afd3](https://github.com/vicanso/pingap/commit/918afd3f3d242fe337d01aac73fa0a0fe106f787))
- Adjust async webhook notification - ([252c7c3](https://github.com/vicanso/pingap/commit/252c7c3173558ff0c518a5f2c45aea72ca3483b7))
- Adjust prometheus metrics - ([fefb2f3](https://github.com/vicanso/pingap/commit/fefb2f3d446d1a7d71d921b3bd12e5f93c9dc125))
- Merge prometheus push service to simple background service - ([3c27551](https://github.com/vicanso/pingap/commit/3c275510d67d9207ed4c554be8bb1e19cfc4306f))
- Merge let's encrypt and log compress to simple background service - ([6100d36](https://github.com/vicanso/pingap/commit/6100d364252e8466ee98954d7d38fef0050dae0d))

### 📚 Documentation

- Update documents - ([34028d0](https://github.com/vicanso/pingap/commit/34028d065b5952b61ff5c849b6ad30f760b17d2b))

### ⚙️ Miscellaneous Tasks

- Add ignore for mechete - ([de22dd0](https://github.com/vicanso/pingap/commit/de22dd06b610ca182d125b3f1686747f708c65f2))
- Add cargo machete - ([6a42f39](https://github.com/vicanso/pingap/commit/6a42f39f42ca4f8b5e37d9391584998e8f8215e8))

## [0.9.5](https://github.com/vicanso/pingap/compare/v0.9.4..0.9.5) - 2024-12-21

### ⛰️  Features

- Admin panel support set upstream keepalive pool size - ([d6ed036](https://github.com/vicanso/pingap/commit/d6ed036c36c91a79fb5f01a32835618ca7ab1593))
- Support generate certificate from self sigined ca, #66 - ([f1b2f6f](https://github.com/vicanso/pingap/commit/f1b2f6f8c5cd0626ab41ee6958f1bafcbcf1068e))
- Support print default config template - ([c3ea1d6](https://github.com/vicanso/pingap/commit/c3ea1d6df91e5cf773c5f013c0ba5b9489f1e5c2))

### 🐛 Bug Fixes

- Fix spelling - ([a97f232](https://github.com/vicanso/pingap/commit/a97f232bd4ae8909b54537432db4f54d35ac2740))

### 🚜 Refactor

- Use namespace of cache plugin as sub directory - ([e2ef50c](https://github.com/vicanso/pingap/commit/e2ef50c7cd87f38e816b919c6b7a42393db82edd))
- Adjust certificate of acme and self signed - ([69e7f37](https://github.com/vicanso/pingap/commit/69e7f379fa2ed5a61574e4d0aa31828f9bbd7b78))
- Adjust chain and self signed certificate - ([32efe09](https://github.com/vicanso/pingap/commit/32efe09c50c96bcc57898711bd81048949aa87ee))
- Make background service more simplified - ([be8652d](https://github.com/vicanso/pingap/commit/be8652dbe834858bf946480cd64695420ee55d34))
- Remove stale self signed certificate interval - ([a75af2a](https://github.com/vicanso/pingap/commit/a75af2ae8069dbcbe106a1d196fc67e064468d78))
- Adjust validate error of config - ([9ddccb1](https://github.com/vicanso/pingap/commit/9ddccb166c950dad9ec9b5f6053c49953824a700))
- Adjust log for discovery - ([5ffd70a](https://github.com/vicanso/pingap/commit/5ffd70a3f56b7a20ebc050e8dff817caacdd8427))
- Enhance file and tinyufo cache - ([c602154](https://github.com/vicanso/pingap/commit/c6021540201f033208d281c95546fecc3c5474a0))
- Add error log for self signed certificate fail - ([eb97a4d](https://github.com/vicanso/pingap/commit/eb97a4d6491a38186bbfd4cdf5cbd5f2cd46e1ee))

### ⚙️ Miscellaneous Tasks

- Sync pingora latest commit - ([818ee7a](https://github.com/vicanso/pingap/commit/818ee7aafb140aecab4089519371b6ce231807be))

## [0.9.4](https://github.com/vicanso/pingap/compare/v0.9.3..0.9.4) - 2024-12-14

### ⛰️  Features

- File cache support limit tinyufo cache size - ([9aa1219](https://github.com/vicanso/pingap/commit/9aa12195562ec970cb0b0923bb34a93e67125435))

### 🐛 Bug Fixes

- Fix open telemetry init - ([a6784a0](https://github.com/vicanso/pingap/commit/a6784a0f7a6ea42d93db0bee4f8a94c595b4e7c5))
- Fix 80 port for admin plugin, #58 - ([1d41c05](https://github.com/vicanso/pingap/commit/1d41c057f6df561b9549b9c08a4bb015fef6d7e1))

### 🚜 Refactor

- Update package - ([e744805](https://github.com/vicanso/pingap/commit/e74480551eb0eacd258bcc16890114accb385278))
- Adjust acme token directory - ([55413ad](https://github.com/vicanso/pingap/commit/55413ad78b691465a7814ea3c6b05fb17fbd2ef3))
- Save acme token as file - ([00cb15b](https://github.com/vicanso/pingap/commit/00cb15baa01548990925619b8f0ed0da860d996c))
- Save let's encrypt cert and key to config storage - ([6e7b5b7](https://github.com/vicanso/pingap/commit/6e7b5b7991f4dc8afc618117de8cbc8d7e340823))
- Adjust certificate of tls - ([757a75c](https://github.com/vicanso/pingap/commit/757a75cd272cd6cffd9fdb7ccc49a159ff55ba01))

### 📚 Documentation

- Update benchmark - ([3406310](https://github.com/vicanso/pingap/commit/3406310c9d2901b79d18a559c170559287e672e9))

### ⚙️ Miscellaneous Tasks

- Update dependencies - ([571d199](https://github.com/vicanso/pingap/commit/571d19973c9016fc34048c549b6b24dc9fc95134))
- Use rust 1.82.0 - ([f314e83](https://github.com/vicanso/pingap/commit/f314e83ae2bbbbdbb408614c156de542f6378a4e))

## [0.9.3](https://github.com/vicanso/pingap/compare/v0.9.2..0.9.3) - 2024-12-08

### ⛰️  Features

- Support importing config to storage, #58 - ([767df00](https://github.com/vicanso/pingap/commit/767df009fc2c895ac2c59d4640565e1a86b9e8e3))
- Support transparent proxy gateway, #66 - ([14cc735](https://github.com/vicanso/pingap/commit/14cc735964e7a52e4b4aa1c2a53d0e5c55a4002b))

### 🐛 Bug Fixes

- Remove validate from admin get config function, #67 - ([762e1a1](https://github.com/vicanso/pingap/commit/762e1a1030bdac57a070f1ae2004012b0711c7ad))

### 🚜 Refactor

- Adjust location of server - ([43fb471](https://github.com/vicanso/pingap/commit/43fb4714f5e876146b330c11bb13bffd20f281d2))
- Adjust derive debug for location and upstream - ([073c6c2](https://github.com/vicanso/pingap/commit/073c6c2a7086a4c745606998eb06bedc37a207db))
- Add original and compress size - ([8b82709](https://github.com/vicanso/pingap/commit/8b82709d379a0489db7a4fdd534c494ee1fa2a0e))
- Support reading and writing max count for file cache storage - ([aacfb31](https://github.com/vicanso/pingap/commit/aacfb31d8b244c453fed5d38ba87524f44691fc3))
- Adjust let's encrypt renew - ([f596461](https://github.com/vicanso/pingap/commit/f5964611ed435bcd405b4b949fa54956dae06a0e))
- Guess discovery for name addrs, #67 - ([227dd3a](https://github.com/vicanso/pingap/commit/227dd3a2c4d2f10b452eb6c68fdba090e178e7c4))
- Validity checker ignore acme certificate - ([5cf182f](https://github.com/vicanso/pingap/commit/5cf182f56fbd777a213bc56975fefc255ecd0799))

### 📚 Documentation

- Add transparent proxy demo - ([27503f2](https://github.com/vicanso/pingap/commit/27503f2062fb32077f86eef069fdbdc05a408b3c))

### 🧪 Testing

- Fix request entity too large error - ([bb56bc0](https://github.com/vicanso/pingap/commit/bb56bc0bab9d5a7540a5fcb50144fb846366d222))

### ⚙️ Miscellaneous Tasks

- Update pingap service - ([3809608](https://github.com/vicanso/pingap/commit/38096087c417849871a5a20e60a6e79dfcac71b2))

## [0.9.2](https://github.com/vicanso/pingap/compare/v0.9.1..0.9.2) - 2024-11-30

### ⛰️  Features

- Cache plugin support skip handle - ([111ccb6](https://github.com/vicanso/pingap/commit/111ccb623d82e4527195f1cee047f32db08b0c5e))
- Support add admin plugin to server, #58 - ([d9cd254](https://github.com/vicanso/pingap/commit/d9cd254bf4a231605c94f02ec9d05cef44802133))
- Response header plugin support rename header, #61 ([#62](https://github.com/orhun/git-cliff/issues/62)) - ([66b4824](https://github.com/vicanso/pingap/commit/66b48241fad52624c93ec9ae3e5a8ed3a671d40f))

### 🐛 Bug Fixes

- Fix base64 encode of admin auth, #63 - ([a435cbf](https://github.com/vicanso/pingap/commit/a435cbf0606648dae34d2c16bdb0dd1f5c71d264))

### 🚜 Refactor

- Adjust admin login page - ([6e458f2](https://github.com/vicanso/pingap/commit/6e458f22a2714758757b6d8e88af40663fc87481))
- Adjust admin login page - ([9f3825c](https://github.com/vicanso/pingap/commit/9f3825cccb30f5d28061e76de0c76af95352afd1))
- Update open telemetry module ([#59](https://github.com/orhun/git-cliff/issues/59)) - ([2feb080](https://github.com/vicanso/pingap/commit/2feb0805ebd201e3265d095307eecee68c5693b9))
- Adjust get query from etcd connection uri - ([5103c26](https://github.com/vicanso/pingap/commit/5103c26d0cf01d3e5596c49bb10d5c0275ec6e76))

### 🧪 Testing

- Fix clippy result large err - ([fbe27fe](https://github.com/vicanso/pingap/commit/fbe27fe0d2ba95f73479ca5b6243f4502718311d))

### ⚙️ Miscellaneous Tasks

- Update deppendencies - ([626b829](https://github.com/vicanso/pingap/commit/626b829b8d7b5dfe5910b6ede4d0b1ad0853fdde))
- Update modules - ([b4bb67e](https://github.com/vicanso/pingap/commit/b4bb67eae34d243a966b0a484c8572a594243c38))
- Add pingap service config - ([e008557](https://github.com/vicanso/pingap/commit/e00855760d22c465c7b4f510f6087b0c594813c6))

## [0.9.1](https://github.com/vicanso/pingap/compare/v0.9.0..0.9.1) - 2024-11-23

### ⛰️  Features

- Split and save the config as single toml in separation mode - ([562085b](https://github.com/vicanso/pingap/commit/562085b0d2cda2724739b83cbc93cabe7363cbb5))
- Supports days_ago and time_point_hour parameters for log compression - ([ee76bd7](https://github.com/vicanso/pingap/commit/ee76bd7313d2d6deee1b426f24c55e4398bd0759))
- Admin argument supports path - ([d676aeb](https://github.com/vicanso/pingap/commit/d676aeb06438ef4e1d5433dce6a542f0a2eb481b))
- Supports log compression ([#57](https://github.com/orhun/git-cliff/issues/57)) - ([b6be388](https://github.com/vicanso/pingap/commit/b6be388f7e1910d04a7a4002fdbb5fab678366dc))
- Health check supports grpc protocol ([#56](https://github.com/orhun/git-cliff/issues/56)) - ([165fa8a](https://github.com/vicanso/pingap/commit/165fa8aca23011517c21929c13d01c7421232a57))
- Support pingap accept encoding adjustment plugin - ([22ab2fc](https://github.com/vicanso/pingap/commit/22ab2fc68500530cfb06423ece504fe146dee62e))
- Show validity date of certificate - ([9d40a98](https://github.com/vicanso/pingap/commit/9d40a98acba45dc5fc82675b1e6064ad5f0fc30f))
- Path rewrite support variable substitution - ([4c62dc2](https://github.com/vicanso/pingap/commit/4c62dc25a2b160f1d4588b4389cab2c928450338))
- Server and location support grpc web module - ([e353aa6](https://github.com/vicanso/pingap/commit/e353aa67090a231c9dac2aa91bc6934c8911c646))
- Location host match supports regex - ([8498168](https://github.com/vicanso/pingap/commit/84981687261eddcd3e9006ffae6d1ef5163634ef))
- Tinyufo cache supports remove function - ([23833bf](https://github.com/vicanso/pingap/commit/23833bf13e17d011bf55bf35c6adf470ff225000))

### 🐛 Bug Fixes

- Fix non-latin name of config, #55 - ([b7b5129](https://github.com/vicanso/pingap/commit/b7b5129f0ac36d5c6c2f14d7a8158169f7addf15))
- Fix lint error - ([7cea336](https://github.com/vicanso/pingap/commit/7cea33643c7a4a208f8e45a1a80d773021751e2c))

### 🚜 Refactor

- Create toml config if if not exists - ([46b17e7](https://github.com/vicanso/pingap/commit/46b17e7b0aef054fb1a42ab5e7f34a0effa3b358))
- Add debug for proxy http trait - ([025031e](https://github.com/vicanso/pingap/commit/025031e626e585d9b59e2b616c6c5b579b9dadab))
- Add static serve example - ([2384ffe](https://github.com/vicanso/pingap/commit/2384ffe5c9b886733b4050a678cb3a3a049c8cf9))
- Adjust certificate editor - ([20acd3e](https://github.com/vicanso/pingap/commit/20acd3edf96bdee0f4ab6259da8a5f3a69b18b1b))
- Ctx supports add variable function - ([cd66f0d](https://github.com/vicanso/pingap/commit/cd66f0db80d9b75741a3f0776b494e1e0f0dfa21))
- Adjust regex capture for variables - ([9ade424](https://github.com/vicanso/pingap/commit/9ade4247fd953715bf460a6a2a49a6d734a6f4e4))
- Update logo of pingap - ([01ffb87](https://github.com/vicanso/pingap/commit/01ffb876b8fd71ccb4d2b38d3d42c5fb1ac8f478))
- Update opentelemetry - ([9a04df1](https://github.com/vicanso/pingap/commit/9a04df1857059711a161eaf85b60e1097f505f94))

### 📚 Documentation

- Add grpc web example - ([10001c3](https://github.com/vicanso/pingap/commit/10001c3fdbf230f406d744dc5aae372c99b76d53))
- Add proxy upstream example - ([e7fbacd](https://github.com/vicanso/pingap/commit/e7fbacd4ad721cac79f5f85810f02d7eb56e8493))

### 🧪 Testing

- Add purge test for cache plugin - ([1411704](https://github.com/vicanso/pingap/commit/1411704819802016e157946ec66443efc9b20962))
- Add test for basic auth plugin - ([04d1ec0](https://github.com/vicanso/pingap/commit/04d1ec0aee48ba1324b6bf22d297f4355be897ab))
- Add test for config - ([9c13cbb](https://github.com/vicanso/pingap/commit/9c13cbb8569c8aff47a746b6173eb72e4e696a6f))

### ⚙️ Miscellaneous Tasks

- Update pingora version - ([5bc53d3](https://github.com/vicanso/pingap/commit/5bc53d35ae158689d72ee388ea63ab7ade56a9eb))
- Using ubuntu 18.04 as the build system - ([8a592e4](https://github.com/vicanso/pingap/commit/8a592e4638cf34d33c3a6782e8cf68be1ab21db0))
- Benchmark test - ([0e519eb](https://github.com/vicanso/pingap/commit/0e519eb0f4156919477770db478130390b44bd05))
- Use latest commit pingora - ([7199e3c](https://github.com/vicanso/pingap/commit/7199e3ce72887001f584b02e87f435b4d6211053))

## [0.9.0](https://github.com/vicanso/pingap/compare/v0.8.12..0.9.0) - 2024-11-02

### ⛰️  Features

- Support user agent restriction plugin - ([c97adcd](https://github.com/vicanso/pingap/commit/c97adcd5ff8eb317ac1161e77139b8ddec713005))
- Support get storage value for pingap - ([e51a076](https://github.com/vicanso/pingap/commit/e51a076529c73bf7c07cca145d570f484051fc95))
- Support aes encrypt and decrypt - ([b38843f](https://github.com/vicanso/pingap/commit/b38843f83eca7221467648c3eaca1565e179fbf8))

### 🚜 Refactor

- Adjust aes encrypt and decrypt - ([f700ff7](https://github.com/vicanso/pingap/commit/f700ff789329ff5e2ac8eefd2c72ce8dc0a7447f))
- Adjust prometheus - ([2c86d21](https://github.com/vicanso/pingap/commit/2c86d217108a0b093239c3b76e2c29d24d5442d3))
- Adjust omit includes value - ([d2b2306](https://github.com/vicanso/pingap/commit/d2b23063157e5ac154bb005d67ab63ddcea09201))

### ⚙️ Miscellaneous Tasks

- Update pingora version - ([b9533d6](https://github.com/vicanso/pingap/commit/b9533d67c437d1dbb5b8dd11b48e91ac59934ed0))

## [0.8.12](https://github.com/vicanso/pingap/compare/v0.8.11..0.8.12) - 2024-10-27

### ⛰️  Features

- Support file storage clear background service - ([4e4afcd](https://github.com/vicanso/pingap/commit/4e4afcdda32670589b4bf58f933b04c46d72e70d))
- Support server addr and port for response header - ([7ae4ed1](https://github.com/vicanso/pingap/commit/7ae4ed1575ec8457dd86f263011a8a109a84a6dc))
- Support check cache control for cache plugin - ([ba48ed5](https://github.com/vicanso/pingap/commit/ba48ed5a4016b66fcff709ec85751619be07ef8f))
- Support pingap config preview - ([42b3ff8](https://github.com/vicanso/pingap/commit/42b3ff858775dd7325bebc214ecb50d99aa77576))
- Support get connection id from context - ([139c04c](https://github.com/vicanso/pingap/commit/139c04c071c7bda8f0afd43e7cc26c1450b359b7))

### 🐛 Bug Fixes

- Fix fd and connection count - ([9def503](https://github.com/vicanso/pingap/commit/9def50380444dd33524dfabf79a7e3c481e7487e))
- Fix process id - ([ae4f946](https://github.com/vicanso/pingap/commit/ae4f946b1cc5cb5d8a725edd7407e2454e90579a))
- Fix default threads of service - ([e2a2a68](https://github.com/vicanso/pingap/commit/e2a2a68b48a1cc5212a6437b22b99904a9c140d8))
- Fix prefix of redirect plugin - ([97fc5e0](https://github.com/vicanso/pingap/commit/97fc5e06815d8403baa5a92954024a83cdce2212))
- Fix connection id for windows - ([1d21562](https://github.com/vicanso/pingap/commit/1d21562e03080d3b7b50740c4cdce2c468154cb9))

### 🚜 Refactor

- Add fd and tcp default for home page - ([9b824f8](https://github.com/vicanso/pingap/commit/9b824f8395f6995fb3c1e598be2bcee806e66b62))
- Adjust stats of pingap - ([99f0183](https://github.com/vicanso/pingap/commit/99f0183357c573c15349a819942f16263a80f602))
- Adjust common service task - ([718ab0e](https://github.com/vicanso/pingap/commit/718ab0e687931e39b5f43f5a4fe73c52c8cd87b5))
- Set default certificate for none server name - ([d5fb595](https://github.com/vicanso/pingap/commit/d5fb59540fcdc9566957450d292e0151d428f802))
- Adjust web admin for open telemetry and pyroscope - ([3a79342](https://github.com/vicanso/pingap/commit/3a7934283d78364fb6b7d8c2320fad1341f82c87))

### ⚙️ Miscellaneous Tasks

- Update dependencies - ([296fd10](https://github.com/vicanso/pingap/commit/296fd1034fc365016a63eb6aa0149a61ea5eb328))

## [0.8.11](https://github.com/vicanso/pingap/compare/v0.8.10..0.8.11) - 2024-10-19

### ⛰️  Features

- Support daily rolling log - ([34c99e1](https://github.com/vicanso/pingap/commit/34c99e1aa8f8f67340cb6044f46b2ef45c7033bb))

### 🐛 Bug Fixes

- Fix lint error - ([fc40efe](https://github.com/vicanso/pingap/commit/fc40efe8eec386f36add0937f87a87dcf312e8bb))

### 🚜 Refactor

- Support windows ([#47](https://github.com/orhun/git-cliff/issues/47)) - ([ede1024](https://github.com/vicanso/pingap/commit/ede1024e88d75ab7167781c22864bf59b31c748a))
- Adjust tracking feature for prometheus and open telemetry ([#46](https://github.com/orhun/git-cliff/issues/46)) - ([f46edc8](https://github.com/vicanso/pingap/commit/f46edc879290e8dc9050bee949e868295e24b0ae))
- Adjust main header - ([0e38e1f](https://github.com/vicanso/pingap/commit/0e38e1feb8032ad5a43faa05eaeb5fbb29c88ab6))
- Support more header for http - ([24267bd](https://github.com/vicanso/pingap/commit/24267bd2055844e5118a9d0e13abf582986feb74))
- Support more rolling type - ([538ba7a](https://github.com/vicanso/pingap/commit/538ba7a95bb5fb850c613c1495ad0391657f3811))
- Adjust label of pingap config web page - ([2b917cf](https://github.com/vicanso/pingap/commit/2b917cf60dfd6eeba2ba3fc2f1574aeed6b51fbf))
- Add tracking and kernel for basic info - ([d7ed17d](https://github.com/vicanso/pingap/commit/d7ed17dffeeaba065f641cc3e0faa6c2412b18dc))
- Adjust sentry optional - ([d778449](https://github.com/vicanso/pingap/commit/d778449e13008b17d0d53ea05e459e0341b569a1))

### ⚙️ Miscellaneous Tasks

- Update workflow - ([adc53e8](https://github.com/vicanso/pingap/commit/adc53e8fc77f780b6685be17fb3a3bfe8ae6c94a))
- Update workflow - ([681620d](https://github.com/vicanso/pingap/commit/681620d8d3943432b8984e2c2eef91a6567ce248))

## [0.8.10](https://github.com/vicanso/pingap/compare/v0.8.8..0.8.10) - 2024-10-13

### ⛰️  Features

- Support more infomations for stats - ([ec74050](https://github.com/vicanso/pingap/commit/ec74050f5ee59016a3ea2c9fab99598aa5751ce6))

### 🧪 Testing

- Fix test - ([acda41e](https://github.com/vicanso/pingap/commit/acda41e40772859f9acc00eb85f1d7b5578d6ac0))

### ⚙️ Miscellaneous Tasks

- Use ubuntu 20.04 for workflow - ([af70c91](https://github.com/vicanso/pingap/commit/af70c913bbc974a09e8a2a5215b8045b8ffe5fba))
- Version 0.8.9 - ([9241030](https://github.com/vicanso/pingap/commit/9241030ea2ffa29987549a6b9e89fec93d2c9a15))
- Version 0.8.8 - ([bcb5ef4](https://github.com/vicanso/pingap/commit/bcb5ef46f1f1be374b6e5e932451bc0ad11684fe))
- Update components - ([746294e](https://github.com/vicanso/pingap/commit/746294e32be82b149071e51bc4465f4bb3de9daa))

## [0.8.9](https://github.com/vicanso/pingap/compare/v0.8.8..0.8.9) - 2024-10-13

### ⛰️  Features

- Support more infomations for stats - ([ec74050](https://github.com/vicanso/pingap/commit/ec74050f5ee59016a3ea2c9fab99598aa5751ce6))

### 🧪 Testing

- Fix test - ([acda41e](https://github.com/vicanso/pingap/commit/acda41e40772859f9acc00eb85f1d7b5578d6ac0))

### ⚙️ Miscellaneous Tasks

- Version 0.8.8 - ([bcb5ef4](https://github.com/vicanso/pingap/commit/bcb5ef46f1f1be374b6e5e932451bc0ad11684fe))
- Update components - ([746294e](https://github.com/vicanso/pingap/commit/746294e32be82b149071e51bc4465f4bb3de9daa))

## [0.8.8](https://github.com/vicanso/pingap/compare/v0.8.8..0.8.8) - 2024-10-13

### ⛰️  Features

- Support more infomations for stats - ([ec74050](https://github.com/vicanso/pingap/commit/ec74050f5ee59016a3ea2c9fab99598aa5751ce6))

### 🧪 Testing

- Fix test - ([acda41e](https://github.com/vicanso/pingap/commit/acda41e40772859f9acc00eb85f1d7b5578d6ac0))

### ⚙️ Miscellaneous Tasks

- Update components - ([746294e](https://github.com/vicanso/pingap/commit/746294e32be82b149071e51bc4465f4bb3de9daa))

## [0.8.7](https://github.com/vicanso/pingap/compare/v0.8.1..0.8.7) - 2024-09-29

### ⛰️  Features

- Support gzip for admin - ([308d226](https://github.com/vicanso/pingap/commit/308d2266487a8b4a8d6e13eb1c17240df0772ae8))
- Web admin supports combined auth plugin config - ([8ec0960](https://github.com/vicanso/pingap/commit/8ec09600d280aace01390ce89a64ca95f7ea50cb))
- Add combined auth plugin - ([69f931b](https://github.com/vicanso/pingap/commit/69f931b1bfec44f712712187ed4b476b7982d300))
- Support accept encoding adjustment plugin - ([aebc237](https://github.com/vicanso/pingap/commit/aebc237d657910653642d86f0330ed8c9f7da235))
- Support purge http cache - ([0e0ffa7](https://github.com/vicanso/pingap/commit/0e0ffa7fb3fb79e3cf505cb5fde67b8c51aced33))

### 🐛 Bug Fixes

- Fix get location of empty host - ([30b48ea](https://github.com/vicanso/pingap/commit/30b48ea88c0bb2a92c3045a0d3a6c1ac2d66290f))
- Fix certificate summary list - ([c176296](https://github.com/vicanso/pingap/commit/c17629668d8d4de4703cb11a917b93a3d3642847))
- Fix get weight of location - ([1b8d094](https://github.com/vicanso/pingap/commit/1b8d09413030a56501f431e91c1846f2a2b7dc98))
- Fix select category of plugin - ([1ad25aa](https://github.com/vicanso/pingap/commit/1ad25aa15179cb324008346b598d5f97fde6e9de))
- Adjust base path for static serve - ([64cdf29](https://github.com/vicanso/pingap/commit/64cdf29c5f91aa5437ce3cb8247f4ba6837b76f4))
- Fix lint - ([0351267](https://github.com/vicanso/pingap/commit/0351267779ab81804ab11bb132a5e235d577221e))

### 🚜 Refactor

- Adjust remove popup over - ([cff3354](https://github.com/vicanso/pingap/commit/cff3354d9f90eea6e053bff05734232a07144814))
- Adjust home page - ([53e006b](https://github.com/vicanso/pingap/commit/53e006bb31a111a41d5a5483b345e0a1cb24bf6a))
- Adjust home page - ([e322dc4](https://github.com/vicanso/pingap/commit/e322dc4ed86ee9bdbafe04c580832126ace707e8))
- Adjust config tabs - ([48989db](https://github.com/vicanso/pingap/commit/48989dba1971eca181acf12d97e1eecc9ec55007))
- Adjust config editor - ([cb0ea53](https://github.com/vicanso/pingap/commit/cb0ea53e7e7085e78ca53e68c6df1b658a2e1626))
- Adjust i18n - ([4c4b8b6](https://github.com/vicanso/pingap/commit/4c4b8b6c48a24e88712536397896a18fc451a1a1))

### 📚 Documentation

- Update CHANGELOG - ([b8498b8](https://github.com/vicanso/pingap/commit/b8498b8ca44e9c6b6fc20023f9251148122b26ce))

### ⚙️ Miscellaneous Tasks

- Version 0.8.6 - ([5bf9602](https://github.com/vicanso/pingap/commit/5bf9602b599305ff40aaacf0f7237ed4280a8394))
- Fix spelling - ([0ffb5e1](https://github.com/vicanso/pingap/commit/0ffb5e17c284ed9ae039897764036754718a86bc))
- Version 0.8.5 - ([80c0253](https://github.com/vicanso/pingap/commit/80c0253ba829d64b9cf9b428b80a7128e45e6218))
- Update cargo msrv - ([0f73b82](https://github.com/vicanso/pingap/commit/0f73b824257ca47395fb0f9519be2c1bb6940428))
- Version 0.8.4 - ([a870107](https://github.com/vicanso/pingap/commit/a87010770dd5ad10d5a4de8d6c59a23bf3c3de9d))
- Version 0.8.3 - ([9c139b8](https://github.com/vicanso/pingap/commit/9c139b8d4ff5af5ab4cee3a7408f8a532687407b))
- Version 0.8.2 - ([daf9a19](https://github.com/vicanso/pingap/commit/daf9a19516d63162a6f4bcd415f7a0cdef71f40b))
- Update dependencies - ([ca80442](https://github.com/vicanso/pingap/commit/ca80442b8d55cfc87328c8d5626cff3fb3c7bc39))

## [0.8.6](https://github.com/vicanso/pingap/compare/v0.8.1..0.8.6) - 2024-09-29

### ⛰️  Features

- Support gzip for admin - ([308d226](https://github.com/vicanso/pingap/commit/308d2266487a8b4a8d6e13eb1c17240df0772ae8))
- Web admin supports combined auth plugin config - ([8ec0960](https://github.com/vicanso/pingap/commit/8ec09600d280aace01390ce89a64ca95f7ea50cb))
- Add combined auth plugin - ([69f931b](https://github.com/vicanso/pingap/commit/69f931b1bfec44f712712187ed4b476b7982d300))
- Support accept encoding adjustment plugin - ([aebc237](https://github.com/vicanso/pingap/commit/aebc237d657910653642d86f0330ed8c9f7da235))
- Support purge http cache - ([0e0ffa7](https://github.com/vicanso/pingap/commit/0e0ffa7fb3fb79e3cf505cb5fde67b8c51aced33))

### 🐛 Bug Fixes

- Fix certificate summary list - ([c176296](https://github.com/vicanso/pingap/commit/c17629668d8d4de4703cb11a917b93a3d3642847))
- Fix get weight of location - ([1b8d094](https://github.com/vicanso/pingap/commit/1b8d09413030a56501f431e91c1846f2a2b7dc98))
- Fix select category of plugin - ([1ad25aa](https://github.com/vicanso/pingap/commit/1ad25aa15179cb324008346b598d5f97fde6e9de))
- Adjust base path for static serve - ([64cdf29](https://github.com/vicanso/pingap/commit/64cdf29c5f91aa5437ce3cb8247f4ba6837b76f4))
- Fix lint - ([0351267](https://github.com/vicanso/pingap/commit/0351267779ab81804ab11bb132a5e235d577221e))

### 🚜 Refactor

- Adjust remove popup over - ([cff3354](https://github.com/vicanso/pingap/commit/cff3354d9f90eea6e053bff05734232a07144814))
- Adjust home page - ([53e006b](https://github.com/vicanso/pingap/commit/53e006bb31a111a41d5a5483b345e0a1cb24bf6a))
- Adjust home page - ([e322dc4](https://github.com/vicanso/pingap/commit/e322dc4ed86ee9bdbafe04c580832126ace707e8))
- Adjust config tabs - ([48989db](https://github.com/vicanso/pingap/commit/48989dba1971eca181acf12d97e1eecc9ec55007))
- Adjust config editor - ([cb0ea53](https://github.com/vicanso/pingap/commit/cb0ea53e7e7085e78ca53e68c6df1b658a2e1626))
- Adjust i18n - ([4c4b8b6](https://github.com/vicanso/pingap/commit/4c4b8b6c48a24e88712536397896a18fc451a1a1))

### 📚 Documentation

- Update CHANGELOG - ([b8498b8](https://github.com/vicanso/pingap/commit/b8498b8ca44e9c6b6fc20023f9251148122b26ce))

### ⚙️ Miscellaneous Tasks

- Fix spelling - ([0ffb5e1](https://github.com/vicanso/pingap/commit/0ffb5e17c284ed9ae039897764036754718a86bc))
- Version 0.8.5 - ([80c0253](https://github.com/vicanso/pingap/commit/80c0253ba829d64b9cf9b428b80a7128e45e6218))
- Update cargo msrv - ([0f73b82](https://github.com/vicanso/pingap/commit/0f73b824257ca47395fb0f9519be2c1bb6940428))
- Version 0.8.4 - ([a870107](https://github.com/vicanso/pingap/commit/a87010770dd5ad10d5a4de8d6c59a23bf3c3de9d))
- Version 0.8.3 - ([9c139b8](https://github.com/vicanso/pingap/commit/9c139b8d4ff5af5ab4cee3a7408f8a532687407b))
- Version 0.8.2 - ([daf9a19](https://github.com/vicanso/pingap/commit/daf9a19516d63162a6f4bcd415f7a0cdef71f40b))
- Update dependencies - ([ca80442](https://github.com/vicanso/pingap/commit/ca80442b8d55cfc87328c8d5626cff3fb3c7bc39))

## [0.8.5](https://github.com/vicanso/pingap/compare/v0.8.1..0.8.5) - 2024-09-28

### ⛰️  Features

- Support gzip for admin - ([308d226](https://github.com/vicanso/pingap/commit/308d2266487a8b4a8d6e13eb1c17240df0772ae8))
- Web admin supports combined auth plugin config - ([8ec0960](https://github.com/vicanso/pingap/commit/8ec09600d280aace01390ce89a64ca95f7ea50cb))
- Add combined auth plugin - ([69f931b](https://github.com/vicanso/pingap/commit/69f931b1bfec44f712712187ed4b476b7982d300))
- Support accept encoding adjustment plugin - ([aebc237](https://github.com/vicanso/pingap/commit/aebc237d657910653642d86f0330ed8c9f7da235))
- Support purge http cache - ([0e0ffa7](https://github.com/vicanso/pingap/commit/0e0ffa7fb3fb79e3cf505cb5fde67b8c51aced33))

### 🐛 Bug Fixes

- Fix select category of plugin - ([1ad25aa](https://github.com/vicanso/pingap/commit/1ad25aa15179cb324008346b598d5f97fde6e9de))
- Adjust base path for static serve - ([64cdf29](https://github.com/vicanso/pingap/commit/64cdf29c5f91aa5437ce3cb8247f4ba6837b76f4))
- Fix lint - ([0351267](https://github.com/vicanso/pingap/commit/0351267779ab81804ab11bb132a5e235d577221e))

### 🚜 Refactor

- Adjust remove popup over - ([cff3354](https://github.com/vicanso/pingap/commit/cff3354d9f90eea6e053bff05734232a07144814))
- Adjust home page - ([53e006b](https://github.com/vicanso/pingap/commit/53e006bb31a111a41d5a5483b345e0a1cb24bf6a))
- Adjust home page - ([e322dc4](https://github.com/vicanso/pingap/commit/e322dc4ed86ee9bdbafe04c580832126ace707e8))
- Adjust config tabs - ([48989db](https://github.com/vicanso/pingap/commit/48989dba1971eca181acf12d97e1eecc9ec55007))
- Adjust config editor - ([cb0ea53](https://github.com/vicanso/pingap/commit/cb0ea53e7e7085e78ca53e68c6df1b658a2e1626))
- Adjust i18n - ([4c4b8b6](https://github.com/vicanso/pingap/commit/4c4b8b6c48a24e88712536397896a18fc451a1a1))

### 📚 Documentation

- Update CHANGELOG - ([b8498b8](https://github.com/vicanso/pingap/commit/b8498b8ca44e9c6b6fc20023f9251148122b26ce))

### ⚙️ Miscellaneous Tasks

- Update cargo msrv - ([0f73b82](https://github.com/vicanso/pingap/commit/0f73b824257ca47395fb0f9519be2c1bb6940428))
- Version 0.8.4 - ([a870107](https://github.com/vicanso/pingap/commit/a87010770dd5ad10d5a4de8d6c59a23bf3c3de9d))
- Version 0.8.3 - ([9c139b8](https://github.com/vicanso/pingap/commit/9c139b8d4ff5af5ab4cee3a7408f8a532687407b))
- Version 0.8.2 - ([daf9a19](https://github.com/vicanso/pingap/commit/daf9a19516d63162a6f4bcd415f7a0cdef71f40b))
- Update dependencies - ([ca80442](https://github.com/vicanso/pingap/commit/ca80442b8d55cfc87328c8d5626cff3fb3c7bc39))

## [0.8.3](https://github.com/vicanso/pingap/compare/v0.8.1..0.8.3) - 2024-09-25

### ⛰️  Features

- Web admin supports combined auth plugin config - ([8ec0960](https://github.com/vicanso/pingap/commit/8ec09600d280aace01390ce89a64ca95f7ea50cb))
- Add combined auth plugin - ([69f931b](https://github.com/vicanso/pingap/commit/69f931b1bfec44f712712187ed4b476b7982d300))
- Support accept encoding adjustment plugin - ([aebc237](https://github.com/vicanso/pingap/commit/aebc237d657910653642d86f0330ed8c9f7da235))
- Support purge http cache - ([0e0ffa7](https://github.com/vicanso/pingap/commit/0e0ffa7fb3fb79e3cf505cb5fde67b8c51aced33))

### 🐛 Bug Fixes

- Adjust base path for static serve - ([64cdf29](https://github.com/vicanso/pingap/commit/64cdf29c5f91aa5437ce3cb8247f4ba6837b76f4))
- Fix lint - ([0351267](https://github.com/vicanso/pingap/commit/0351267779ab81804ab11bb132a5e235d577221e))

### 🚜 Refactor

- Adjust home page - ([e322dc4](https://github.com/vicanso/pingap/commit/e322dc4ed86ee9bdbafe04c580832126ace707e8))
- Adjust config tabs - ([48989db](https://github.com/vicanso/pingap/commit/48989dba1971eca181acf12d97e1eecc9ec55007))
- Adjust config editor - ([cb0ea53](https://github.com/vicanso/pingap/commit/cb0ea53e7e7085e78ca53e68c6df1b658a2e1626))
- Adjust i18n - ([4c4b8b6](https://github.com/vicanso/pingap/commit/4c4b8b6c48a24e88712536397896a18fc451a1a1))

### 📚 Documentation

- Update CHANGELOG - ([b8498b8](https://github.com/vicanso/pingap/commit/b8498b8ca44e9c6b6fc20023f9251148122b26ce))

### ⚙️ Miscellaneous Tasks

- Version 0.8.3 - ([9c139b8](https://github.com/vicanso/pingap/commit/9c139b8d4ff5af5ab4cee3a7408f8a532687407b))
- Version 0.8.2 - ([daf9a19](https://github.com/vicanso/pingap/commit/daf9a19516d63162a6f4bcd415f7a0cdef71f40b))
- Update dependencies - ([ca80442](https://github.com/vicanso/pingap/commit/ca80442b8d55cfc87328c8d5626cff3fb3c7bc39))

## [0.8.3](https://github.com/vicanso/pingap/compare/v0.8.1..0.8.3) - 2024-09-25

### ⛰️  Features

- Web admin supports combined auth plugin config - ([8ec0960](https://github.com/vicanso/pingap/commit/8ec09600d280aace01390ce89a64ca95f7ea50cb))
- Add combined auth plugin - ([69f931b](https://github.com/vicanso/pingap/commit/69f931b1bfec44f712712187ed4b476b7982d300))
- Support accept encoding adjustment plugin - ([aebc237](https://github.com/vicanso/pingap/commit/aebc237d657910653642d86f0330ed8c9f7da235))
- Support purge http cache - ([0e0ffa7](https://github.com/vicanso/pingap/commit/0e0ffa7fb3fb79e3cf505cb5fde67b8c51aced33))

### 🐛 Bug Fixes

- Adjust base path for static serve - ([64cdf29](https://github.com/vicanso/pingap/commit/64cdf29c5f91aa5437ce3cb8247f4ba6837b76f4))
- Fix lint - ([0351267](https://github.com/vicanso/pingap/commit/0351267779ab81804ab11bb132a5e235d577221e))

### 🚜 Refactor

- Adjust home page - ([e322dc4](https://github.com/vicanso/pingap/commit/e322dc4ed86ee9bdbafe04c580832126ace707e8))
- Adjust config tabs - ([48989db](https://github.com/vicanso/pingap/commit/48989dba1971eca181acf12d97e1eecc9ec55007))
- Adjust config editor - ([cb0ea53](https://github.com/vicanso/pingap/commit/cb0ea53e7e7085e78ca53e68c6df1b658a2e1626))
- Adjust i18n - ([4c4b8b6](https://github.com/vicanso/pingap/commit/4c4b8b6c48a24e88712536397896a18fc451a1a1))

### ⚙️ Miscellaneous Tasks

- Version 0.8.3 - ([9c139b8](https://github.com/vicanso/pingap/commit/9c139b8d4ff5af5ab4cee3a7408f8a532687407b))
- Version 0.8.2 - ([daf9a19](https://github.com/vicanso/pingap/commit/daf9a19516d63162a6f4bcd415f7a0cdef71f40b))
- Update dependencies - ([ca80442](https://github.com/vicanso/pingap/commit/ca80442b8d55cfc87328c8d5626cff3fb3c7bc39))

## [0.8.2](https://github.com/vicanso/pingap/compare/v0.8.1..0.8.2) - 2024-09-21

### ⛰️  Features

- Add combined auth plugin - ([69f931b](https://github.com/vicanso/pingap/commit/69f931b1bfec44f712712187ed4b476b7982d300))
- Support accept encoding adjustment plugin - ([aebc237](https://github.com/vicanso/pingap/commit/aebc237d657910653642d86f0330ed8c9f7da235))
- Support purge http cache - ([0e0ffa7](https://github.com/vicanso/pingap/commit/0e0ffa7fb3fb79e3cf505cb5fde67b8c51aced33))

### 🐛 Bug Fixes

- Fix lint - ([0351267](https://github.com/vicanso/pingap/commit/0351267779ab81804ab11bb132a5e235d577221e))

### ⚙️ Miscellaneous Tasks

- Update dependencies - ([ca80442](https://github.com/vicanso/pingap/commit/ca80442b8d55cfc87328c8d5626cff3fb3c7bc39))

## [0.8.1](https://github.com/vicanso/pingap/compare/v0.8.0..0.8.1) - 2024-09-07

### ⛰️  Features

- Support hot reload certificates - ([202c5d7](https://github.com/vicanso/pingap/commit/202c5d799fa566dd60165a49a39148e8342bde40))
- Support sync config to other storage - ([e66740d](https://github.com/vicanso/pingap/commit/e66740d389ef5a792131a6e0b9d0c1908ab866d2))

### 🚜 Refactor

- Adjust certificate reload - ([e6b5e04](https://github.com/vicanso/pingap/commit/e6b5e0496cab829b1021e74f7ff51965587fcfa7))
- Adjust certificate of config - ([a5e484a](https://github.com/vicanso/pingap/commit/a5e484af9634d8cab8e29436656f6e891ea0c8a3))
- Adjust stats and compression plugin - ([2334f5a](https://github.com/vicanso/pingap/commit/2334f5a395c5cde8e1650b2fc27c3626193a9239))
- Set max limit for tcp probe count - ([8da5d08](https://github.com/vicanso/pingap/commit/8da5d08cc059d5ae58912a1d4a546b2c0b4f8d72))

### ⚙️ Miscellaneous Tasks

- Version 0.8.1 - ([8083922](https://github.com/vicanso/pingap/commit/80839223e8f1aae688cf7314cdf849d07064966e))
- Update dependencies - ([a612d45](https://github.com/vicanso/pingap/commit/a612d45b88ac4ab2f86b4f5a4124681c9d23a4b4))

## [0.8.0](https://github.com/vicanso/pingap/compare/v0.7.0..0.8.0) - 2024-08-31

### ⛰️  Features

- Support observe config update for etcd storage - ([622ef94](https://github.com/vicanso/pingap/commit/622ef94cc2a5648f00f27503435691b571d2cf30))
- Support docker service discovery - ([3bed37b](https://github.com/vicanso/pingap/commit/3bed37b19e24cf5f6cf137c117bd185c84430232))
- Support upstream and location updated notification - ([ee73fac](https://github.com/vicanso/pingap/commit/ee73fac1774612c2da34c5665114e6bf651976ef))

### 🐛 Bug Fixes

- Fix docker discovery find by name - ([8aaec59](https://github.com/vicanso/pingap/commit/8aaec59dfc5accfab6c88de58e418a401d55d230))
- Fix get version of rustc - ([c03b4ac](https://github.com/vicanso/pingap/commit/c03b4ac253d98bf888f58cdca80e66ff15aa56ff))

### 🚜 Refactor

- Adjust http cache plugin - ([0401080](https://github.com/vicanso/pingap/commit/0401080c14d7cc29768e28f2c786f307041e4076))
- Adjust docker service discover for label filter - ([925a105](https://github.com/vicanso/pingap/commit/925a1057ba857b7e9af3a211a17220a02ce4becf))
- Adjust config reload handle - ([fc4d6e7](https://github.com/vicanso/pingap/commit/fc4d6e7a8434ac891ad3d1a522ec804e3f9fc5a0))
- Adjust proxy server - ([15e6143](https://github.com/vicanso/pingap/commit/15e61436320cb906774e189bb4c297954edecd50))
- Adjust discovery and otel - ([7a61860](https://github.com/vicanso/pingap/commit/7a61860a00e55901fea0836edc5ef93f3a514637))
- Adjust cache modules - ([ef7ce98](https://github.com/vicanso/pingap/commit/ef7ce9831875e37aaf08b3ae3134930db6e915aa))
- Adjust acme handler - ([c6ea96c](https://github.com/vicanso/pingap/commit/c6ea96cb344cbacfc1a441f7831e67534877beb1))
- Remove unused features - ([a39b1ce](https://github.com/vicanso/pingap/commit/a39b1ce752b663d2dde3d0db3b8d953061d5f191))
- Adjust dns service discovery - ([ec2f190](https://github.com/vicanso/pingap/commit/ec2f190db3a7d7f48dab7399fabf33ebb9ce9464))
- Adjust tls validity handle - ([87f8a74](https://github.com/vicanso/pingap/commit/87f8a744b5d31f0b19cad4074bc98e04943537aa))
- Add realod fail notification for web hook - ([85be103](https://github.com/vicanso/pingap/commit/85be1035f40dbe2ba9a73a6814395632511d589a))
- Adjust plugin reload function - ([cf5e8f5](https://github.com/vicanso/pingap/commit/cf5e8f5f66fb7621f87c899e797f97e8931c01a4))
- Adjust sentry client options - ([46f85e6](https://github.com/vicanso/pingap/commit/46f85e610a58233dd086cb080ece4c9b8929f5ec))
- Support auto reload plugin handler - ([f8ea609](https://github.com/vicanso/pingap/commit/f8ea6090f785ef33558cbab241d903917db14644))
- Adjust scopeguard for reading writing count - ([44234e0](https://github.com/vicanso/pingap/commit/44234e00e3870070184060a3c4f285b8517ce35f))
- Adjust backend observe notification - ([6065894](https://github.com/vicanso/pingap/commit/6065894448cfb538ee98454574042377d92c306d))
- Adjust base64 encode and decode - ([69a84af](https://github.com/vicanso/pingap/commit/69a84af7fdaefaef15fbcfda0b44eb20a68ff98d))
- Adjust error handler - ([121f428](https://github.com/vicanso/pingap/commit/121f428c71c2e3d1c7c6566cfdc6e4b6a4a5ae8a))

### 📚 Documentation

- Update documents, #21 - ([8d39a6b](https://github.com/vicanso/pingap/commit/8d39a6bd3ded554323041cc0d0c11560e377b449))

### ⚙️ Miscellaneous Tasks

- Version 0.8.0 - ([27cdc8e](https://github.com/vicanso/pingap/commit/27cdc8edefda33e79148be1ab8ee9ce7b4da9a67))
- Update dependencies - ([3d54394](https://github.com/vicanso/pingap/commit/3d543941308c9fe27a476a614b3563c509a9dd54))
- Add security audit - ([fc281c9](https://github.com/vicanso/pingap/commit/fc281c9e76b694860fc70c13fb925778177d9c28))

## [0.7.0](https://github.com/vicanso/pingap/compare/v0.6.2..0.7.0) - 2024-08-10

### ⛰️  Features

- Support get arguments from env - ([33ed2a8](https://github.com/vicanso/pingap/commit/33ed2a88091d4ac3e0ae3faa1d443e9c3c992b58))
- Support opentelemetry ([#20](https://github.com/orhun/git-cliff/issues/20)) - ([d50596c](https://github.com/vicanso/pingap/commit/d50596c5882ad91744dd19eba69232fc142bb438))
- Add docker-compose template config, #19 - ([534c0b5](https://github.com/vicanso/pingap/commit/534c0b53b93e81eaa8aaeff471b633113076df9c))
- Support backend health observe handler - ([5f5892b](https://github.com/vicanso/pingap/commit/5f5892baa862bb02476f9f8d302372ec885871e0))
- Support different backends webhook event - ([bccc695](https://github.com/vicanso/pingap/commit/bccc6958232b7d211a0d17c3aeb7e035622c3bf4))
- Add rustc version to basic info - ([ad21162](https://github.com/vicanso/pingap/commit/ad21162b3825b1ba298bd4cba8aff68e4634ece3))
- Support delay for mock response plugin - ([1f368c3](https://github.com/vicanso/pingap/commit/1f368c3f3f63595013a8bbd3b0451136c5ad2e50))

### 🐛 Bug Fixes

- Fixed dns discovery not update backend health status - ([f6f8b0a](https://github.com/vicanso/pingap/commit/f6f8b0a998ae99e4fedbfd2a665fe0951ee8bf0c))

### 🚜 Refactor

- Update pingora version - ([aa8c96e](https://github.com/vicanso/pingap/commit/aa8c96e322be3f782f556bf300a82ad9e4a0bec7))
- Support more params for opentelemetry - ([66694b0](https://github.com/vicanso/pingap/commit/66694b01374d19b1428bf0d34aa29dce574b769c))
- Adjust auto reload and restart handler - ([b8f8799](https://github.com/vicanso/pingap/commit/b8f87997d96fc0ad4f6a70709e4e054d59302832))
- Adjust conf parameter get from env - ([778d944](https://github.com/vicanso/pingap/commit/778d94487ee939a3a5d66b50e659f3f8ec9989b9))
- Adjust open telemetry for each server service, not global - ([e022cf3](https://github.com/vicanso/pingap/commit/e022cf3c07791d453e3b6fc3882a7545e54b9d30))
- Adjust http status code of error - ([db351fb](https://github.com/vicanso/pingap/commit/db351fb6dfe334f8bbeff2beebe640de854a6e90))
- Adjust file cache stats - ([462f46f](https://github.com/vicanso/pingap/commit/462f46f99b880556c67e15df6a7cacb727f520de))
- Set ip strategy for better performance - ([1e701c2](https://github.com/vicanso/pingap/commit/1e701c2cc00fba07090da36db03c88e9c5386324))
- Adjust dns timeout for lookup ip - ([9b9a6b8](https://github.com/vicanso/pingap/commit/9b9a6b883c765dc978938e1e4df76ca1ad825f2c))
- Adjust configuration diff handler - ([3f283f4](https://github.com/vicanso/pingap/commit/3f283f430dfeae7b9d6d3b44b6a09f70ae7b3285))
- Adjust error message - ([d7a2d3c](https://github.com/vicanso/pingap/commit/d7a2d3cba0f530a3550bef994f40d3c409b927dd))
- Adjust upstream and location update handler - ([1ea5e92](https://github.com/vicanso/pingap/commit/1ea5e92e8755ae5a433f22a80da0c411f1e6a4d2))
- Adjust acme and rcgen - ([8a8b12d](https://github.com/vicanso/pingap/commit/8a8b12da9390ea2e5eefb63ef4f5116cd6090924))
- Adjust update and health check frequency - ([25dbc7b](https://github.com/vicanso/pingap/commit/25dbc7bb98732ee0143f968cda6ac4f42d28a211))
- Adjust http cache storage trait - ([aafde95](https://github.com/vicanso/pingap/commit/aafde955b39f20dbef099fd93f374ee810b7afd0))
- Adjust webhook notification - ([8ec4fcc](https://github.com/vicanso/pingap/commit/8ec4fccbf34b4cba874b99f5a0e07d8f421ab17a))
- Adjust prometheus timing - ([de46260](https://github.com/vicanso/pingap/commit/de46260e1cadfd714005e2e6b8f55228af1133f0))

## [0.6.2](https://github.com/vicanso/pingap/compare/v0.6.1..0.6.2) - 2024-07-26

### ⛰️  Features

- Support delay processing for plugin auth fail - ([a272b1c](https://github.com/vicanso/pingap/commit/a272b1c252d6fdc45db10d7b0251f35856db3fc9))
- Add cache reading and writing for prometheus metrics - ([171d3f2](https://github.com/vicanso/pingap/commit/171d3f2181e7c9236c2e9047f9f693a695368099))
- Support get processing count of file cache - ([e9392a1](https://github.com/vicanso/pingap/commit/e9392a1b759fa2a8c1d41a72dbc08ee477cd6235))
- Set upstream processing count to prometheus metrics - ([38503fb](https://github.com/vicanso/pingap/commit/38503fbcf0c04b924253fb7e9912bb023d1b9a54))
- Set upstream connected count to prometheus metrics - ([8fe5d37](https://github.com/vicanso/pingap/commit/8fe5d376abcdbb9f2c0cb1016e47ec4784914fbd))

### 🐛 Bug Fixes

- Fix wrong chain certificate - ([8448010](https://github.com/vicanso/pingap/commit/8448010a578a88395a63a82639e086922213935b))

### 🚜 Refactor

- Adjust dns resolve timeout - ([7aae593](https://github.com/vicanso/pingap/commit/7aae5934052b8f022d9103cf98cc66bcbd50508b))
- Adjust configuration hot reload - ([2b79357](https://github.com/vicanso/pingap/commit/2b793570dbf78803ae1c923c42e7df040d7337b2))
- Add error type for error template - ([4f18011](https://github.com/vicanso/pingap/commit/4f18011e7a81e723aba17e7e9720cbbb3745e021))
- Add more message for diff config - ([c4ea78b](https://github.com/vicanso/pingap/commit/c4ea78b739573063bc24163be7cc6c79663f8e5a))

### 📚 Documentation

- Update document - ([80a82e3](https://github.com/vicanso/pingap/commit/80a82e3e5e6a5848face114dfc741c9899a172df))
- Update changelog - ([8ebdb8f](https://github.com/vicanso/pingap/commit/8ebdb8f6ea1880b96870515f21fdbfa38001b35f))

### 🧪 Testing

- Add test for prometheus - ([59336d9](https://github.com/vicanso/pingap/commit/59336d959151ce591acc5b2bc6be1569a81861ed))

### ⚙️ Miscellaneous Tasks

- Version 0.6.2 - ([e3d0e20](https://github.com/vicanso/pingap/commit/e3d0e2063293ecbc82ca7db5c566dcb0e0d35073))

## [0.6.1](https://github.com/vicanso/pingap/compare/v0.6.0..0.6.1) - 2024-07-20

### ⛰️  Features

- Support buffer file logger - ([9bb88e8](https://github.com/vicanso/pingap/commit/9bb88e85dcbf8d19c8b5fd0c855a0bf6ffa394e7))
- Support prometheus push - ([774a350](https://github.com/vicanso/pingap/commit/774a350b4b8e3ffcd957f90369252b899d010be5))
- Add `upstream_tls_handshake_time` to prometheus metrics - ([490221a](https://github.com/vicanso/pingap/commit/490221a339abd17357a4c0847efa31e9b2d60fb6))
- Support prometheus metrics - ([2b059ea](https://github.com/vicanso/pingap/commit/2b059ea5c42d8645fe6d15f7dc76a9fac1fa8b1f))

### 🐛 Bug Fixes

- Fix diff result of hot reload - ([0e97a17](https://github.com/vicanso/pingap/commit/0e97a1751e5f05fa1fe06f473f2804bbb795ee28))

### 🚜 Refactor

- Adjust http cache Vec<u8> to Bytes - ([d0f91c2](https://github.com/vicanso/pingap/commit/d0f91c2c429a70d86d2da3c060c2fe542685805e))
- Add log for service task - ([d5266b1](https://github.com/vicanso/pingap/commit/d5266b1d3dc049b6d51001f128a49b98a172ac1e))
- Adjust weight of cache - ([ab38612](https://github.com/vicanso/pingap/commit/ab386124d10ab299a85370bc94f47c297ef6b72d))

### 📚 Documentation

- Adjust documents - ([7f5868a](https://github.com/vicanso/pingap/commit/7f5868aa3f667be36591b80e554f4e7ebb2ccb5d))

### ⚙️ Miscellaneous Tasks

- Version 0.6.1 - ([55287d9](https://github.com/vicanso/pingap/commit/55287d9e5fbe68053fc8100ebaf29c855925b8d1))
- Adjust meta size - ([d0c8e10](https://github.com/vicanso/pingap/commit/d0c8e10fc34da363252de4d01fc7a80aaea4b4d0))

