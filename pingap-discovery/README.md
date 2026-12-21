# Pingap Discovery

Backend discovery for [Pingap](https://github.com/vicanso/pingap) upstreams.

An upstream needs a set of backend addresses. This crate produces that set —
either from a static list, from DNS, or from Docker container labels — and keeps
it up to date so that scaling a backend up or down does not require a
configuration change.

The result is a pingora `Backends` object, which
[pingap-upstream](../pingap-upstream/README.md) wraps in a load balancer and
[pingap-health](../pingap-health/README.md) probes.

## Mechanisms

Selected with `discovery` in `UpstreamConf`:

| Value | Behaviour |
| --- | --- |
| `static` | Resolve `addrs` once at startup and keep the result. The default when every address is an IP address or a unix socket |
| `dns` | Re-resolve `addrs` periodically, so DNS changes take effect. The default when an address is a host name |
| `srv` | Look up the `SRV` records of the names in `addrs` periodically: they give the hosts, their ports and their weights |
| `docker` | Look up containers by label through the Docker API |
| `http` | Poll generic HTTP(S) JSON or plain-text endpoint lists (`ETag` / `304` supported) |
| `consul` | Poll Consul `/v1/health/service/<service>` JSON with `X-Consul-Index` and `Service.Weights.Passing` |
| `kubernetes` | Poll Kubernetes `discovery.k8s.io/v1` `EndpointSlice` APIs (explicit URL or `[ns/]service[:port]`) |
| `transparent` | No discovery — forward to the address from the request itself |

`update_frequency` controls how often `dns`, `srv`, `docker`, `http`, `consul`, and `kubernetes` refresh (default `1m`). The refresh runs on the same 10s timer as the health checks, so the value is rounded up to a whole number of its ticks and anything up to `10s` refreshes every 10s. It has to be greater than zero for these: `0s` used to mean "look up once and never again" and is now a configuration error.

`discovery` is one of the eight values above, in any case (`DNS` is `dns`). Anything else is a configuration error; it used to be accepted and treated as `static`, so a typo such as `dsn` resolved its hosts once at startup.

### Static

```toml
[upstreams.api]
addrs = ["10.0.0.1:8080", "10.0.0.2:8080 5"]
```

An address may carry a trailing weight (`host:port weight`), which the load
balancer honours; an IPv6 literal with a port is written `[::1]:8080`. The
port and the weight are checked when the configuration is loaded, so a port
that does not parse or a weight of `0` (a backend that would never be
selected) is rejected rather than silently dropped. With `discovery = "static"`
set, host names are resolved once, at startup; without it an upstream with a
host name among its addresses is a `dns` one, and follows the name.

A static address may also be a unix socket, written `unix:/absolute/path`,
with the same trailing weight (`unix:/var/run/app.sock 2`). The path is
absolute. `unix:80` is still the host `unix` on port 80. A relative path, a
path with a space and an abstract name (`unix:@name`) are rejected. `dns`,
`srv` and `docker` discover hosts and do not take a unix socket. `ipv4_only`
set together with one is rejected. Logs, health notifications and the list of
backends a request has already failed show the path on its own
(`/var/run/app.sock`). Windows builds have no unix sockets, and the same
spelling is a configuration error there.

Static discovery also provides `StaticDiscovery` (`with_enablement`, `replace`,
and `set_enabled`), `resolve_static_backends`, and `backend_hash_key` so
config reloads can update static endpoints and weights in place without
rebuilding the upstream.

### DNS

```toml
[upstreams.api]
addrs = ["api.internal:8080"]
discovery = "dns"
update_frequency = "30s"
dns_server = "10.0.0.53:53"
dns_domain = "svc.cluster.local"
dns_search = "default.svc.cluster.local"
ipv4_only = true
```

| Key | Description |
| --- | --- |
| `dns_server` | Resolvers to query, separated by commas: an IP address with an optional port (`10.0.0.53`, `10.0.0.53:5353`, `[fd00::53]:53`). Anything else is a configuration error. Unset uses the system resolver. |
| `dns_domain` | Domain appended to unqualified names |
| `dns_search` | Search list for unqualified names |
| `ipv4_only` | Ignore AAAA records |

Every resolved A/AAAA record becomes a backend, so this covers headless
Kubernetes services and round-robin DNS. Results are reused until the
shortest record TTL runs out; a lookup failure is reported once, when it
happens, not again on every refresh that serves the cached result, and the
success line is logged only when the backend set actually changes.

With several names, one whose lookup gets no answer keeps the backends it had
(the health check takes them out if they are really gone), for up to ten
minutes, and the names are asked for again after five seconds instead of when
the records of the others run out. A name used to lose its backends on a
single failed lookup, for as long as five minutes. A name that is answered
"no such name" loses its backends at once. Either way the failure is notified
when it starts, not at every round it lasts.

### SRV

```toml
[upstreams.api]
addrs = ["_http._tcp.api.service.consul"]
discovery = "srv"
update_frequency = "30s"
dns_server = "10.0.0.53:8600"
```

Each entry of `addrs` is a name whose `SRV` records are asked for. A record
names a host, a port and a weight, and every address of that host becomes a
backend with that port and that weight: this is how Consul, Nomad and a
Kubernetes headless service with named ports publish instances that do not
share a port. A port or a weight written after the name in `addrs` is not
used, and neither is the default port.

- **Priority.** Only the records of the lowest priority become backends.
  RFC 2782 has the others for when those can not be reached; an upstream has
  no spare backends, and taken along they would get their share of the
  requests.
- **Weight.** The weight of the record, with `0` counted as `1`: a backend
  of weight `0` would never be chosen. The weights of a name are taken as
  what they are to one another: divided by what they have in common (`10`
  and `30` are `1` and `3`), and scaled down so that the largest is no more
  than `256`. A registry that gives every instance the same weight, whatever
  the number - CoreDNS writes `100 / n` for each of `n` pods - gives backends
  of weight `1` that stay the same backends when an instance comes or goes.
  A weight is part of what a backend is known by, so one whose weight changes
  is a new backend as far as its health goes: it counts as healthy until the
  next check. With weights that are not equal that also happens to records
  that did not change, when another one changes what they have in common
  (`10` and `10` are `1` and `1`; with a third of `15` they are `2`, `2` and
  `3`).
- A target of `.` means the service is not offered at that name, and gives
  no backend.
- The hosts the records name are resolved with the same `dns_server` and
  `ipv4_only` as the names of `dns` discovery. `dns_domain` and `dns_search`
  are for the names in `addrs`: the hosts in the records are full names.
  One that does not resolve is left out and reported in the log; the others
  serve on. When it got no answer at all (a timeout), the result is kept for
  five seconds only rather than until its records run out: the name is asked
  again at the next `update_frequency` after that.
- Caching, and what happens when a lookup fails, are as for `dns`: the
  result holds until the shortest TTL among the `SRV` and address records
  runs out. With several names in `addrs`, one that gets no answer keeps its
  backends for up to ten minutes, and one that is answered "no such name" -
  or has no usable record - loses them at once.
- With one name in `addrs`, or when all of them fail, the upstream keeps the
  backends it had for as long as that lasts, whatever the answer was: an
  upstream is not emptied over its registry. The health check is what takes
  dead backends out. Each round that fails is logged and notified
  (`service_discover_fail`), every `update_frequency` - also when the
  registry only says that no instance is up at the moment.

### Docker

```toml
[upstreams.api]
addrs = ["pingap-api:8080"]
discovery = "docker"
update_frequency = "10s"
```

Each entry is `label[:port] [weight]`. A `unix:` address is a configuration
error: this discovery matches containers by label, it does not connect to a
socket written in `addrs`. Containers are matched by Docker label and their
published address becomes a backend, so `docker compose up --scale api=5` is
picked up on the next refresh. The Docker daemon is reached through
its unix socket: the one `DOCKER_HOST` names when that is a `unix://` path,
else the default one. A `tcp://` `DOCKER_HOST` is not used. A background watcher
follows container events and refreshes the list as they happen; it re-lists
the containers after every reconnect to the daemon, and stops when a reload
replaces the upstream. A daemon that cannot be reached is reported once, when
it goes away or at the first attempt, and not on every attempt to reach it
again.

#### Container label auto-route discovery

In addition to injecting backends into pre-declared upstreams (`discovery = "docker"`), Pingap can dynamically synthesize runtime `upstream`, `location`, optional ACME `certificate`, and server route bindings directly from running container labels without modifying static TOML files on disk:

```toml
[basic]
docker_labels_enabled = true
docker_labels_server = "http"      # default HTTP server for container routes
docker_labels_tls_server = "https" # default HTTPS server when pingap.tls is set
```

Supported container labels:

| Label | Example | Meaning |
| --- | --- | --- |
| `pingap.enable` | `true` / `1` | Opts the container into automatic route generation |
| `pingap.name` | `api` | Shared service name; containers sharing it merge into one load-balanced upstream |
| `pingap.host` | `api.example.com` | Comma-separated virtual hostnames |
| `pingap.path` | `/v1` | Location path matcher (defaults to `/`) |
| `pingap.port` | `8080` | Container port override when multiple ports exist |
| `pingap.tls` | `acme` / `true` | Routes via `docker_labels_tls_server`; `acme` creates a runtime Let's Encrypt cert for `pingap.host` |
| `pingap.plugins` | `gzip,rate_limit` | Comma-separated existing static plugin names |
| `pingap.server` | `edge` | Target server override |
| `pingap.weight` | `1024` | Location matching priority weight |

### HTTP

```toml
[upstreams.api]
addrs = ["https://registry.internal/v1/services/api"]
discovery = "http"
update_frequency = "10s"
```

Polls each `http://` or `https://` URL (with optional trailing ` <weight>`) using conditional `If-None-Match` (`ETag` -> `304 Not Modified`) and accepts:
- JSON object `{"endpoints": [...]}` or `{"backends": [...]}`
- JSON array of strings (`["10.0.0.1:8080 2"]`) or endpoint objects (`[{"addr": "10.0.0.1:8080", "weight": 2, "healthy": true}]`)
- Newline-separated `host[:port] [weight]` plain text (ignoring blank lines and `#` comments)

Transient HTTP, network, or parse errors log a warning (plus `service_discover_fail`) and keep the last-known-good `BTreeSet<Backend>`.

### Consul

```toml
[upstreams.api]
addrs = ["http://127.0.0.1:8500/v1/health/service/api?passing=true"]
discovery = "consul"
update_frequency = "10s"
```

Supports full `/v1/health/service/<service>` URLs as well as shorthand `http://host:8500/<service>` or `?service=<name>` (forwarding `?token=` via `X-Consul-Token` without leaking it in logs). Uses `X-Consul-Index` (`?index=<idx>&wait=50ms` unless `wait` is explicitly set) and `ETag` to avoid unnecessary reparsing when snapshots are unchanged, filters entries to `"passing"` checks, falls back to `Node.Address` when `Service.Address` is empty, honours `Service.Weights.Passing`, and retains last-known-good backends on transient failures.

### Kubernetes (`EndpointSlice`)

```toml
[upstreams.api]
addrs = ["prod/api:http"]   # or explicit https://.../endpointslices URL
discovery = "kubernetes"
update_frequency = "10s"
```

Polls Kubernetes `discovery.k8s.io/v1` `EndpointSliceList` / `EndpointSlice` resources from either an explicit `http(s)://...` URL or `[namespace/]service[:port_or_name]` (reading `KUBERNETES_SERVICE_HOST` / `KUBERNETES_SERVICE_PORT`, `/var/run/secrets/kubernetes.io/serviceaccount/token`, and `ca.crt`). Filters ready endpoints (`conditions.ready != false`), matches `ports` by configured port number or name (honouring `ipv4_only` across IPv4/IPv6 addresses), sends `If-None-Match` (`ETag`), and preserves last-known-good backends on transient errors.

### Transparent

```toml
[upstreams.passthrough]
addrs = []
discovery = "transparent"
```

No backend list at all: the request's own destination is used. This is how the
`transparent-proxy` example forwards arbitrary hosts — see
[examples/transparent-proxy](../examples/transparent-proxy).

## Notifications

`Discovery::with_sender` attaches a notification sender, so a discovery failure
(a DNS server that stops answering, a Docker socket that disappears) can raise a
webhook alert through [pingap-webhook](../pingap-webhook/README.md) instead of
only landing in the log.

## Usage

```rust
use pingap_discovery::{Discovery, DNS_DISCOVERY};

let discovery = Discovery::new(vec!["api.internal:8080".to_string()])
    .with_ipv4_only(true)
    .with_dns_server("10.0.0.53:53".to_string());

let backends = pingap_discovery::new_dns_discover_backends(&discovery)?;
```

## License

Apache-2.0.
