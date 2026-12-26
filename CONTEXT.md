# Pingap

Pingap is a reverse proxy and Layer 4 stream forwarder built on Pingora, designed for predictable low-latency forwarding and zero-downtime configuration lifecycle management.

## Language

### Listeners & Routing

**Stream**:
A Layer 4 forwarding endpoint (TCP, TLS passthrough or termination, or UDP) that routes connections or datagrams to an upstream without HTTP framing or plugins.
_Avoid_: TCP server, L4 location, raw listener

**UDP Session**:
A bounded, ephemeral association between a client socket address and a selected backend for connectionless UDP datagrams, reclaimed once an expected reply count is reached or an idle window expires.
_Avoid_: UDP connection, persistent NAT entry

**Client Auth Policy**:
The client-certificate verification rule (required, optional, or disabled, together with its trust anchors and revocation list) bound to a TLS handshake from the SNI-matched certificate or the listener's default, isolated from ACME TLS-ALPN validation handshakes, and enforced across reused HTTPS connections and terminated-TLS `Stream` sessions.
_Avoid_: Server mTLS flag, global client CA

**Route Predicate**:
An optional request condition (method, header, query parameter, or cookie) on a location that narrows which requests select it—falling through to lower-priority locations when unmet—and breaks ties ahead of unconditional locations sharing the same host and path specificity.
_Avoid_: Method allowlist, access restriction

### Upstreams & Resilience

**Endpoint Refresh**:
An in-place update to an upstream's backend membership or weights that removes departed backends immediately, preserves existing backends' health, circuit-breaker, load, and slow-start state, and gates newly added backends on their initial health check before ramping them in.
_Avoid_: Upstream reload, static rebuild

**Upstream Rebuild**:
The replacement of an upstream instance when its forwarding, TLS, load-balancing, or health-check policy changes, carrying over compatible runtime state for backends whose addresses remain unchanged.
_Avoid_: Cold upstream reset

**Slow Outlier**:
An upstream backend response whose time to receive response headers exceeds a configured threshold, counted as a backend failure toward circuit-breaker ejection without penalizing subsequent streaming or large body transfers.
_Avoid_: Total response timeout, request hedging

**Credential Pool**:
A weighted set of upstream API credentials that rotates keys across requests, temporarily cools down keys rejected with rate-limit or auth errors, and substitutes a healthy key on retry.
_Avoid_: Static auth header, multi-upstream key split

**Upstream Attempt**:
A single dispatch cycle of an HTTP request to a selected backend on a primary or fallback upstream, governing per-attempt credential or payload adaptation, `Slow Outlier` response-header timing, and the verdict to accept the response, rotate credentials, retry another backend, fail over, or serve stale cache.
_Avoid_: Retry scratchpad, proxy callback flags

### Quotas & Caching

**Cache Keyspace**:
The complete family of cache addresses belonging to one logical HTTP resource within a namespace—spanning its negotiated content-coding and media-type representations across methods as well as its `Cache Slice` manifest and byte-range segments—addressed and invalidated as a unit while isolating distinct header-keyed scopes.
_Avoid_: Raw primary string, ad-hoc key prefix

**Cluster Quota Sync**:
Cross-instance rate-limit accounting where every request is judged immediately against node-local counters and usage deltas are reconciled across peers in the background, degrading to standalone enforcement when peers are unreachable.
_Avoid_: Global synchronous quota, distributed lock limit, central rate limit

**Token Quota**:
A post-debit rate budget that gates LLM requests before forwarding and deducts actual token consumption at stream completion without buffering response chunks.
_Avoid_: Request count limit, buffered usage check

**Cache Slice**:
A fixed-size byte-range segment of a large resource fetched and stored independently under a shared validator, stitched in order into the client response and invalidated together with its sibling slices on purge.
_Avoid_: Partial body cache, unvalidated chunk

### Configuration Control

**Entry Digest**:
A content fingerprint of a single named configuration item used for optimistic concurrency checks so concurrent edits to other items never conflict, while stale overwrites of the same item are rejected.
_Avoid_: Global config lock, document revision

**Credential Checksum**:
A deterministic fingerprint token standing in for a sensitive value in read-only views, diffs, and logs so credential rotations remain distinguishable without exposing plaintext, resolved back to the stored secret when submitted unchanged and rejected when unmatched.
_Avoid_: Starred placeholder, irreversible redaction

**Hot-Reload Projection**:
The subset of a target configuration that can take effect in place on a running instance given its active listeners and runtime capabilities, separating immediately applicable changes from changes that remain pending a graceful restart.
_Avoid_: Static reload allowlist, partial config diff
