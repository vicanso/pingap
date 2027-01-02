import test from "node:test";
import assert from "node:assert/strict";
import {
  buildSiteEditDraft,
  deriveHomeDashboardStagesAndAlerts,
  deriveSniFromUpstream,
  filterLocationNames,
  hasPort443,
  isSafePortalUrl,
  isSiteDraftDirty,
  resolveActiveLocationName,
  resolveNextFocusedSiteName,
  samplePathFromLocation,
  siteMatchesKeyword,
  siteNeedsAttention,
} from "./locations-upstreams.ts";
import type { ConfigData, DerivedSite, SiteEditDefaults } from "./sites.ts";

test("Locations helpers: samplePathFromLocation, filterLocationNames, and resolveActiveLocationName", () => {
  assert.equal(samplePathFromLocation(""), "/");
  assert.equal(samplePathFromLocation("= /health"), "/health");
  assert.equal(samplePathFromLocation("~ ^/api/v[0-9]+/items"), "/api/v1/items");
  assert.equal(samplePathFromLocation("~* /static/(a|b)"), "/static/a");

  const config = {
    servers: {
      web: { addr: "0.0.0.0:80", locations: ["api", "web"] },
    },
    locations: {
      api: { host: "api.example.com", path: "/api", upstream: "up1", plugins: ["auth"] },
      web: { host: "example.com", path: "/", upstream: "up2" },
    },
  } as unknown as ConfigData;

  assert.deepEqual(
    filterLocationNames(config, ["api", "web"], "auth", "web"),
    ["api"],
  );
  assert.deepEqual(
    filterLocationNames(config, ["api", "web"], "", "missing"),
    ["api", "web"],
  );

  assert.equal(
    resolveActiveLocationName({
      isCompact: true,
      currentLocation: "",
      newLocation: "*",
      filteredLocations: ["api"],
    }),
    "",
  );
  assert.equal(
    resolveActiveLocationName({
      isCompact: false,
      currentLocation: "missing",
      newLocation: "*",
      filteredLocations: ["api", "web"],
    }),
    "api",
  );
  assert.equal(
    resolveActiveLocationName({
      isCompact: false,
      currentLocation: "*",
      newLocation: "*",
      filteredLocations: ["api"],
    }),
    "*",
  );
});

test("Upstreams helpers: hasPort443 and deriveSniFromUpstream", () => {
  assert.equal(hasPort443(["127.0.0.1:443", "127.0.0.1:80 2"]), true);
  assert.equal(hasPort443(["[::1]:443"]), true);
  assert.equal(hasPort443(["unix:/tmp/a.sock", "127.0.0.1:8443"]), false);

  assert.equal(deriveSniFromUpstream(["https://api.example.com:443/v1"]), "api.example.com");
  assert.equal(deriveSniFromUpstream(["127.0.0.1:443"], "edge.example.com"), "edge.example.com");
  assert.equal(deriveSniFromUpstream(["[::1]:443"]), "$host");
});

test("Sites UI helpers: attention, keyword filter, focus resolution, and edit draft dirty tracking", () => {
  const nowMs = 1_700_000_000_000;
  const nowSec = nowMs / 1000;
  const site: DerivedSite = {
    id: "app.example.com",
    domains: ["app.example.com"],
    isCatchAll: false,
    servers: [{ name: "https", addr: "0.0.0.0:443", tls: true }],
    locations: [{ name: "app", path: "/", weight: 10, upstream: "up1", plugins: ["comp"] }],
    upstreams: [{ name: "up1", addrs: ["10.0.0.1:8080"], healthy: 1, total: 1 }],
    certificate: {
      name: "app",
      mode: "acme",
      notAfter: nowSec + 10 * 86400,
      valid: true,
      domains: ["app.example.com"],
    },
    healthTone: "healthy",
  };
  assert.equal(siteNeedsAttention(site, nowMs), true);
  assert.equal(
    siteNeedsAttention(
      {
        ...site,
        certificate: { ...site.certificate!, notAfter: nowSec + 60 * 86400 },
      },
      nowMs,
    ),
    false,
  );
  assert.equal(
    siteMatchesKeyword(site, "compression", {
      plugins: { comp: { category: "compression" } },
    }),
    true,
  );

  assert.deepEqual(
    resolveNextFocusedSiteName("app.example.com", ["new.example.com"]),
    { action: "set", nextName: "new.example.com" },
  );
  assert.deepEqual(
    resolveNextFocusedSiteName("app.example.com", []),
    { action: "clear" },
  );
  assert.deepEqual(
    resolveNextFocusedSiteName("catch-all", [], { isCatchAll: true, id: "catch-all" }),
    { action: "keep" },
  );

  const defaults: SiteEditDefaults = {
    domains: ["app.example.com"],
    targetLocation: "app",
    path: "/",
    upstreamName: "up1",
    upstreamAddrs: ["10.0.0.1:8080"],
    tlsMode: "acme",
    isStaticSite: false,
    existingCertName: "",
    tlsCert: "",
    tlsKey: "",
    enableCompression: true,
    enableSecurityHeaders: false,
    enableAutoBan: false,
  };
  const draft = buildSiteEditDraft("k1", defaults, ["cert-a"]);
  assert.equal(isSiteDraftDirty(draft, defaults, ["cert-a"]), false);
  assert.equal(
    isSiteDraftDirty({ ...draft, path: "/v2" }, defaults, ["cert-a"]),
    true,
  );
});

test("Home helpers: isSafePortalUrl and deriveHomeDashboardStagesAndAlerts", () => {
  assert.equal(isSafePortalUrl("https://app.example.com"), true);
  assert.equal(isSafePortalUrl("http://localhost:3000"), true);
  assert.equal(isSafePortalUrl("/grafana"), true);
  assert.equal(isSafePortalUrl("//evil.example"), false);
  assert.equal(isSafePortalUrl("javascript:alert(1)"), false);

  const nowMs = 1_700_000_000_000;
  const nowSec = nowMs / 1000;
  const result = deriveHomeDashboardStagesAndAlerts({
    nowMs,
    uiMode: "simple",
    config: {
      basic: { name: "edge" },
      servers: { web: { addr: "0.0.0.0:443", locations: ["api"] } },
      streams: {},
      locations: { api: { host: "api.example.com", path: "/api", upstream: "up1" } },
      upstreams: { up1: { addrs: ["127.0.0.1:8080", "127.0.0.1:8081"] } },
      plugins: {},
      certificates: { cert1: { domains: "api.example.com" } },
      storages: {},
    } as unknown as ConfigData,
    basicInfo: {
      upstream_healthy_status: {
        up1: { healthy: 1, total: 2, unhealthy_backends: ["127.0.0.1:8081"] },
      },
      abnormal_exit: null,
    },
    certificateInfos: {
      cert1: {
        not_before: nowSec - 1000,
        not_after: nowSec + 5 * 86400,
      },
    },
    labels: {
      stageListen: "Listen",
      stageListenUnit: "servers",
      stageListenWithStreams: (s, st) => `${s} + ${st}`,
      stageRoute: "Route",
      stageRouteUnit: "locations",
      stagePool: "Pool",
      stagePoolUnit: "upstreams",
      stageOrigin: "Origin",
      stageOriginUnit: "up",
      stageOriginUnitPlain: "configured",
      stageOriginAllUp: "all up",
      stageEmpty: "none",
      poolsDegraded: (c) => `${c} degraded`,
      poolsHealthy: "healthy",
      noHealthChecks: "no checks",
      backendsDown: (c) => `${c} down`,
      expiresOn: (d) => `expires ${d}`,
      certExpired: (d) => `expired ${d}d`,
      certExpiresToday: "today",
      certExpiring: (d) => `in ${d}d`,
      upstreamAllDown: (t) => `0/${t}`,
      upstreamDegraded: (h, t) => `${h}/${t}`,
      abnormalExitUnknown: "unknown",
      abnormalExitPanic: (p, s, m) => `${p} ${s} ${m}`,
      abnormalExit: (p, s) => `${p} ${s}`,
      entityStatusListening: "listening",
      entityStatusEnabled: "enabled",
      entityStatusUnmounted: "unmounted",
      entityStatusHealthy: (h, t) => `${h}/${t}`,
      entityStatusValid: "valid",
      entityStatusReady: "ready",
    },
  });

  assert.equal(result.stages[0].value, "1");
  assert.equal(result.stages[2].detailTone, "warn");
  assert.equal(result.stages[3].value, "1/2");
  assert.equal(result.stages[3].detailTone, "down");
  assert.deepEqual(
    result.alerts.map((a) => [a.key, a.tone]),
    [
      ["certificate-cert1", "down"],
      ["upstream-up1", "warn"],
    ],
  );
  assert.deepEqual(result.listenerBadges, ["0.0.0.0:443"]);
  assert.equal(result.coreEntities.length, 4);
});
