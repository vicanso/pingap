import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, statSync } from "node:fs";
import { registerHooks } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type {
  ConfigData,
  UpstreamHealthSummary,
} from "./sites.ts";
import type { CertificateInfo, Location } from "../states/config.ts";

const srcRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function resolveLocalFile(basePath: string): string | null {
  for (const candidate of [
    basePath,
    `${basePath}.ts`,
    `${basePath}.tsx`,
    path.join(basePath, "index.ts"),
    path.join(basePath, "index.tsx"),
  ]) {
    if (existsSync(candidate) && statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "@/helpers/request") {
      return {
        url: "stub:request",
        shortCircuit: true,
      };
    }
    if (specifier.startsWith("@/")) {
      const target = resolveLocalFile(path.join(srcRoot, specifier.slice(2)));
      if (target) {
        return {
          url: pathToFileURL(target).href,
          shortCircuit: true,
        };
      }
    }
    if (
      (specifier.startsWith("./") || specifier.startsWith("../")) &&
      context.parentURL?.startsWith("file://")
    ) {
      const parentDir = path.dirname(fileURLToPath(context.parentURL));
      const target = resolveLocalFile(path.resolve(parentDir, specifier));
      if (target) {
        return {
          url: pathToFileURL(target).href,
          shortCircuit: true,
        };
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url === "stub:request") {
      return {
        format: "module",
        source: "export default {};",
        shortCircuit: true,
      };
    }
    return nextLoad(url, context);
  },
});

const {
  applySiteEditOperations,
  buildSiteEditOperations,
  compareLocationsByPriority,
  computeServersToEnableTls,
  computeSiteDeletePlan,
  deriveSitesFromConfig,
  executeSiteDeletePlan,
  getLocationPredicateCount,
  getLocationWeight,
  getUnmountedLocationNames,
  inspectSiteEditDefaults,
  normalizeUpstreamAddressesList,
  suggestSiteTestRouteParams,
} = await import("./sites.ts");

const NOW_SEC = 1_750_000_000;

function makeSampleConfig(): ConfigData {
  return {
    basic: {},
    servers: {
      http_edge: {
        addr: "0.0.0.0:80",
        locations: ["app_root", "app_api", "blog", "catchall_http"],
      },
      https_edge: {
        addr: "0.0.0.0:443",
        global_certificates: true,
        locations: ["app_root", "app_api", "admin_local", "catchall_http"],
      },
      isolated_srv: {
        addr: "0.0.0.0:8443",
        global_certificates: true,
        locations: ["isolated_loc"],
      },
    },
    streams: {
      tcp_stream: {
        addr: "0.0.0.0:9000",
        upstream: "shared_up",
      },
    },
    locations: {
      app_root: {
        host: "App.Example.COM, www.app.example.com",
        path: "/",
        upstream: "app_up",
        plugins: ["app_comp", "shared_sec"],
      },
      app_api: {
        host: "www.app.example.com, app.example.com",
        path: "/api/",
        upstream: "shared_up",
        plugins: ["shared_sec"],
      },
      blog: {
        host: "blog.example.com",
        path: "/",
        plugins: ["blog_static"],
      },
      admin_local: {
        host: "admin.internal",
        path: "/",
        upstream: "admin_up",
        plugins: ["admin_ban"],
      },
      isolated_loc: {
        host: "solo.custom.org",
        path: "/",
        upstream: "solo_up",
        plugins: ["solo_comp"],
      },
      catchall_http: {
        path: "/",
        upstream: "fallback_up",
      },
      unmounted_loc: {
        host: "orphan.example.com",
        path: "/",
        upstream: "shared_up",
      },
    },
    upstreams: {
      app_up: { addrs: ["127.0.0.1:3000", "127.0.0.1:3001"] },
      shared_up: { addrs: ["127.0.0.1:4000"] },
      admin_up: { addrs: ["127.0.0.1:5000"] },
      solo_up: { addrs: ["127.0.0.1:6000"] },
      fallback_up: { addrs: ["127.0.0.1:7000"] },
    },
    plugins: {
      app_comp: { category: "compression", gzip_level: 6 },
      shared_sec: { category: "response_headers", preset: "security" },
      blog_static: { category: "directory", path: "/var/www/blog" },
      admin_ban: { category: "auto_ban", ban_duration: "15m" },
      solo_comp: { category: "compression", gzip_level: 5 },
    },
    certificates: {
      wildcard_example: {
        domains: "*.example.com",
        acme: "lets_encrypt",
      },
      app_exact: {
        domains: "app.example.com",
        acme: "lets_encrypt",
      },
      internal_ca: {
        domains: "admin.internal",
        local_ca: true,
      },
      solo_custom: {
        domains: "solo.custom.org",
        tls_cert: "PEM-CERT",
        tls_key: "PEM-KEY",
      },
    },
  } as unknown as ConfigData;
}

test("deriveSitesFromConfig groups multi-server domains, excludes unmounted, and creates per-server catch-all", () => {
  const cfg = makeSampleConfig();
  const certInfos: Record<string, CertificateInfo> = {
    wildcard_example: {
      domains: ["*.example.com"],
      acme: "lets_encrypt",
      not_before: NOW_SEC - 3600,
      not_after: NOW_SEC + 86400 * 60,
    },
    app_exact: {
      domains: ["app.example.com"],
      acme: "lets_encrypt",
      not_before: NOW_SEC - 3600,
      not_after: NOW_SEC + 86400 * 45,
    },
    internal_ca: {
      domains: ["admin.internal"],
      not_before: NOW_SEC - 3600,
      not_after: NOW_SEC + 86400 * 90,
    },
    solo_custom: {
      domains: ["solo.custom.org"],
      not_before: NOW_SEC - 86400 * 100,
      not_after: NOW_SEC - 10, // expired
    },
  };
  const upstreamHealth: Record<string, UpstreamHealthSummary> = {
    app_up: { healthy: 2, total: 2 },
    shared_up: { healthy: 1, total: 2 },
    admin_up: { healthy: 0, total: 1 },
  };

  const sites = deriveSitesFromConfig(cfg, certInfos, upstreamHealth, NOW_SEC);

  // Expect 4 domain sites + 2 catch-all server views (http_edge, https_edge).
  assert.deepEqual(
    sites.map((s) => s.id),
    [
      "admin.internal",
      "app.example.com,www.app.example.com",
      "blog.example.com",
      "solo.custom.org",
      "@server:http_edge",
      "@server:https_edge",
    ],
  );

  assert.deepEqual(getUnmountedLocationNames(cfg), ["unmounted_loc"]);

  // Multi-server domain grouping merges :80 and :443 and sorts locations by weight desc.
  const appSite = sites.find(
    (s) => s.id === "app.example.com,www.app.example.com",
  )!;
  assert.equal(appSite.isCatchAll, false);
  assert.deepEqual(appSite.domains, ["app.example.com", "www.app.example.com"]);
  assert.deepEqual(appSite.servers, [
    { name: "http_edge", addr: "0.0.0.0:80", tls: false },
    { name: "https_edge", addr: "0.0.0.0:443", tls: true },
  ]);
  assert.deepEqual(
    appSite.locations.map((l) => l.name),
    ["app_api", "app_root"],
  );
  // Exact match app_exact beats wildcard *.example.com.
  assert.equal(appSite.certificate?.name, "app_exact");
  assert.equal(appSite.certificate?.mode, "acme");
  assert.equal(appSite.certificate?.valid, true);
  // Health tone is degraded because shared_up is 1/2 while app_up is 2/2.
  assert.equal(appSite.healthTone, "degraded");

  // Wildcard match for blog.example.com and static healthTone (no upstream).
  const blogSite = sites.find((s) => s.id === "blog.example.com")!;
  assert.equal(blogSite.certificate?.name, "wildcard_example");
  assert.equal(blogSite.certificate?.mode, "acme");
  assert.equal(blogSite.healthTone, "static");

  // Local CA classification + down upstream.
  const adminSite = sites.find((s) => s.id === "admin.internal")!;
  assert.equal(adminSite.certificate?.name, "internal_ca");
  assert.equal(adminSite.certificate?.mode, "local_ca");
  assert.equal(adminSite.certificate?.valid, true);
  assert.equal(adminSite.healthTone, "down");

  // Custom expired certificate classification.
  const soloSite = sites.find((s) => s.id === "solo.custom.org")!;
  assert.equal(soloSite.certificate?.name, "solo_custom");
  assert.equal(soloSite.certificate?.mode, "custom");
  assert.equal(soloSite.certificate?.valid, false);
  assert.equal(soloSite.certificate?.notAfter, NOW_SEC - 10);
  // Unmonitored upstream defaults to healthy tone.
  assert.equal(soloSite.healthTone, "healthy");

  // Catch-all sites.
  const httpCatchAll = sites.find((s) => s.id === "@server:http_edge")!;
  assert.equal(httpCatchAll.isCatchAll, true);
  assert.deepEqual(httpCatchAll.domains, []);
  assert.deepEqual(
    httpCatchAll.servers.map((s) => s.name),
    ["http_edge"],
  );
  assert.equal(httpCatchAll.certificate, null);
});

test("wildcard cert matching rejects bare apex and multi-label subdomains and prefers exact over wildcard", () => {
  const cfg = {
    basic: {},
    servers: {
      tls: {
        addr: "0.0.0.0:443",
        global_certificates: true,
        locations: ["apex", "sub", "deep", "exact_sub"],
      },
    },
    locations: {
      apex: { host: "example.com", path: "/", upstream: "up" },
      sub: { host: "api.example.com", path: "/", upstream: "up" },
      deep: { host: "v1.api.example.com", path: "/", upstream: "up" },
      exact_sub: { host: "auth.example.com", path: "/", upstream: "up" },
    },
    upstreams: {
      up: { addrs: ["127.0.0.1:8080"] },
    },
    certificates: {
      wild: { domains: "*.example.com", acme: "lets_encrypt" },
      auth_exact: {
        domains: "auth.example.com",
        local_ca: false,
        tls_cert: "CERT",
        tls_key: "KEY",
      },
    },
  } as unknown as ConfigData;

  const sites = deriveSitesFromConfig(cfg, {}, {}, NOW_SEC);
  const byId = Object.fromEntries(sites.map((s) => [s.id, s]));

  assert.equal(byId["example.com"].certificate, null);
  assert.equal(byId["api.example.com"].certificate?.name, "wild");
  assert.equal(byId["v1.api.example.com"].certificate, null);
  assert.equal(byId["auth.example.com"].certificate?.name, "auth_exact");
  assert.equal(byId["auth.example.com"].certificate?.mode, "custom");
});

test("certificate classification prioritizes local_ca over acme and handles certificateInfos-only certs", () => {
  const cfg = {
    basic: {},
    servers: {
      s1: {
        addr: "0.0.0.0:443",
        global_certificates: true,
        locations: ["l1", "l2"],
      },
    },
    locations: {
      l1: { host: "dev.localhost", path: "/", upstream: "u1" },
      l2: { host: "info-only.test", path: "/", upstream: "u1" },
    },
    upstreams: { u1: { addrs: ["127.0.0.1:8080"] } },
    certificates: {
      local_cert: { domains: "dev.localhost", local_ca: true },
    },
  } as unknown as ConfigData;

  const certInfos: Record<string, CertificateInfo> = {
    info_only_cert: {
      domains: ["info-only.test"],
      acme: "lets_encrypt",
      not_before: NOW_SEC - 100,
      not_after: NOW_SEC + 10_000,
    },
  };

  const sites = deriveSitesFromConfig(cfg, certInfos, {}, NOW_SEC);
  const devSite = sites.find((s) => s.id === "dev.localhost")!;
  const infoSite = sites.find((s) => s.id === "info-only.test")!;

  assert.equal(devSite.certificate?.mode, "local_ca");
  assert.equal(devSite.certificate?.valid, true);
  assert.equal(infoSite.certificate?.name, "info_only_cert");
  assert.equal(infoSite.certificate?.mode, "acme");
  assert.equal(infoSite.certificate?.valid, true);
});

test("computeSiteDeletePlan preserves shared servers, upstreams, plugins, and wildcard certificates", () => {
  const cfg = makeSampleConfig();
  const sites = deriveSitesFromConfig(cfg, {}, {}, NOW_SEC);

  // 1. Delete app.example.com,www.app.example.com:
  //    - http_edge and https_edge are shared -> updated (not deleted)
  //    - app_root and app_api -> deleted
  //    - app_comp -> deleted (exclusive); shared_sec -> preserved (also on... wait: check!)
  //      In sample config, shared_sec is ONLY on app_root and app_api (both deleted!) -> deleted!
  //    - app_up -> deleted; shared_up -> preserved (used by tcp_stream and unmounted_loc!)
  //    - app_exact -> deleted (exclusive)
  const appSite = sites.find(
    (s) => s.id === "app.example.com,www.app.example.com",
  )!;
  const appPlan = computeSiteDeletePlan(cfg, appSite);

  assert.deepEqual(
    appPlan.serversToUpdate.map((s) => ({
      name: s.name,
      remaining: s.remainingLocations,
    })),
    [
      { name: "http_edge", remaining: ["blog", "catchall_http"] },
      { name: "https_edge", remaining: ["admin_local", "catchall_http"] },
    ],
  );
  assert.deepEqual(appPlan.serversToDelete, []);
  assert.deepEqual(appPlan.locationsToDelete, ["app_api", "app_root"]);
  assert.deepEqual(appPlan.pluginsToDelete, ["app_comp", "shared_sec"]);
  assert.deepEqual(appPlan.upstreamsToDelete, ["app_up"]);
  assert.deepEqual(appPlan.certificatesToDelete, ["app_exact"]);
  assert.deepEqual(appPlan.preserved, [
    { category: "server", name: "http_edge" },
    { category: "server", name: "https_edge" },
    { category: "upstream", name: "shared_up" },
  ]);

  // 2. Delete solo.custom.org (exclusive server, location, plugin, upstream, certificate):
  const soloSite = sites.find((s) => s.id === "solo.custom.org")!;
  const soloPlan = computeSiteDeletePlan(cfg, soloSite);
  assert.deepEqual(soloPlan.serversToUpdate, []);
  assert.deepEqual(soloPlan.serversToDelete, ["isolated_srv"]);
  assert.deepEqual(soloPlan.locationsToDelete, ["isolated_loc"]);
  assert.deepEqual(soloPlan.pluginsToDelete, ["solo_comp"]);
  assert.deepEqual(soloPlan.upstreamsToDelete, ["solo_up"]);
  assert.deepEqual(soloPlan.certificatesToDelete, ["solo_custom"]);
  assert.deepEqual(soloPlan.preserved, []);
});

test("computeSiteDeletePlan preserves shared wildcard cert and shared catch-all location", () => {
  const cfg = {
    basic: {},
    servers: {
      http_srv: { addr: "0.0.0.0:80", locations: ["a_loc", "shared_catch"] },
      https_srv: {
        addr: "0.0.0.0:443",
        global_certificates: true,
        locations: ["b_loc", "shared_catch"],
      },
    },
    locations: {
      a_loc: { host: "a.example.com", path: "/", upstream: "up_shared" },
      b_loc: { host: "b.example.com", path: "/", upstream: "up_shared" },
      shared_catch: { path: "/", upstream: "up_shared" },
    },
    upstreams: {
      up_shared: { addrs: ["127.0.0.1:8080"] },
    },
    certificates: {
      wild: { domains: "*.example.com", acme: "lets_encrypt" },
    },
  } as unknown as ConfigData;

  const sites = deriveSitesFromConfig(cfg, {}, {}, NOW_SEC);

  // Deleting a.example.com leaves b.example.com using *.example.com and up_shared.
  const siteA = sites.find((s) => s.id === "a.example.com")!;
  const planA = computeSiteDeletePlan(cfg, siteA);
  assert.deepEqual(planA.certificatesToDelete, []);
  assert.deepEqual(planA.upstreamsToDelete, []);
  assert.deepEqual(planA.preserved, [
    { category: "server", name: "http_srv" },
    { category: "upstream", name: "up_shared" },
    { category: "certificate", name: "wild" },
  ]);

  // Deleting @server:http_srv unmounts shared_catch from http_srv ONLY,
  // preserving shared_catch because https_srv still mounts it!
  const catchHttp = sites.find((s) => s.id === "@server:http_srv")!;
  const planCatch = computeSiteDeletePlan(cfg, catchHttp);
  assert.deepEqual(planCatch.serversToUpdate, [
    {
      name: "http_srv",
      remainingLocations: ["a_loc"],
      removedLocations: ["shared_catch"],
    },
  ]);
  assert.deepEqual(planCatch.locationsToDelete, []);
  assert.deepEqual(planCatch.upstreamsToDelete, []);
  assert.deepEqual(planCatch.preserved, [
    { category: "server", name: "http_srv" },
    { category: "location", name: "shared_catch" },
    { category: "upstream", name: "up_shared" },
  ]);
});

test("executeSiteDeletePlan runs mutations in dependency-safe order", async () => {
  const cfg = makeSampleConfig();
  const sites = deriveSitesFromConfig(cfg, {}, {}, NOW_SEC);
  const soloSite = sites.find((s) => s.id === "solo.custom.org")!;
  const plan = computeSiteDeletePlan(cfg, soloSite);

  const calls: string[] = [];
  await executeSiteDeletePlan(
    plan,
    {
      update: async (cat, name) => {
        calls.push(`update:${cat}:${name}`);
      },
      remove: async (cat, name) => {
        calls.push(`remove:${cat}:${name}`);
      },
    },
    () => cfg,
  );

  assert.deepEqual(calls, [
    "remove:server:isolated_srv",
    "remove:location:isolated_loc",
    "remove:plugin:solo_comp",
    "remove:upstream:solo_up",
    "remove:certificate:solo_custom",
  ]);
});

test("buildSiteEditOperations normalizes upstream addrs, enables global_certificates, toggles plugins, and switches TLS modes", async () => {
  const cfg = {
    basic: {},
    servers: {
      http_srv: { addr: "0.0.0.0:80", locations: ["web"] },
      https_srv: { addr: "0.0.0.0:443", locations: ["web"] },
    },
    locations: {
      web: {
        host: "web.test",
        path: "/",
        upstream: "web_up",
        plugins: ["custom_auth", "web-compression"],
      },
    },
    upstreams: {
      web_up: { addrs: ["127.0.0.1:3000"], algo: "least_conn" },
    },
    plugins: {
      custom_auth: { category: "basic_auth", authorizations: ["dXNlcjpwYXNz"] },
      "web-compression": { category: "compression", gzip_level: 6 },
    },
    certificates: {},
  } as unknown as ConfigData;

  const [site] = deriveSitesFromConfig(cfg, {}, {}, NOW_SEC);
  const defaults = inspectSiteEditDefaults(cfg, site);
  assert.equal(defaults.tlsMode, "none");
  assert.equal(defaults.enableCompression, true);
  assert.equal(defaults.enableSecurityHeaders, false);
  assert.equal(defaults.enableAutoBan, false);

  // Only https_srv (:443) should receive global_certificates = true, leaving :80 alone.
  assert.deepEqual(computeServersToEnableTls(cfg, site), ["https_srv"]);

  const ops = buildSiteEditOperations(cfg, site, {
    domains: ["web.test", "www.web.test"],
    targetLocation: "web",
    path: "/app/",
    upstreamAddrs: ["https://10.0.0.5/api 2", "http://10.0.0.6:8080/health"],
    tlsMode: "local_ca",
    enableCompression: false,
    enableSecurityHeaders: true,
    enableAutoBan: true,
  });

  const executed: string[] = [];
  await applySiteEditOperations(ops, {
    update: async (cat, name, data) => {
      executed.push(`update:${cat}:${name}`);
      if (cat === "upstream") {
        assert.deepEqual(data.addrs, ["10.0.0.5:443 2", "10.0.0.6:8080"]);
        assert.equal(data.algo, "least_conn");
      }
      if (cat === "location") {
        assert.equal(data.host, "web.test,www.web.test");
        assert.equal(data.path, "/app/");
        // Preserves custom_auth, removes web-compression, appends security-headers & auto-ban.
        assert.deepEqual(data.plugins, [
          "custom_auth",
          "web-security-headers",
          "web-auto-ban",
        ]);
      }
      if (cat === "server") {
        assert.equal(name, "https_srv");
        assert.equal(data.global_certificates, true);
      }
      if (cat === "certificate") {
        assert.equal(data.local_ca, true);
        assert.equal(data.acme, undefined);
        assert.equal(data.domains, "web.test,www.web.test");
      }
    },
    remove: async (cat, name) => {
      executed.push(`remove:${cat}:${name}`);
    },
  });

  assert.deepEqual(executed, [
    "update:upstream:web_up",
    "update:plugin:web-security-headers",
    "update:plugin:web-auto-ban",
    "update:location:web",
    "remove:plugin:web-compression",
    "update:server:https_srv",
    "update:certificate:web.test",
  ]);
});

test("buildSiteEditOperations skips redundant certificate writes and preserves ACME options", () => {
  const cfg = {
    basic: {},
    servers: {
      tls: {
        addr: "0.0.0.0:443",
        global_certificates: true,
        locations: ["site"],
      },
    },
    locations: {
      site: { host: "example.com", path: "/", upstream: "up" },
    },
    upstreams: {
      up: { addrs: ["127.0.0.1:8080"] },
    },
    certificates: {
      cert: {
        domains: "example.com",
        acme: "lets_encrypt",
        dns_challenge: true,
        dns_provider: "cf",
      },
    },
  } as unknown as ConfigData;

  const [site] = deriveSitesFromConfig(cfg, {}, {}, NOW_SEC);
  // Only upstream addrs changed -> certificate should NOT be touched.
  const ops = buildSiteEditOperations(cfg, site, {
    domains: ["example.com"],
    targetLocation: "site",
    path: "/",
    upstreamAddrs: ["127.0.0.1:9090"],
    tlsMode: "acme",
    enableCompression: false,
    enableSecurityHeaders: false,
    enableAutoBan: false,
  });

  assert.deepEqual(
    ops.map((o) => `${o.action}:${o.category}:${o.name}`),
    ["update:upstream:up"],
  );

  // Adding a domain updates the cert while preserving dns_challenge & dns_provider.
  const opsWithDomain = buildSiteEditOperations(cfg, site, {
    domains: ["example.com", "www.example.com"],
    targetLocation: "site",
    path: "/",
    upstreamAddrs: ["127.0.0.1:8080"],
    tlsMode: "acme",
    enableCompression: false,
    enableSecurityHeaders: false,
    enableAutoBan: false,
  });
  const certOp = opsWithDomain.find((o) => o.category === "certificate");
  assert.ok(certOp);
  assert.equal(certOp.data?.domains, "example.com,www.example.com");
  assert.equal(certOp.data?.dns_challenge, true);
  assert.equal(certOp.data?.dns_provider, "cf");
});

test("normalizeUpstreamAddressesList and suggestSiteTestRouteParams", () => {
  const norm = normalizeUpstreamAddressesList([
    "http://backend.local/v1",
    "https://10.0.0.2 3",
  ]);
  assert.equal(norm.cleanedScheme, true);
  assert.deepEqual(norm.addrs, ["backend.local:80", "10.0.0.2:443 3"]);

  const cfg = {
    basic: {},
    servers: {
      http: { addr: "0.0.0.0:80", locations: ["wild"] },
      https: {
        addr: "0.0.0.0:443",
        global_certificates: true,
        locations: ["wild"],
      },
    },
    locations: {
      wild: { host: "*.example.com", path: "= /health", upstream: "up" },
    },
    upstreams: { up: { addrs: ["127.0.0.1:8080"] } },
  } as unknown as ConfigData;
  const [site] = deriveSitesFromConfig(cfg, {}, {}, NOW_SEC);
  assert.deepEqual(suggestSiteTestRouteParams(site), {
    server: "https",
    host: "www.example.com",
    path: "/health",
  });
});

test("computeSiteDeletePlan preserves upstream referenced by remaining traffic_splitting plugin", () => {
  const cfg = {
    basic: {},
    servers: {
      web: { addr: "0.0.0.0:80", locations: ["a_loc", "b_loc"] },
    },
    locations: {
      a_loc: { host: "a.example.com", path: "/", upstream: "up_canary" },
      b_loc: {
        host: "b.example.com",
        path: "/",
        upstream: "up_main",
        plugins: ["canary_split"],
      },
    },
    upstreams: {
      up_canary: { addrs: ["127.0.0.1:8081"] },
      up_main: { addrs: ["127.0.0.1:8080"] },
    },
    plugins: {
      canary_split: { category: "traffic_splitting", upstream: "up_canary" },
    },
  } as unknown as ConfigData;

  const sites = deriveSitesFromConfig(cfg, {}, {}, NOW_SEC);
  const siteA = sites.find((s) => s.id === "a.example.com")!;
  const plan = computeSiteDeletePlan(cfg, siteA);

  assert.deepEqual(plan.locationsToDelete, ["a_loc"]);
  assert.deepEqual(plan.upstreamsToDelete, []);
  assert.deepEqual(plan.preserved, [
    { category: "server", name: "web" },
    { category: "upstream", name: "up_canary" },
  ]);
});

test("buildSiteEditOperations supports switching TLS mode to existing, custom, and none safely", () => {
  const cfg = {
    basic: {},
    servers: {
      edge: {
        addr: "0.0.0.0:443",
        global_certificates: true,
        locations: ["app"],
      },
    },
    locations: {
      app: { host: "app.example.com", path: "/", upstream: "up" },
    },
    upstreams: {
      up: { addrs: ["127.0.0.1:8080"] },
    },
    certificates: {
      app_cert: { domains: "app.example.com", acme: "lets_encrypt" },
      shared_wild: { domains: "*.example.com", acme: "lets_encrypt" },
    },
  } as unknown as ConfigData;

  const [site] = deriveSitesFromConfig(cfg, {}, {}, NOW_SEC);

  // Switch to existing wildcard cert: no cert write, no server rewrite since global_certificates already true.
  const existingOps = buildSiteEditOperations(cfg, site, {
    domains: ["app.example.com"],
    targetLocation: "app",
    path: "/",
    upstreamAddrs: ["127.0.0.1:8080"],
    tlsMode: "existing",
    existingCertName: "shared_wild",
    enableCompression: false,
    enableSecurityHeaders: false,
    enableAutoBan: false,
  });
  assert.deepEqual(existingOps, []);

  // Switch to custom cert: clears acme and sets tls_cert / tls_key.
  const customOps = buildSiteEditOperations(cfg, site, {
    domains: ["app.example.com"],
    targetLocation: "app",
    path: "/",
    upstreamAddrs: ["127.0.0.1:8080"],
    tlsMode: "custom",
    tlsCert: "/etc/ssl/cert.pem",
    tlsKey: "/etc/ssl/key.pem",
    enableCompression: false,
    enableSecurityHeaders: false,
    enableAutoBan: false,
  });
  assert.equal(customOps.length, 1);
  assert.equal(customOps[0].category, "certificate");
  assert.equal(customOps[0].data?.tls_cert, "/etc/ssl/cert.pem");
  assert.equal(customOps[0].data?.tls_key, "/etc/ssl/key.pem");
  assert.equal(customOps[0].data?.acme, undefined);

  // Switch to none on exclusive server + exclusive cert: turns off global_certificates & removes app_cert.
  const noneOps = buildSiteEditOperations(cfg, site, {
    domains: ["app.example.com"],
    targetLocation: "app",
    path: "/",
    upstreamAddrs: ["127.0.0.1:8080"],
    tlsMode: "none",
    enableCompression: false,
    enableSecurityHeaders: false,
    enableAutoBan: false,
  });
  assert.deepEqual(
    noneOps.map((o) => `${o.action}:${o.category}:${o.name}`),
    ["update:server:edge", "remove:certificate:app_cert"],
  );
  assert.equal(noneOps[0].data?.global_certificates, false);
});

test("computeSiteDeletePlan and buildSiteEditOperations preserve shared custom certs whose SANs come only from certificateInfos", () => {
  const cfg = {
    basic: {},
    servers: {
      tls: {
        addr: "0.0.0.0:443",
        global_certificates: true,
        locations: ["a_loc", "b_loc"],
      },
    },
    locations: {
      a_loc: { host: "a.example.com", path: "/", upstream: "up_a" },
      b_loc: { host: "b.example.com", path: "/", upstream: "up_b" },
    },
    upstreams: {
      up_a: { addrs: ["127.0.0.1:8081"] },
      up_b: { addrs: ["127.0.0.1:8082"] },
    },
    certificates: {
      shared_custom_pem: {
        tls_cert: "/etc/ssl/wildcard.pem",
        tls_key: "/etc/ssl/wildcard.key",
      },
    },
  } as unknown as ConfigData;

  const certInfos: Record<string, CertificateInfo> = {
    shared_custom_pem: {
      domains: ["*.example.com"],
      not_before: NOW_SEC - 3600,
      not_after: NOW_SEC + 86400 * 30,
    },
  };

  const sites = deriveSitesFromConfig(cfg, certInfos, {}, NOW_SEC);
  const siteA = sites.find((s) => s.id === "a.example.com")!;
  assert.equal(siteA.certificate?.name, "shared_custom_pem");

  // Delete plan must preserve shared_custom_pem because b.example.com still matches it via certificateInfos.
  const plan = computeSiteDeletePlan(cfg, siteA, certInfos);
  assert.deepEqual(plan.certificatesToDelete, []);
  assert.ok(
    plan.preserved.some(
      (item) =>
        item.category === "certificate" && item.name === "shared_custom_pem",
    ),
  );

  // Switching siteA to tlsMode = "none" must NOT delete shared_custom_pem.
  const noneOps = buildSiteEditOperations(
    cfg,
    siteA,
    {
      domains: ["a.example.com"],
      targetLocation: "a_loc",
      path: "/",
      upstreamAddrs: ["127.0.0.1:8081"],
      tlsMode: "none",
      enableCompression: false,
      enableSecurityHeaders: false,
      enableAutoBan: false,
    },
    certInfos,
  );
  assert.deepEqual(noneOps, []);

  // Switching siteA to tlsMode = "acme" must allocate a new cert rather than overwriting shared_custom_pem.
  const acmeOps = buildSiteEditOperations(
    cfg,
    siteA,
    {
      domains: ["a.example.com"],
      targetLocation: "a_loc",
      path: "/",
      upstreamAddrs: ["127.0.0.1:8081"],
      tlsMode: "acme",
      enableCompression: false,
      enableSecurityHeaders: false,
      enableAutoBan: false,
    },
    certInfos,
  );
  assert.deepEqual(
    acmeOps.map((o) => `${o.action}:${o.category}:${o.name}`),
    ["update:certificate:a.example.com"],
  );
});

test("executeSiteDeletePlan is idempotent when retrying after partial deletion", async () => {
  const cfg = makeSampleConfig();
  const sites = deriveSitesFromConfig(cfg, {}, {}, NOW_SEC);
  const soloSite = sites.find((s) => s.id === "solo.custom.org")!;
  const plan = computeSiteDeletePlan(cfg, soloSite);

  // Simulate state where server & location were already deleted before a 409 conflict on upstream.
  const mutableConfig: ConfigData = {
    ...cfg,
    servers: { ...cfg.servers },
    locations: { ...cfg.locations },
    plugins: { ...cfg.plugins },
    upstreams: { ...cfg.upstreams },
    certificates: { ...cfg.certificates },
  };
  delete mutableConfig.servers!.isolated_srv;
  delete mutableConfig.locations!.isolated_loc;

  const calls: string[] = [];
  await executeSiteDeletePlan(
    plan,
    {
      update: async (cat, name) => {
        calls.push(`update:${cat}:${name}`);
      },
      remove: async (cat, name) => {
        calls.push(`remove:${cat}:${name}`);
        if (cat === "plugin") delete mutableConfig.plugins![name];
        if (cat === "upstream") delete mutableConfig.upstreams![name];
        if (cat === "certificate") delete mutableConfig.certificates![name];
      },
    },
    () => mutableConfig,
  );

  // Skips already-removed isolated_srv & isolated_loc and finishes remaining deletes.
  assert.deepEqual(calls, [
    "remove:plugin:solo_comp",
    "remove:upstream:solo_up",
    "remove:certificate:solo_custom",
  ]);
});

test("buildSiteEditOperations binds existing certificate to uncovered domains or domainless sites and enables global_certificates", () => {
  const cfg = {
    basic: {},
    servers: {
      edge_http: {
        addr: "0.0.0.0:443",
        locations: ["app"],
      },
    },
    locations: {
      app: {
        host: "app.example.com,api.example.com",
        path: "/",
        upstream: "up",
      },
    },
    upstreams: {
      up: { addrs: ["127.0.0.1:8080"] },
    },
    certificates: {
      other_cert: { domains: "api.example.com", acme: "lets_encrypt" },
      catchall_cert: { tls_cert: "CERT", tls_key: "KEY" },
    },
  } as unknown as ConfigData;

  const [site] = deriveSitesFromConfig(cfg, {}, {}, NOW_SEC);

  const ops = buildSiteEditOperations(cfg, site, {
    domains: ["app.example.com", "api.example.com"],
    targetLocation: "app",
    path: "/",
    upstreamAddrs: ["127.0.0.1:8080"],
    tlsMode: "existing",
    existingCertName: "other_cert",
    enableCompression: false,
    enableSecurityHeaders: false,
    enableAutoBan: false,
  });

  assert.deepEqual(
    ops.map((o) => `${o.action}:${o.category}:${o.name}`),
    ["update:server:edge_http", "update:certificate:other_cert"],
  );
  assert.equal(ops[0].data?.global_certificates, true);
  assert.equal(ops[1].data?.domains, "api.example.com,app.example.com");

  // Domainless site selecting an existing cert without is_default sets is_default = true.
  const domainlessCfg = {
    basic: {},
    servers: {
      catchall_srv: { addr: "0.0.0.0:443", locations: ["root"] },
    },
    locations: {
      root: { path: "/", upstream: "up" },
    },
    upstreams: {
      up: { addrs: ["127.0.0.1:8080"] },
    },
    certificates: {
      catchall_cert: { tls_cert: "CERT", tls_key: "KEY" },
    },
  } as unknown as ConfigData;
  const [catchallSite] = deriveSitesFromConfig(domainlessCfg, {}, {}, NOW_SEC);
  const catchallOps = buildSiteEditOperations(domainlessCfg, catchallSite, {
    domains: [],
    targetLocation: "root",
    path: "/",
    upstreamAddrs: ["127.0.0.1:8080"],
    tlsMode: "existing",
    existingCertName: "catchall_cert",
    enableCompression: false,
    enableSecurityHeaders: false,
    enableAutoBan: false,
  });
  assert.deepEqual(
    catchallOps.map((o) => `${o.action}:${o.category}:${o.name}`),
    ["update:server:catchall_srv", "update:certificate:catchall_cert"],
  );
  assert.equal(catchallOps[1].data?.is_default, true);
});

test("buildSiteEditOperations removes unreferenced auto-named plugins when toggled off while keeping shared or custom plugins", () => {
  const cfg = {
    basic: {},
    servers: {
      srv: { addr: "0.0.0.0:80", locations: ["app", "other"] },
    },
    locations: {
      app: {
        host: "app.example.com",
        path: "/",
        upstream: "up",
        plugins: [
          "app-compression",
          "app-security-headers",
          "app-auto-ban",
          "custom-headers",
        ],
      },
      other: {
        host: "other.example.com",
        path: "/",
        upstream: "up",
        plugins: ["app-security-headers"],
      },
    },
    upstreams: { up: { addrs: ["127.0.0.1:8080"] } },
    plugins: {
      "app-compression": { category: "compression", gzip_level: 6 },
      "app-security-headers": {
        category: "response_headers",
        preset: "security",
      },
      "app-auto-ban": { category: "auto_ban", ban_duration: "15m" },
      "custom-headers": { category: "response_headers", preset: "security" },
    },
  } as unknown as ConfigData;

  const sites = deriveSitesFromConfig(cfg, {}, {}, NOW_SEC);
  const appSite = sites.find((s) => s.id === "app.example.com")!;

  const ops = buildSiteEditOperations(cfg, appSite, {
    domains: ["app.example.com"],
    targetLocation: "app",
    path: "/",
    upstreamAddrs: ["127.0.0.1:8080"],
    tlsMode: "none",
    enableCompression: false,
    enableSecurityHeaders: false,
    enableAutoBan: false,
  });

  // Unmounts all matching feature plugins from `app`, removes unreferenced auto-named
  // `app-compression` and `app-auto-ban`, keeps `app-security-headers` (still used by `other`)
  // and `custom-headers` (not auto-named).
  assert.deepEqual(
    ops.map((o) => `${o.action}:${o.category}:${o.name}`),
    [
      "update:location:app",
      "remove:plugin:app-compression",
      "remove:plugin:app-auto-ban",
    ],
  );
  assert.equal(ops[0].data?.plugins, undefined);
});

test("re-exported getLocationWeight and getLocationPredicateCount match Rust weight semantics", () => {
  const loc = (overrides: Partial<Location>): Location => ({
    upstream: "up",
    ...overrides,
  });

  // Explicit weight: 0 overrides path/host bonuses.
  assert.equal(
    getLocationWeight(loc({ weight: 0, path: "=/admin", host: "a.example.com" })),
    0,
  );
  assert.equal(getLocationWeight(loc({ path: "/" })), 0);
  assert.equal(getLocationWeight(loc({ path: "" })), 0);

  // Exact, regex, prefix paths, and hosts.
  assert.equal(getLocationWeight(loc({ path: "=/api" })), 1029);
  assert.equal(getLocationWeight(loc({ path: "~/api" })), 261);
  assert.equal(getLocationWeight(loc({ path: "/api" })), 516);
  assert.equal(getLocationWeight(loc({ host: "app.example.com" })), 128);
  assert.equal(getLocationWeight(loc({ host: "~.*\\.example\\.com" })), 17);
  assert.equal(
    getLocationWeight(loc({ path: "/api", host: "a.com,~b\\.com" })),
    516 + 13,
  );

  // > 64 UTF-8 bytes path cap and CJK multi-byte lengths.
  assert.equal(getLocationWeight(loc({ path: `=/${"a".repeat(80)}` })), 1024 + 64);
  assert.equal(getLocationWeight(loc({ path: `~/${"b".repeat(80)}` })), 256 + 64);
  assert.equal(getLocationWeight(loc({ path: `/${"c".repeat(80)}` })), 512 + 64);
  assert.equal(getLocationWeight(loc({ path: "/中文" })), 512 + 7);
  assert.equal(getLocationWeight(loc({ path: `/${"中".repeat(22)}` })), 512 + 64);
  assert.equal(getLocationWeight(loc({ host: "~中文.test" })), 12);

  // match_* predicates count active non-empty entries across all 4 dimensions.
  assert.equal(
    getLocationPredicateCount(
      loc({
        match_methods: ["GET"],
        match_headers: ["X-Env:prod"],
        match_query: ["debug"],
        match_cookies: ["canary=1"],
      }),
    ),
    4,
  );
  assert.equal(
    getLocationPredicateCount(
      loc({
        match_methods: ["  "],
        match_headers: [],
        match_query: ["v=1"],
      }),
    ),
    1,
  );
  assert.ok(
    compareLocationsByPriority(
      loc({ path: "/api", match_methods: ["GET"], match_query: ["a=1"] }),
      loc({ path: "/api", match_methods: ["GET"] }),
    ) < 0,
  );
});

test("deriveSitesFromConfig sorts site routes using unified UTF-8 byte weights, explicit weight: 0, and match_* predicates", () => {
  const cfg = {
    basic: {},
    servers: {
      web: {
        addr: "0.0.0.0:80",
        locations: [
          "exact_health",
          "prefix_cjk",
          "prefix_long_a",
          "prefix_long_b",
          "prefix_api_pred_2",
          "prefix_api_pred_1",
          "regex_v1",
          "root_default",
          "zero_override",
        ],
      },
    },
    locations: {
      exact_health: { host: "app.test", path: "=/health", upstream: "up" },
      prefix_cjk: { host: "app.test", path: "/中文", upstream: "up" },
      prefix_long_a: {
        host: "app.test",
        path: `/${"a".repeat(70)}`,
        upstream: "up",
      },
      prefix_long_b: {
        host: "app.test",
        path: `/${"b".repeat(80)}`,
        upstream: "up",
      },
      prefix_api_pred_2: {
        host: "app.test",
        path: "/api",
        match_methods: ["GET"],
        match_query: ["debug"],
        upstream: "up",
      },
      prefix_api_pred_1: {
        host: "app.test",
        path: "/api",
        match_headers: ["X-Test:1"],
        upstream: "up",
      },
      regex_v1: { host: "app.test", path: "~/v1/.*", upstream: "up" },
      root_default: { host: "app.test", path: "/", upstream: "up" },
      zero_override: {
        host: "app.test",
        path: "=/override",
        weight: 0,
        upstream: "up",
      },
    },
    upstreams: {
      up: { addrs: ["127.0.0.1:8080"] },
    },
  } as unknown as ConfigData;

  const [site] = deriveSitesFromConfig(cfg, {}, {}, NOW_SEC);
  assert.deepEqual(
    site.locations.map((l) => ({ name: l.name, weight: l.weight })),
    [
      { name: "exact_health", weight: 1024 + 8 + 128 },
      // Both >64 byte prefix paths cap path weight at 64 -> tie-broken by name asc.
      { name: "prefix_long_a", weight: 512 + 64 + 128 },
      { name: "prefix_long_b", weight: 512 + 64 + 128 },
      // "/中文" is 7 UTF-8 bytes (> "/api" = 4 bytes).
      { name: "prefix_cjk", weight: 512 + 7 + 128 },
      // Equal weight (/api + host = 644), sorted by predicate count desc.
      { name: "prefix_api_pred_2", weight: 512 + 4 + 128 },
      { name: "prefix_api_pred_1", weight: 512 + 4 + 128 },
      { name: "regex_v1", weight: 256 + 7 + 128 },
      // path: "/" contributes 0 path weight (host only = 128).
      { name: "root_default", weight: 128 },
      // Explicit weight: 0 overrides path & host weights.
      { name: "zero_override", weight: 0 },
    ],
  );
});
