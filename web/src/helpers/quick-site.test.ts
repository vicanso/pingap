import test from "node:test";
import assert from "node:assert/strict";
import {
  applyWizardScenarioTransition,
  buildQuickSitePreviewItems,
  buildQuickSiteProxyPayload,
  buildQuickSiteScenarioPlan,
  buildWizardBaseline,
  checkQuickSiteNameCollisions,
  isWizardFormDirty,
  normalizeUpstreamsList,
  parseBasicAuthAccountLine,
  resolveBatchRestartState,
  resolveEffectiveWizardAddr,
  splitCommaList,
  suggestSiteName,
  toDiagnosticsTestPath,
} from "./quick-site.ts";

test("splitCommaList, suggestSiteName, and toDiagnosticsTestPath handle common inputs", () => {
  assert.deepEqual(splitCommaList(" a.com, \n b.com ,, "), ["a.com", "b.com"]);
  assert.equal(suggestSiteName("www.app.example.com"), "app");
  assert.equal(suggestSiteName("*.api.example.com, alt.example.com"), "api");
  assert.equal(suggestSiteName(""), "");
  assert.equal(toDiagnosticsTestPath("= /health"), "/health");
  assert.equal(toDiagnosticsTestPath("~ ^/api/"), "/");
  assert.equal(toDiagnosticsTestPath(" /v1 "), "/v1");
});

test("normalizeUpstreamsList strips http/https schemes and preserves weights", () => {
  assert.deepEqual(
    normalizeUpstreamsList("http://127.0.0.1:8080/v1, https://api.local 2"),
    {
      items: ["127.0.0.1:8080", "api.local:443 2"],
      cleaned: true,
    },
  );
  assert.deepEqual(normalizeUpstreamsList("127.0.0.1:3000"), {
    items: ["127.0.0.1:3000"],
    cleaned: false,
  });
});

test("parseBasicAuthAccountLine encodes user:pass and validates UTF-8 base64 credentials", () => {
  assert.equal(parseBasicAuthAccountLine(""), null);
  assert.equal(parseBasicAuthAccountLine("invalid-no-colon"), null);
  const encoded = parseBasicAuthAccountLine("alice:s3cret");
  assert.equal(encoded, "YWxpY2U6czNjcmV0");
  assert.equal(parseBasicAuthAccountLine(encoded!), encoded);
  assert.equal(parseBasicAuthAccountLine("bm9jb2xvbg=="), null);
});

test("buildWizardBaseline, applyWizardScenarioTransition, and isWizardFormDirty track local_dev defaults", () => {
  const baseline = buildWizardBaseline({ existingServers: ["web"] });
  assert.equal(baseline.scenario, "proxy");
  assert.equal(baseline.existingServer, "web");
  assert.equal(isWizardFormDirty(baseline, baseline, false), false);

  const toLocal = applyWizardScenarioTransition(
    {
      scenario: "proxy",
      domainsInput: "",
      name: "",
      nameTouched: false,
      upstreamsInput: "",
      addr: "",
      tlsMode: "none",
    },
    "local_dev",
  );
  assert.equal(toLocal.domainsInput, "app.localhost");
  assert.equal(toLocal.name, "app");
  assert.equal(toLocal.upstreamsInput, "127.0.0.1:5173");
  assert.equal(toLocal.addr, "127.0.0.1:8443");
  assert.equal(toLocal.tlsMode, "local_ca");
  assert.equal(toLocal.enableCompression, false);

  const backToProxy = applyWizardScenarioTransition(
    {
      scenario: "local_dev",
      domainsInput: "app.localhost",
      name: "app",
      nameTouched: false,
      upstreamsInput: "127.0.0.1:5173",
      addr: "127.0.0.1:8443",
      tlsMode: "local_ca",
    },
    "proxy",
  );
  assert.equal(backToProxy.domainsInput, "");
  assert.equal(backToProxy.name, "");
  assert.equal(backToProxy.upstreamsInput, "");
  assert.equal(backToProxy.addr, "");
  assert.equal(backToProxy.tlsMode, "none");
  assert.equal(backToProxy.enableCompression, true);

  assert.equal(
    isWizardFormDirty({ ...baseline, name: "changed" }, baseline, false),
    true,
  );
  assert.equal(
    isWizardFormDirty({ ...baseline, name: "changed" }, baseline, true),
    false,
  );
});

test("resolveEffectiveWizardAddr, resolveBatchRestartState, and checkQuickSiteNameCollisions", () => {
  assert.equal(resolveEffectiveWizardAddr("", "none", "proxy"), "0.0.0.0:80");
  assert.equal(
    resolveEffectiveWizardAddr("", "local_ca", "local_dev"),
    "127.0.0.1:8443",
  );
  assert.equal(
    resolveEffectiveWizardAddr("", "acme", "proxy"),
    "0.0.0.0:443",
  );
  assert.equal(
    resolveEffectiveWizardAddr("127.0.0.1:9000", "acme", "proxy"),
    "127.0.0.1:9000",
  );

  assert.deepEqual(
    resolveBatchRestartState({ restart_required: false, left_for_restart: [] }, "app", true),
    {
      restartRequired: true,
      restartItems: ["server:app"],
      shouldMarkPendingRestart: true,
    },
  );
  assert.deepEqual(
    resolveBatchRestartState(
      { restart_required: true, left_for_restart: ["server:web"] },
      "web",
      false,
    ),
    {
      restartRequired: true,
      restartItems: ["server:web"],
      shouldMarkPendingRestart: false,
    },
  );

  assert.equal(
    checkQuickSiteNameCollisions(
      { upstreams: { "docs-api": { addrs: ["127.0.0.1:3000"] } } },
      {
        trimmedName: "docs",
        scenario: "spa_api",
        tlsMode: "none",
        serverMode: "new",
        enableCompression: false,
        enableSecurityHeaders: false,
      },
    ),
    true,
  );
  assert.equal(
    checkQuickSiteNameCollisions(
      { servers: { web: { addr: "0.0.0.0:80" } } },
      {
        trimmedName: "web",
        scenario: "proxy",
        tlsMode: "none",
        serverMode: "existing",
        existingServer: "web",
        enableCompression: false,
        enableSecurityHeaders: false,
      },
    ),
    false,
  );
});

test("8 scenarios: preview items, proxy/local_dev payload, and batch upsert plans", () => {
  const proxyPayload = buildQuickSiteProxyPayload({
    trimmedName: "site",
    domains: ["example.com"],
    upstreams: ["127.0.0.1:8080"],
    path: "/",
    tlsMode: "acme",
    serverMode: "new",
    effectiveAddr: "0.0.0.0:443",
    enableProxyHeaders: true,
    enableCompression: true,
    enableSecurityHeaders: true,
  });
  assert.equal(proxyPayload.addr, "0.0.0.0:443");
  assert.equal(proxyPayload.tls_mode, "acme");

  const localDevPayload = buildQuickSiteProxyPayload({
    trimmedName: "app",
    domains: ["app.localhost"],
    upstreams: ["127.0.0.1:5173"],
    path: "/",
    tlsMode: "local_ca",
    serverMode: "new",
    effectiveAddr: "127.0.0.1:8443",
    enableProxyHeaders: true,
    enableCompression: false,
    enableSecurityHeaders: true,
  });
  assert.equal(localDevPayload.tls_mode, "local_ca");
  assert.equal(localDevPayload.enable_compression, false);

  const staticPlan = buildQuickSiteScenarioPlan({
    scenario: "static",
    trimmedName: "docs",
    domains: ["docs.example.com"],
    path: "/",
    dirPath: "/var/www/docs",
    spaFallback: true,
    autoIndex: false,
    apiPath: "/api/",
    stripApiPrefix: false,
    upstreams: [],
    authType: "basic_auth",
    encodedBasicAuths: [],
    forwardAuthUrl: "",
    realtimeMode: "websocket",
    allowIps: [],
    tlsMode: "none",
    serverMode: "new",
    effectiveAddr: "0.0.0.0:80",
    enableProxyHeaders: true,
    enableCompression: true,
    enableSecurityHeaders: false,
  });
  assert.equal(staticPlan.isStatic, true);
  assert.equal(
    staticPlan.upserts.find((u) => u.name === "docs-static")?.config.fallback,
    "index.html",
  );

  const spaPlan = buildQuickSiteScenarioPlan({
    scenario: "spa_api",
    trimmedName: "portal",
    domains: ["portal.example.com"],
    path: "/",
    dirPath: "/srv/spa",
    spaFallback: true,
    autoIndex: false,
    apiPath: "/api/",
    stripApiPrefix: true,
    upstreams: ["127.0.0.1:4000"],
    authType: "basic_auth",
    encodedBasicAuths: [],
    forwardAuthUrl: "",
    realtimeMode: "websocket",
    allowIps: [],
    tlsMode: "custom",
    tlsCert: "CERT",
    tlsKey: "KEY",
    serverMode: "existing",
    existingServer: "https-main",
    existingServerConfig: { addr: "0.0.0.0:443", locations: ["old"] },
    effectiveAddr: "0.0.0.0:443",
    enableProxyHeaders: true,
    enableCompression: false,
    enableSecurityHeaders: true,
  });
  assert.equal(
    spaPlan.upserts.find((u) => u.category === "location" && u.name === "portal-api")
      ?.config.rewrite,
    "^/api/(.*) /$1",
  );
  assert.deepEqual(
    spaPlan.upserts.find((u) => u.category === "server")?.config.locations,
    ["old", "portal-api", "portal"],
  );

  const authPlan = buildQuickSiteScenarioPlan({
    scenario: "auth_app",
    trimmedName: "admin-ui",
    domains: ["admin.example.com"],
    path: "/",
    dirPath: "",
    spaFallback: true,
    autoIndex: false,
    apiPath: "/api/",
    stripApiPrefix: false,
    upstreams: ["127.0.0.1:9000"],
    authType: "forward_auth",
    encodedBasicAuths: [],
    forwardAuthUrl: "http://127.0.0.1:4180/oauth2/auth",
    realtimeMode: "websocket",
    allowIps: [],
    tlsMode: "none",
    serverMode: "new",
    effectiveAddr: "0.0.0.0:80",
    enableProxyHeaders: true,
    enableCompression: false,
    enableSecurityHeaders: false,
  });
  assert.equal(
    authPlan.upserts.find((u) => u.name === "admin-ui-auth")?.config.category,
    "forward_auth",
  );

  const dockerPlan = buildQuickSiteScenarioPlan({
    scenario: "docker",
    trimmedName: "svc",
    domains: [],
    path: "/",
    dirPath: "",
    spaFallback: true,
    autoIndex: false,
    apiPath: "/api/",
    stripApiPrefix: false,
    upstreams: ["pingap.label=web:8080"],
    authType: "basic_auth",
    encodedBasicAuths: [],
    forwardAuthUrl: "",
    realtimeMode: "websocket",
    allowIps: [],
    tlsMode: "none",
    serverMode: "new",
    effectiveAddr: "0.0.0.0:80",
    enableProxyHeaders: true,
    enableCompression: false,
    enableSecurityHeaders: false,
  });
  assert.equal(
    dockerPlan.upserts.find((u) => u.category === "upstream")?.config.discovery,
    "docker",
  );

  const wsPlan = buildQuickSiteScenarioPlan({
    scenario: "ws_grpc",
    trimmedName: "rt",
    domains: [],
    path: "/",
    dirPath: "",
    spaFallback: true,
    autoIndex: false,
    apiPath: "/api/",
    stripApiPrefix: false,
    upstreams: ["127.0.0.1:7000"],
    authType: "basic_auth",
    encodedBasicAuths: [],
    forwardAuthUrl: "",
    realtimeMode: "grpc_web",
    allowIps: [],
    tlsMode: "none",
    serverMode: "new",
    effectiveAddr: "0.0.0.0:80",
    enableProxyHeaders: true,
    enableCompression: false,
    enableSecurityHeaders: false,
  });
  assert.equal(
    wsPlan.upserts.find((u) => u.category === "upstream")?.config.alpn,
    "H2",
  );
  assert.equal(
    wsPlan.upserts.find((u) => u.category === "location")?.config.grpc_web,
    true,
  );

  const lanPlan = buildQuickSiteScenarioPlan({
    scenario: "lan_only",
    trimmedName: "intranet",
    domains: [],
    path: "/",
    dirPath: "",
    spaFallback: true,
    autoIndex: false,
    apiPath: "/api/",
    stripApiPrefix: false,
    upstreams: ["127.0.0.1:8081"],
    authType: "basic_auth",
    encodedBasicAuths: [],
    forwardAuthUrl: "",
    realtimeMode: "websocket",
    allowIps: ["10.0.0.0/8"],
    tlsMode: "none",
    serverMode: "new",
    effectiveAddr: "0.0.0.0:80",
    enableProxyHeaders: true,
    enableCompression: false,
    enableSecurityHeaders: false,
  });
  assert.deepEqual(
    lanPlan.upserts.find((u) => u.name === "intranet-lan-allow")?.config.ip_list,
    ["10.0.0.0/8"],
  );

  const preview = buildQuickSitePreviewItems({
    scenario: "lan_only",
    effectiveName: "intranet",
    effectiveAddr: "0.0.0.0:80",
    authType: "basic_auth",
    tlsMode: "local_ca",
    enableCompression: true,
    enableSecurityHeaders: true,
    serverMode: "existing",
    existingServer: "main",
    attachServerLabel: "Attach to server: main",
  });
  assert.ok(preview.includes("Plugin: intranet-lan-allow (ip_restriction)"));
  assert.ok(preview.includes("Certificate: intranet (Local CA)"));
  assert.ok(preview.includes("Attach to server: main"));
});
