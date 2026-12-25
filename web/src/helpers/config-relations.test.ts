import test from "node:test";
import assert from "node:assert/strict";
import {
  encodeBasicAuthCredential,
  findCertificateMatchedDomains,
  findServerReferences,
  getDeleteBlockers,
  getLocationMountedServers,
  getPluginMountedLocations,
  getStorageLabel,
  getStorageReferencingEntities,
  getUpstreamReferencingEntities,
  normalizeUpstreamAddressInput,
  serverHasPort443WithoutTls,
  upstreamHasHostnameWithStaticDiscovery,
} from "./config-relations.ts";
import type useConfigState from "../states/config.ts";

type ConfigData = ReturnType<typeof useConfigState.getState>["data"];

function makeConfig(): ConfigData {
  return {
    basic: {},
    servers: {
      web_b: { addr: "0.0.0.0:80", locations: ["api", "static"] },
      web_a: { addr: "0.0.0.0:443", locations: ["api"], includes: ["shared"] },
    },
    streams: {
      tcp_gw: {
        addr: "0.0.0.0:9000",
        upstream: "up_main",
        fallback_upstream: "up_fb",
        sni_routes: { "a.example.com": "up_sni" },
        includes: ["shared"],
      },
    },
    locations: {
      api: {
        upstream: "up_main",
        fallback_upstream: "up_fb",
        plugins: ["p_split", "p_llm"],
        includes: ["shared"],
      },
      static: {
        upstream: "up_other",
        plugins: ["p_health", "p_pool"],
      },
    },
    upstreams: {
      up_main: { addrs: ["127.0.0.1:8001"], includes: ["shared"] },
      up_fb: { addrs: ["127.0.0.1:8002"] },
      up_sni: { addrs: ["127.0.0.1:8003"] },
      up_other: { addrs: ["127.0.0.1:8004"] },
    },
    plugins: {
      p_split: { category: "traffic_splitting", upstream: "up_fb" },
      p_mirror: { category: "mirror", target: "up_fb" },
      p_health: { category: "health", upstreams: ["up_main", "up_fb"] },
      p_llm: {
        category: "llm_router",
        default_upstream: "up_other",
        rules: ["smart -> up_main = gpt-4o", "claude-* -> up_sni"],
        fallback_models: ["up_fb = claude-3-7-sonnet"],
      },
      p_llm_single: {
        category: "llm_router",
        rules: "gpt-* -> up_sni",
        fallback_models: "up_fb = gpt-4o-mini",
      },
      p_pool: {
        category: "credential_pool",
        upstreams: ["up_main", "up_sni"],
        credentials: ["sk-1"],
      },
    },
    storages: {
      shared: { category: "config", value: "" },
    },
  } as unknown as ConfigData;
}

test("getLocationMountedServers and getPluginMountedLocations", () => {
  const cfg = makeConfig();
  assert.deepEqual(getLocationMountedServers(cfg, ""), []);
  assert.deepEqual(getLocationMountedServers(cfg, "missing"), []);
  assert.deepEqual(getLocationMountedServers(cfg, "api"), ["web_a", "web_b"]);

  assert.deepEqual(getPluginMountedLocations(cfg, ""), []);
  assert.deepEqual(getPluginMountedLocations(cfg, "unused"), []);
  assert.deepEqual(getPluginMountedLocations(cfg, "p_health"), ["static"]);
});

test("getUpstreamReferencingEntities covers locations, streams, llm_router, credential_pool", () => {
  const cfg = makeConfig();
  assert.deepEqual(getUpstreamReferencingEntities(cfg, ""), []);

  const fbRefs = getUpstreamReferencingEntities(cfg, "up_fb");
  assert.deepEqual(
    fbRefs.map((r) => `${r.category}:${r.name}`),
    [
      "location:api",
      "stream:tcp_gw",
      "plugin:p_health",
      "plugin:p_llm",
      "plugin:p_llm_single",
      "plugin:p_mirror",
      "plugin:p_split",
    ],
  );

  const sniRefs = getUpstreamReferencingEntities(cfg, "up_sni");
  assert.deepEqual(
    sniRefs.map((r) => `${r.category}:${r.name}`),
    ["stream:tcp_gw", "plugin:p_llm", "plugin:p_llm_single", "plugin:p_pool"],
  );

  const mainRefs = getUpstreamReferencingEntities(cfg, "up_main");
  assert.deepEqual(
    mainRefs.map((r) => `${r.category}:${r.name}`),
    [
      "location:api",
      "stream:tcp_gw",
      "plugin:p_health",
      "plugin:p_llm",
      "plugin:p_pool",
    ],
  );
});

test("getStorageReferencingEntities and getDeleteBlockers", () => {
  const cfg = makeConfig();
  assert.deepEqual(getStorageReferencingEntities(cfg, ""), []);
  assert.deepEqual(
    getStorageReferencingEntities(cfg, "shared").map(
      (r) => `${r.category}:${r.name}`,
    ),
    ["server:web_a", "stream:tcp_gw", "location:api", "upstream:up_main"],
  );

  assert.deepEqual(getDeleteBlockers(cfg, "upstream", ""), []);
  assert.deepEqual(
    getDeleteBlockers(cfg, "location", "api").map((r) => r.name),
    ["web_a", "web_b"],
  );
  assert.deepEqual(
    getDeleteBlockers(cfg, "plugin", "p_llm").map((r) => r.name),
    ["api"],
  );
  assert.equal(getDeleteBlockers(cfg, "storage", "shared").length, 4);
});

test("serverHasPort443WithoutTls", () => {
  assert.equal(serverHasPort443WithoutTls(":443", false, ""), true);
  assert.equal(serverHasPort443WithoutTls("[::]:443", false, "   "), true);
  assert.equal(
    serverHasPort443WithoutTls("0.0.0.0:80, [::]:443", false, undefined),
    true,
  );
  assert.equal(serverHasPort443WithoutTls("0.0.0.0:8443", false, ""), false);
  assert.equal(serverHasPort443WithoutTls("unix:/tmp/x:443", false, ""), false);
  assert.equal(serverHasPort443WithoutTls(":443", true, ""), false);
  assert.equal(
    serverHasPort443WithoutTls(":443", false, "/etc/cert.pem"),
    false,
  );
});

test("upstreamHasHostnameWithStaticDiscovery handles IPv4, IPv6, unix, and DNS", () => {
  assert.equal(
    upstreamHasHostnameWithStaticDiscovery(["127.0.0.1:8080 2"], "static"),
    false,
  );
  assert.equal(
    upstreamHasHostnameWithStaticDiscovery(["[::1]:8080"], undefined),
    false,
  );
  assert.equal(
    upstreamHasHostnameWithStaticDiscovery(["::1"], "static"),
    false,
  );
  assert.equal(
    upstreamHasHostnameWithStaticDiscovery(["localhost:8080"], "static"),
    false,
  );
  assert.equal(
    upstreamHasHostnameWithStaticDiscovery(["unix:/tmp/app.sock"], "static"),
    false,
  );
  assert.equal(
    upstreamHasHostnameWithStaticDiscovery(["api.internal:8080 5"], "static"),
    true,
  );
  assert.equal(
    upstreamHasHostnameWithStaticDiscovery(["api.internal:8080"], "dns"),
    false,
  );
  assert.equal(
    upstreamHasHostnameWithStaticDiscovery(["http://consul:8500"], "consul"),
    false,
  );
});

test("normalizeUpstreamAddressInput strips schemes, paths, queries, and preserves weights", () => {
  assert.deepEqual(normalizeUpstreamAddressInput("127.0.0.1:8080"), {
    addr: "127.0.0.1:8080",
    cleanedScheme: null,
  });
  assert.deepEqual(normalizeUpstreamAddressInput("http://example.com"), {
    addr: "example.com:80",
    cleanedScheme: "http",
  });
  assert.deepEqual(
    normalizeUpstreamAddressInput("https://api.example.com/v1 10"),
    {
      addr: "api.example.com:443 10",
      cleanedScheme: "https",
    },
  );
  assert.deepEqual(normalizeUpstreamAddressInput("http://example.com?a=1"), {
    addr: "example.com:80",
    cleanedScheme: "http",
  });
  assert.deepEqual(normalizeUpstreamAddressInput("https://[::1]/health 2"), {
    addr: "[::1]:443 2",
    cleanedScheme: "https",
  });
  assert.deepEqual(normalizeUpstreamAddressInput("https://[::1]:8443/v1"), {
    addr: "[::1]:8443",
    cleanedScheme: "https",
  });
});

test("encodeBasicAuthCredential and getStorageLabel", () => {
  assert.equal(
    encodeBasicAuthCredential("admin:pass"),
    Buffer.from("admin:pass", "utf8").toString("base64"),
  );
  assert.equal(
    encodeBasicAuthCredential("user:a:b"),
    Buffer.from("user:a:b", "utf8").toString("base64"),
  );
  assert.equal(
    encodeBasicAuthCredential("用户:密码"),
    Buffer.from("用户:密码", "utf8").toString("base64"),
  );
  assert.equal(encodeBasicAuthCredential(""), null);
  assert.equal(encodeBasicAuthCredential("nocolon"), null);
  assert.equal(encodeBasicAuthCredential(":pass"), null);
  assert.equal(encodeBasicAuthCredential("user:"), null);
  assert.equal(getStorageLabel("my/store"), "/storages?name=my%2Fstore");
});

test("findServerReferences checks docker_labels_server and docker_labels_tls_server", () => {
  const cfg = {
    basic: {
      docker_labels_server: "http_edge",
      docker_labels_tls_server: "https_edge",
    },
  } as unknown as ConfigData;

  assert.deepEqual(findServerReferences(cfg, ""), []);
  assert.deepEqual(findServerReferences(cfg, "other"), []);
  assert.deepEqual(findServerReferences(cfg, "http_edge"), [
    { category: "basic", name: "docker_labels_server", to: "/basic" },
  ]);
  assert.deepEqual(findServerReferences(cfg, "https_edge"), [
    { category: "basic", name: "docker_labels_tls_server", to: "/basic" },
  ]);
});

test("findCertificateMatchedDomains matches exact, wildcard, and stream SNI domains", () => {
  const cfg = {
    basic: {},
    locations: {
      web: {
        host: "App.Example.COM, www.app.example.com",
        path: "/",
        upstream: "u",
      },
      api: {
        host: "api.example.com, ~^regex\\.example\\.com$",
        path: "/api",
        upstream: "u",
      },
      other: { host: "other.org", path: "/", upstream: "u" },
    },
    streams: {
      tls_gw: {
        addr: "0.0.0.0:9443",
        sni_routes: { "grpc.example.com": "u", "deep.sub.example.com": "u" },
      },
    },
    certificates: {
      wild: { domains: "*.example.com" },
      exact_sub: { domains: "www.app.example.com, other.org" },
      empty: { is_default: true },
    },
  } as unknown as ConfigData;

  assert.deepEqual(findCertificateMatchedDomains(cfg, ""), []);
  assert.deepEqual(findCertificateMatchedDomains(cfg, "missing"), []);
  assert.deepEqual(findCertificateMatchedDomains(cfg, "empty"), []);
  assert.deepEqual(findCertificateMatchedDomains(cfg, "wild"), [
    "api.example.com",
    "app.example.com",
    "grpc.example.com",
  ]);
  assert.deepEqual(findCertificateMatchedDomains(cfg, "exact_sub"), [
    "other.org",
    "www.app.example.com",
  ]);
});
