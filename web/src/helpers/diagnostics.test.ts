import test from "node:test";
import assert from "node:assert/strict";
import {
  buildCurlCommand,
  deriveSimulateTargetFromLiveEntry,
  formatRemainingSec,
  matchesLiveFilter,
  mergeLiveRequestsBuffer,
  parseDiagnosticsTabParam,
  parseHeaderLines,
  parseSseChunkLines,
  statusMatchesExpr,
  type LiveRequestEntry,
} from "./diagnostics.ts";

function makeEntry(overrides: Partial<LiveRequestEntry> = {}): LiveRequestEntry {
  return {
    id: 1,
    timestamp: 1_700_000_000_000,
    server: "https-web",
    scheme: "https",
    host: "api.example.com:8443",
    method: "GET",
    uri: "/v1/items?page=2",
    path: "/v1/items",
    location: "api",
    upstream: "backend",
    upstream_addr: "127.0.0.1:8080",
    status: 200,
    latency_ms: 12,
    req_bytes: 120,
    resp_bytes: 512,
    client_ip: "10.0.0.1",
    proto: "HTTP/2.0",
    ...overrides,
  };
}

test("parseHeaderLines and parseDiagnosticsTabParam", () => {
  assert.deepEqual(
    parseHeaderLines("x-canary: yes\n\nbadline\n:no-key\nauthorization: Bearer a:b"),
    {
      "x-canary": "yes",
      authorization: "Bearer a:b",
    },
  );
  assert.equal(parseDiagnosticsTabParam("live-requests"), "live-requests");
  assert.equal(parseDiagnosticsTabParam("events"), "events");
  assert.equal(parseDiagnosticsTabParam("bans"), "bans");
  assert.equal(parseDiagnosticsTabParam("unknown"), "route-match");
  assert.equal(parseDiagnosticsTabParam(null), "route-match");
});

test("formatRemainingSec formats seconds, minutes, hours, and days", () => {
  assert.equal(formatRemainingSec(100, 120), "0s");
  assert.equal(formatRemainingSec(145, 100), "45s");
  assert.equal(formatRemainingSec(225, 100), "2m 5s");
  assert.equal(formatRemainingSec(7300, 100), "2h 0m");
  assert.equal(formatRemainingSec(176500, 100), "2d 1h");
});

test("statusMatchesExpr and matchesLiveFilter handle wildcards, ranges, and exact status", () => {
  assert.equal(statusMatchesExpr(204, "2xx"), true);
  assert.equal(statusMatchesExpr(404, "4xx"), true);
  assert.equal(statusMatchesExpr(503, "5xx"), true);
  assert.equal(statusMatchesExpr(429, "400-499"), true);
  assert.equal(statusMatchesExpr(399, "400-499"), false);
  assert.equal(statusMatchesExpr(400, "500-400"), false);
  assert.equal(statusMatchesExpr(404, "404"), true);
  assert.equal(statusMatchesExpr(404, "400-abc"), false);

  const entry = makeEntry({ status: 404 });
  assert.equal(
    matchesLiveFilter(entry, {
      host: "api.example.com",
      status: "4xx",
      pathPrefix: "/v1",
      location: "api",
      method: "get",
    }),
    true,
  );
  assert.equal(
    matchesLiveFilter(entry, {
      host: "api.example.com:443",
      status: "",
      pathPrefix: "",
      location: "",
      method: "ALL",
    }),
    false,
  );
});

test("buildCurlCommand escapes single quotes and infers scheme from tls_version", () => {
  const entry = makeEntry({
    scheme: "",
    tls_version: "TLSv1.3",
    host: "app.local",
    method: "POST",
    uri: "/search?q=a'b",
  });
  assert.equal(
    buildCurlCommand(entry),
    "curl -i -X POST 'https://app.local/search?q=a'\\''b'",
  );
});

test("deriveSimulateTargetFromLiveEntry, mergeLiveRequestsBuffer, and parseSseChunkLines", () => {
  const target = deriveSimulateTargetFromLiveEntry(
    makeEntry({ server: "unknown", uri: "/items?a=1&b=2" }),
    ["main"],
    "main",
  );
  assert.deepEqual(target, {
    server: "main",
    method: "GET",
    host: "api.example.com:8443",
    path: "/items",
    query: "a=1&b=2",
  });

  const merged = mergeLiveRequestsBuffer(
    [makeEntry({ id: 2, status: 500 }), makeEntry({ id: 1 })],
    [makeEntry({ id: 3 }), makeEntry({ id: 2, status: 200 })],
    2,
  );
  assert.deepEqual(
    merged.map((e) => [e.id, e.status]),
    [
      [3, 200],
      [2, 200],
    ],
  );

  const step1 = parseSseChunkLines(
    ': heartbeat\r\ndata: {"id":10,"status":200}\r\n\r\ndata: {"id":11',
    { buffer: "", dataLines: [] },
  );
  assert.equal(step1.entries.length, 1);
  assert.equal(step1.entries[0].id, 10);

  const step2 = parseSseChunkLines(',"status":201}\r\n', step1.state, true);
  assert.equal(step2.entries.length, 1);
  assert.equal(step2.entries[0].id, 11);
});
