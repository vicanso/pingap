import test from "node:test";
import assert from "node:assert/strict";
import {
  ALL_BACKENDS_SENTINEL,
  MANUAL_SENTINEL,
  buildCacheLookupPayload,
  buildCachePurgePayload,
  canSubmitCachePurge,
  deriveCacheBackendOptions,
  formatCompactIndices,
  formatDurationSeconds,
} from "./cache.ts";

test("formatDurationSeconds covers seconds, minutes, hours, and days", () => {
  assert.equal(formatDurationSeconds(-5), "0s");
  assert.equal(formatDurationSeconds(42), "42s");
  assert.equal(formatDurationSeconds(120), "2m");
  assert.equal(formatDurationSeconds(125), "2m 5s");
  assert.equal(formatDurationSeconds(3600), "1h");
  assert.equal(formatDurationSeconds(3720), "1h 2m");
  assert.equal(formatDurationSeconds(86400), "1d");
  assert.equal(formatDurationSeconds(90000), "1d 1h");
});

test("formatCompactIndices compresses contiguous ranges and truncates beyond 12 ranges", () => {
  assert.equal(formatCompactIndices([]), "—");
  assert.equal(formatCompactIndices([3, 1, 2, 5, 7, 8, 9]), "1-3, 5, 7-9");

  const manyDisjoint = Array.from({ length: 15 }, (_, idx) => idx * 2);
  assert.equal(
    formatCompactIndices(manyDisjoint),
    "0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, … (+3)",
  );
});

test("deriveCacheBackendOptions deduplicates backends and falls back to plugin directory", () => {
  const opts = deriveCacheBackendOptions({
    backends: [
      {
        id: "mem",
        runtime: { kind: "memory", max_size_bytes: 1024, size_scan_pending: false, evicting: false },
        meta_index_entries: 0,
        phases: { hits: 0, misses: 0, stales: 0, revalidated: 0, expired: 0, bypasses: 0 },
        plugins: ["p1"],
        locations: [],
      },
    ],
    plugins: [
      {
        name: "p1",
        backend_id: "mem",
        cluster_purge: false,
        headers: [],
        ignore_query: [],
        query_allow: [],
        locations: [],
      },
      {
        name: "p2",
        backend_id: "/var/cache/pingap",
        directory: "/var/cache/pingap",
        cluster_purge: true,
        headers: [],
        ignore_query: [],
        query_allow: [],
        locations: [],
      },
    ],
  });
  assert.deepEqual(opts, [
    { id: "mem", label: "memory://" },
    { id: "/var/cache/pingap", label: "/var/cache/pingap" },
  ]);
});

test("buildCacheLookupPayload, buildCachePurgePayload, and canSubmitCachePurge handle all 6 purge modes", () => {
  assert.deepEqual(
    buildCacheLookupPayload({
      plugin: MANUAL_SENTINEL,
      backend: ALL_BACKENDS_SENTINEL,
      namespace: " ns ",
      method: "GET",
      lookupMode: "url",
      url: " https://example.com/a ",
      key: "",
      headersText: "accept-encoding: br",
    }),
    {
      plugin: undefined,
      directory: undefined,
      namespace: "ns",
      method: "GET",
      headers: { "accept-encoding": "br" },
      url: "https://example.com/a",
    },
  );

  assert.deepEqual(
    buildCacheLookupPayload({
      plugin: "cache-p",
      backend: "disk1",
      namespace: "",
      method: "HEAD",
      lookupMode: "key",
      url: "",
      key: " raw-key ",
      headersText: "",
    }),
    {
      plugin: "cache-p",
      directory: "disk1",
      namespace: undefined,
      method: "HEAD",
      headers: undefined,
      key: "raw-key",
    },
  );

  const modes = [
    { purgeMode: "url" as const, expected: { url: "https://a/b", namespace: "ns" } },
    { purgeMode: "prefix" as const, expected: { url: "https://a/", namespace: "ns" } },
    { purgeMode: "tag" as const, expected: { tag: "t1", namespace: "ns" } },
    { purgeMode: "namespace" as const, expected: { namespace: "ns" } },
    { purgeMode: "key" as const, expected: { key: "k1", namespace: "ns" } },
    { purgeMode: "clear_all" as const, expected: { clear_all: true } },
  ];
  for (const item of modes) {
    assert.deepEqual(
      buildCachePurgePayload({
        purgeMode: item.purgeMode,
        plugin: "cache-p",
        backend: "disk1",
        url: item.purgeMode === "prefix" ? " https://a/ " : " https://a/b ",
        tag: " t1 ",
        namespace: " ns ",
        key: " k1 ",
      }),
      {
        plugin: "cache-p",
        directory: "disk1",
        ...item.expected,
      },
    );
  }

  assert.equal(
    canSubmitCachePurge({
      canPurgeInCurrentMode: true,
      purging: false,
      purgeMode: "namespace",
      url: "",
      tag: "",
      namespace: "ns",
      key: "",
      isMemoryTargetOnly: true,
    }),
    false,
  );
  assert.equal(
    canSubmitCachePurge({
      canPurgeInCurrentMode: true,
      purging: false,
      purgeMode: "clear_all",
      url: "",
      tag: "",
      namespace: "",
      key: "",
      isMemoryTargetOnly: true,
    }),
    true,
  );
});
