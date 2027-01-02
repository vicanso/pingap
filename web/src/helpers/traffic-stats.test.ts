import test from "node:test";
import assert from "node:assert/strict";
import {
  deriveEntityBreakdownRows,
  deriveStreamBreakdownRows,
  deriveUpstreamBreakdownRows,
  formatBytes,
  formatBytesPerSec,
  formatMs,
  formatRate,
  formatShare,
  formatTokenRate,
  isBannableTopKey,
  isSpecialHostOrLocation,
  parseStatsTabParam,
  parseStatsWindowParam,
  sliceTrafficSeriesForWindow,
  sum,
  weightedAvg,
} from "./traffic-stats.ts";

test("formatting helpers and math aggregations behave accurately", () => {
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(500), "500 B");
  assert.equal(formatBytes(1536), "1.5 KiB");
  assert.equal(formatBytesPerSec(2048), "2.0 KiB/s");

  assert.equal(sum([1, 2, 3]), 6);
  assert.equal(sum(undefined), 0);
  assert.equal(weightedAvg([10, 20], [1, 3]), 17.5);
  assert.equal(weightedAvg([10], [0]), 0);

  assert.equal(formatRate(0), "0");
  assert.equal(formatRate(3.45), "3.5");
  assert.equal(formatRate(42.3), "42");
  assert.equal(formatTokenRate(0), "0");
  assert.equal(formatTokenRate(5.26), "5.3");

  assert.equal(formatMs(450), "450 ms");
  assert.equal(formatMs(1250), "1.3 s");

  assert.equal(formatShare(1, 0), "—");
  assert.equal(formatShare(0, 100), "0%");
  assert.equal(formatShare(1, 8), "12.5%");
});

test("window/tab param parsing and series slicing", () => {
  assert.equal(parseStatsWindowParam("24h"), "24h");
  assert.equal(parseStatsWindowParam("invalid"), "15m");
  assert.equal(parseStatsTabParam("upstreams"), "upstreams");
  assert.equal(parseStatsTabParam("bad"), "hosts");

  assert.deepEqual(sliceTrafficSeriesForWindow([1, 2, 3, 4], 4, "15m"), [1, 2, 3]);
  assert.deepEqual(sliceTrafficSeriesForWindow([1, 2], 2, "15m"), [1, 2]);
  assert.deepEqual(sliceTrafficSeriesForWindow([1, 2, 3, 4], 4, "1h"), [1, 2, 3, 4]);
});

test("breakdown derivation and special/bannable key checks", () => {
  const entities = deriveEntityBreakdownRows(
    {
      "b.com": {
        requests: [5, 5],
        status_4xx: [1, 0],
        status_5xx: [0, 1],
        rx_bytes: [100, 100],
        tx_bytes: [200, 200],
        latency_count: [5, 5],
        latency_avg: [10, 30],
        latency_max: [50, 60],
      },
      "a.com": {
        requests: [20, 0],
        status_4xx: [0, 0],
        status_5xx: [0, 0],
        rx_bytes: [10, 0],
        tx_bytes: [20, 0],
        latency_count: [20, 0],
        latency_avg: [5, 0],
        latency_max: [12, 0],
      },
    },
    20,
  );
  assert.deepEqual(
    entities.map((e) => [e.name, e.requests, e.rps, e.totalBytes, e.avg]),
    [
      ["a.com", 20, 1, 30, 5],
      ["b.com", 10, 0.5, 600, 20],
    ],
  );

  const upstreams = deriveUpstreamBreakdownRows(
    {
      api: {
        requests: [4],
        errors: [1],
        rx_bytes: [10],
        tx_bytes: [20],
        latency_count: [4],
        latency_avg: [12],
        latency_max: [40],
        llm_prompt_tokens: [100],
        llm_completion_tokens: [50],
      },
    },
    10,
  );
  assert.equal(upstreams[0].tokens, 150);
  assert.equal(upstreams[0].max, 40);

  const streams = deriveStreamBreakdownRows({
    s2: { active_connections: 2, connections_total: 10, rx_bytes: 1, tx_bytes: 2 },
    s1: { active_connections: 5, connections_total: 8, rx_bytes: 1, tx_bytes: 2 },
  });
  assert.deepEqual(
    streams.map((s) => s.name),
    ["s1", "s2"],
  );

  assert.equal(isSpecialHostOrLocation("(unmatched)"), true);
  assert.equal(isSpecialHostOrLocation("(other)"), true);
  assert.equal(isSpecialHostOrLocation("app.example.com"), false);

  assert.equal(isBannableTopKey("203.0.113.5"), true);
  assert.equal(isBannableTopKey("-"), false);
  assert.equal(isBannableTopKey("(unknown)"), false);
  assert.equal(isBannableTopKey(""), false);
});
