import test from "node:test";
import assert from "node:assert/strict";
import type { Basic } from "../states/config.ts";
import {
  buildBasicWithResourcePreset,
  clampBalancedThreads,
  diffResourcePreset,
  getResourcePresetValues,
  isLowMemoryHost,
  parseMemoryMiB,
  RESOURCE_TUNING_KEYS,
} from "./resource-presets.ts";

test("parseMemoryMiB handles B, KB/KiB, MB/MiB, GB/GiB, TB/TiB, spaces, commas, and invalid inputs", () => {
  assert.equal(parseMemoryMiB("1024 MiB"), 1024);
  assert.equal(parseMemoryMiB("1,024MiB"), 1024);
  assert.equal(parseMemoryMiB("1.5 GiB"), 1536);
  assert.equal(parseMemoryMiB("512 KiB"), 0.5);
  assert.equal(parseMemoryMiB("1048576 B"), 1);
  assert.equal(parseMemoryMiB("1 TiB"), 1024 * 1024);
  assert.ok(Math.abs((parseMemoryMiB("1 GB") ?? 0) - 953.67431640625) < 1e-6);
  assert.ok(Math.abs((parseMemoryMiB("512 MB") ?? 0) - 488.28125) < 1e-6);
  assert.ok(Math.abs((parseMemoryMiB("2 TB") ?? 0) - 1_907_348.6328125) < 1e-4);

  assert.equal(parseMemoryMiB(""), null);
  assert.equal(parseMemoryMiB("   "), null);
  assert.equal(parseMemoryMiB("1024"), null);
  assert.equal(parseMemoryMiB("-512 MiB"), null);
  assert.equal(parseMemoryMiB("unknown"), null);
});

test("isLowMemoryHost checks <= 1536 MiB RAM or 1 CPU without false-triggering on unloaded state", () => {
  assert.equal(isLowMemoryHost("", 0), false);
  assert.equal(isLowMemoryHost("", 2), false);
  assert.equal(isLowMemoryHost("2.0 GB", 2), false);
  assert.equal(isLowMemoryHost("1.6 GiB", 4), false);

  assert.equal(isLowMemoryHost("1.0 GB", 2), true);
  assert.equal(isLowMemoryHost("1,536 MiB", 4), true);
  assert.equal(isLowMemoryHost("512 MB", 0), true);
  assert.equal(isLowMemoryHost("16.0 GB", 1), true);
  assert.equal(isLowMemoryHost("", 1), true);
});

test("clampBalancedThreads clamps CPU count between 2 and 4", () => {
  assert.equal(clampBalancedThreads(0), 2);
  assert.equal(clampBalancedThreads(1), 2);
  assert.equal(clampBalancedThreads(2), 2);
  assert.equal(clampBalancedThreads(3), 3);
  assert.equal(clampBalancedThreads(4), 4);
  assert.equal(clampBalancedThreads(16), 4);
});

test("diffResourcePreset reports exact field changes and hot-reload vs restart flags", () => {
  const emptyDiffs = diffResourcePreset({}, "low_memory", 1);
  assert.equal(emptyDiffs.length, RESOURCE_TUNING_KEYS.length);

  const hotReloadOnlyDiff = diffResourcePreset(
    {
      threads: 1,
      work_stealing: false,
      max_blocking_threads: 16,
      upstream_keepalive_pool_size: 32,
      log_buffered_size: "32KB",
      log_compress_algorithm: "gzip",
      log_compress_days_ago: 7,
      grace_period: "30s",
      graceful_shutdown_timeout: "10s",
    },
    "low_memory",
    1,
  );
  assert.deepEqual(hotReloadOnlyDiff, [
    {
      field: "log_compress_algorithm",
      currentValue: "gzip",
      targetValue: "zstd",
      restartRequired: false,
    },
    {
      field: "log_compress_days_ago",
      currentValue: 7,
      targetValue: 1,
      restartRequired: false,
    },
  ]);

  const restartDiff = diffResourcePreset(
    {
      ...getResourcePresetValues("low_memory", 1),
      threads: 4,
    },
    "low_memory",
    1,
  );
  assert.deepEqual(restartDiff, [
    {
      field: "threads",
      currentValue: 4,
      targetValue: 1,
      restartRequired: true,
    },
  ]);
});

test("diffResourcePreset matches canonical spaced and unspaced log_buffered_size forms", () => {
  const lowPreset = getResourcePresetValues("low_memory", 1);
  assert.equal(lowPreset.log_buffered_size, "32 KB");
  assert.deepEqual(diffResourcePreset(lowPreset, "low_memory", 1), []);
  assert.deepEqual(
    diffResourcePreset(
      { ...lowPreset, log_buffered_size: "32KB" },
      "low_memory",
      1,
    ),
    [],
  );
  assert.deepEqual(
    diffResourcePreset(
      { ...lowPreset, log_buffered_size: "32kb" },
      "low_memory",
      1,
    ),
    [],
  );

  const balancedPreset = getResourcePresetValues("balanced", 4);
  assert.equal(balancedPreset.log_buffered_size, "64 KB");
  assert.deepEqual(diffResourcePreset(balancedPreset, "balanced", 4), []);
  assert.deepEqual(
    diffResourcePreset(
      { ...balancedPreset, log_buffered_size: "64KB" },
      "balanced",
      4,
    ),
    [],
  );
  assert.deepEqual(
    diffResourcePreset(
      { ...balancedPreset, log_buffered_size: " 64kb " },
      "balanced",
      4,
    ),
    [],
  );

  const iecDiff = diffResourcePreset(
    { ...lowPreset, log_buffered_size: "32 KiB" },
    "low_memory",
    1,
  );
  assert.deepEqual(iecDiff, [
    {
      field: "log_buffered_size",
      currentValue: "32 KiB",
      targetValue: "32 KB",
      restartRequired: true,
    },
  ]);
});

test("buildBasicWithResourcePreset preserves unrelated basic fields and clears tuning keys on default", () => {
  const existing: Basic = {
    name: "edge-vps-01",
    labels: ["region=sg"],
    log_level: "info",
    webhook: "https://hooks.example.com/pingap",
    webhook_type: "slack",
    webhook_notifications: ["*"],
    auto_backup_interval: "24h",
    auto_backup_max_count: 7,
    auto_backup_passphrase: "crc32:deadbeef",
    threads: 4,
    work_stealing: true,
    log_buffered_size: "64KB",
  };

  const balanced = buildBasicWithResourcePreset(existing, "balanced", 8);
  assert.equal(balanced.name, "edge-vps-01");
  assert.deepEqual(balanced.labels, ["region=sg"]);
  assert.equal(balanced.log_level, "info");
  assert.equal(balanced.auto_backup_interval, "24h");
  assert.equal(balanced.auto_backup_passphrase, "crc32:deadbeef");
  assert.equal(balanced.threads, 4);
  assert.equal(balanced.max_blocking_threads, 64);
  assert.equal(balanced.log_buffered_size, "64 KB");

  const cleared = buildBasicWithResourcePreset(balanced as Basic, "default", 8);
  assert.equal(cleared.name, "edge-vps-01");
  assert.deepEqual(cleared.labels, ["region=sg"]);
  assert.equal(cleared.webhook, "https://hooks.example.com/pingap");
  assert.equal(cleared.auto_backup_passphrase, "crc32:deadbeef");
  for (const key of RESOURCE_TUNING_KEYS) {
    assert.equal(Object.hasOwn(cleared, key), false);
  }
});
