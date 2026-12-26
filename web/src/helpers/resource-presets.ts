import type { Basic } from "@/states/config";

export type ResourcePresetId = "low_memory" | "balanced" | "default";

export const RESOURCE_TUNING_KEYS = [
  "threads",
  "work_stealing",
  "max_blocking_threads",
  "upstream_keepalive_pool_size",
  "log_buffered_size",
  "log_compress_algorithm",
  "log_compress_days_ago",
  "grace_period",
  "graceful_shutdown_timeout",
] as const;

export type ResourceTuningKey = (typeof RESOURCE_TUNING_KEYS)[number];
export type ResourceTuningScalar = string | number | boolean;
export type ResourceTuningValues = Pick<Basic, ResourceTuningKey>;

/**
 * Only `log_compress_*` fields are copied by `copy_hot_reload_basic` in
 * `src/process/auto_restart.rs`; the remaining runtime/thread/buffer/grace
 * fields appear in `left_for_restart` and require a process restart.
 */
const HOT_RELOAD_TUNING_KEYS = new Set<ResourceTuningKey>([
  "log_compress_algorithm",
  "log_compress_days_ago",
]);

const MEMORY_UNIT_BYTES: Record<string, number> = {
  b: 1,
  kb: 1_000,
  kib: 1024,
  mb: 1_000_000,
  mib: 1024 ** 2,
  gb: 1_000_000_000,
  gib: 1024 ** 3,
  tb: 1_000_000_000_000,
  tib: 1024 ** 4,
};

export function clampBalancedThreads(cpus: number): number {
  if (!Number.isFinite(cpus) || cpus <= 0) {
    return 2;
  }
  return Math.min(4, Math.max(2, Math.trunc(cpus)));
}

function parseByteSizeBytes(value: string): number | null {
  if (typeof value !== "string") {
    return null;
  }
  const match = value
    .trim()
    .match(/^([\d,]+(?:\.\d+)?)\s*(tib|tb|gib|gb|mib|mb|kib|kb|b)$/i);
  if (!match) {
    return null;
  }
  const numeric = Number(match[1].replace(/,/g, ""));
  if (!Number.isFinite(numeric) || numeric < 0) {
    return null;
  }
  const unitFactor = MEMORY_UNIT_BYTES[match[2].toLowerCase()];
  if (!unitFactor) {
    return null;
  }
  return numeric * unitFactor;
}

export function parseMemoryMiB(totalMemory: string): number | null {
  const bytes = parseByteSizeBytes(totalMemory);
  return bytes === null ? null : bytes / (1024 * 1024);
}

export function isLowMemoryHost(totalMemory: string, cpus: number): boolean {
  const memMiB = parseMemoryMiB(totalMemory);
  return (
    (memMiB !== null && memMiB <= 1536) ||
    (Number.isFinite(cpus) && cpus > 0 && cpus <= 1)
  );
}

export function getResourcePresetValues(
  presetId: ResourcePresetId,
  cpus: number,
): Partial<ResourceTuningValues> {
  switch (presetId) {
    case "low_memory":
      return {
        threads: 1,
        work_stealing: false,
        max_blocking_threads: 16,
        upstream_keepalive_pool_size: 32,
        log_buffered_size: "32 KB",
        log_compress_algorithm: "zstd",
        log_compress_days_ago: 1,
        grace_period: "30s",
        graceful_shutdown_timeout: "10s",
      };
    case "balanced":
      return {
        threads: clampBalancedThreads(cpus),
        work_stealing: true,
        max_blocking_threads: 64,
        upstream_keepalive_pool_size: 128,
        log_buffered_size: "64 KB",
        log_compress_algorithm: "zstd",
        log_compress_days_ago: 3,
        grace_period: "1m",
        graceful_shutdown_timeout: "30s",
      };
    case "default":
      return {};
  }
}

export interface ResourcePresetDiffItem {
  field: ResourceTuningKey;
  currentValue: ResourceTuningScalar | null;
  targetValue: ResourceTuningScalar | null;
  restartRequired: boolean;
}

function normalizeFieldValue(val: unknown): ResourceTuningScalar | null {
  if (val === undefined || val === null || val === "") {
    return null;
  }
  return val as ResourceTuningScalar;
}

function normalizeByteSizeForCompare(value: string): string {
  const bytes = parseByteSizeBytes(value);
  if (bytes !== null) {
    return String(bytes);
  }
  return value.replace(/\s+/g, "").toLowerCase();
}

function areTuningValuesEqual(
  field: ResourceTuningKey,
  currentValue: ResourceTuningScalar | null,
  targetValue: ResourceTuningScalar | null,
): boolean {
  if (currentValue === targetValue) {
    return true;
  }
  if (
    field === "log_buffered_size" &&
    typeof currentValue === "string" &&
    typeof targetValue === "string"
  ) {
    return (
      normalizeByteSizeForCompare(currentValue) ===
      normalizeByteSizeForCompare(targetValue)
    );
  }
  return false;
}

export function diffResourcePreset(
  currentBasic: Basic | undefined | null,
  presetId: ResourcePresetId,
  cpus: number,
): ResourcePresetDiffItem[] {
  const targetValues = getResourcePresetValues(presetId, cpus);
  const diffs: ResourcePresetDiffItem[] = [];

  for (const field of RESOURCE_TUNING_KEYS) {
    const currentValue = normalizeFieldValue(currentBasic?.[field]);
    const targetValue = normalizeFieldValue(targetValues[field]);
    if (!areTuningValuesEqual(field, currentValue, targetValue)) {
      diffs.push({
        field,
        currentValue,
        targetValue,
        restartRequired: !HOT_RELOAD_TUNING_KEYS.has(field),
      });
    }
  }
  return diffs;
}

export function buildBasicWithResourcePreset(
  currentBasic: Basic | undefined | null,
  presetId: ResourcePresetId,
  cpus: number,
): Record<string, unknown> {
  const nextBasic: Record<string, unknown> = { ...(currentBasic || {}) };
  const targetValues = getResourcePresetValues(presetId, cpus);
  for (const field of RESOURCE_TUNING_KEYS) {
    const val = targetValues[field];
    if (val !== undefined) {
      nextBasic[field] = val;
    } else {
      delete nextBasic[field];
    }
  }
  return nextBasic;
}
