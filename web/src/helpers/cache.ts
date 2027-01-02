import { parseHeaderLines } from "./diagnostics.ts";

export type LookupMode = "url" | "key";
export type PurgeMode =
  | "url"
  | "prefix"
  | "tag"
  | "namespace"
  | "key"
  | "clear_all";

export interface CacheStorageRuntimeInfo {
  kind: "memory" | "file";
  mode?: string;
  current_size_bytes?: number;
  max_size_bytes: number;
  max_object_bytes?: number;
  hot_cache_max_bytes?: number;
  inactive_secs?: number;
  reading?: number;
  reading_max?: number;
  writing?: number;
  writing_max?: number;
  evictions?: number;
  size_scan_pending: boolean;
  evicting: boolean;
}

export interface CachePhaseCounts {
  hits: number;
  misses: number;
  stales: number;
  revalidated: number;
  expired: number;
  bypasses: number;
}

export interface CacheBackendStatusItem {
  id: string;
  directory?: string;
  runtime: CacheStorageRuntimeInfo;
  meta_index_entries: number;
  phases: CachePhaseCounts;
  hit_rate_percent?: number;
  plugins: string[];
  locations: string[];
}

export interface CachePluginSummary {
  name: string;
  backend_id: string;
  directory?: string;
  namespace?: string;
  max_ttl?: string;
  default_ttl?: string;
  slice_size?: string;
  cluster_purge: boolean;
  headers: string[];
  ignore_query: string[];
  query_allow: string[];
  locations: string[];
}

export interface CacheStatusResponse {
  control_panel: boolean;
  cluster_purge_enabled: boolean;
  backends: CacheBackendStatusItem[];
  plugins: CachePluginSummary[];
}

export interface CacheLookupEntryItem {
  backend_id: string;
  key: string;
  primary?: string;
  namespace: string;
  storage_tier: "memory" | "disk";
  status: number;
  headers: [string, string][];
  tags: string[];
  body_size: number;
  created_at: number;
  updated_at: number;
  fresh_until: number;
  stale_while_revalidate_secs: number;
  stale_if_error_secs: number;
  freshness: "fresh" | "stale" | "expired";
  has_variance: boolean;
}

export interface InspectedSliceGroup {
  slice_size: number;
  cached_indices: number[];
}

export interface CacheLookupSliceInfo {
  backend_id: string;
  manifest_key: string;
  groups: InspectedSliceGroup[];
}

export interface CacheLookupResponse {
  backend_initialized: boolean;
  computed_primary?: string;
  computed_key?: string;
  namespace: string;
  entries: CacheLookupEntryItem[];
  slices: CacheLookupSliceInfo[];
}

export interface CachePurgeResponse {
  removed: number;
  broadcast: boolean;
}

export const MANUAL_SENTINEL = "__manual__";
export const ALL_BACKENDS_SENTINEL = "__all__";

export function formatDurationSeconds(secs: number): string {
  const abs = Math.max(0, Math.round(secs));
  if (abs < 60) {
    return `${abs}s`;
  }
  const mins = Math.floor(abs / 60);
  const remSecs = abs % 60;
  if (mins < 60) {
    return remSecs > 0 ? `${mins}m ${remSecs}s` : `${mins}m`;
  }
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hours < 24) {
    return remMins > 0 ? `${hours}h ${remMins}m` : `${hours}h`;
  }
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  return remHours > 0 ? `${days}d ${remHours}h` : `${days}d`;
}

export function formatCompactIndices(indices: number[]): string {
  if (indices.length === 0) {
    return "—";
  }
  const sorted = [...indices].sort((a, b) => a - b);
  const ranges: string[] = [];
  let start = sorted[0];
  let prev = sorted[0];
  for (let i = 1; i < sorted.length; i += 1) {
    if (sorted[i] === prev + 1) {
      prev = sorted[i];
    } else {
      ranges.push(start === prev ? `${start}` : `${start}-${prev}`);
      start = sorted[i];
      prev = sorted[i];
    }
  }
  ranges.push(start === prev ? `${start}` : `${start}-${prev}`);
  if (ranges.length > 12) {
    return `${ranges.slice(0, 12).join(", ")}, … (+${ranges.length - 12})`;
  }
  return ranges.join(", ");
}

export function deriveCacheBackendOptions(
  status?: Pick<CacheStatusResponse, "backends" | "plugins"> | null,
): Array<{ id: string; label: string }> {
  const map = new Map<string, string>();
  (status?.backends || []).forEach((b) => {
    map.set(b.id, b.directory || "memory://");
  });
  (status?.plugins || []).forEach((p) => {
    if (!map.has(p.backend_id)) {
      map.set(p.backend_id, p.directory || "memory://");
    }
  });
  return Array.from(map.entries()).map(([id, label]) => ({ id, label }));
}

export function buildCacheLookupPayload(input: {
  plugin: string;
  backend: string;
  namespace: string;
  method: "GET" | "HEAD";
  lookupMode: LookupMode;
  url: string;
  key: string;
  headersText: string;
}): Record<string, unknown> {
  const parsedHeaders = parseHeaderLines(input.headersText);
  const payload: Record<string, unknown> = {
    plugin: input.plugin === MANUAL_SENTINEL ? undefined : input.plugin,
    directory:
      input.backend === ALL_BACKENDS_SENTINEL ? undefined : input.backend,
    namespace: input.namespace.trim() || undefined,
    method: input.method,
    headers: Object.keys(parsedHeaders).length > 0 ? parsedHeaders : undefined,
  };
  if (input.lookupMode === "url") {
    payload.url = input.url.trim();
  } else {
    payload.key = input.key.trim();
  }
  return payload;
}

export function buildCachePurgePayload(input: {
  purgeMode: PurgeMode;
  plugin: string;
  backend: string;
  url: string;
  tag: string;
  namespace: string;
  key: string;
}): Record<string, unknown> {
  const base: Record<string, unknown> = {
    plugin: input.plugin === MANUAL_SENTINEL ? undefined : input.plugin,
    directory:
      input.backend === ALL_BACKENDS_SENTINEL ? undefined : input.backend,
  };
  switch (input.purgeMode) {
    case "url":
    case "prefix":
      base.url = input.url.trim();
      if (input.namespace.trim()) {
        base.namespace = input.namespace.trim();
      }
      break;
    case "tag":
      base.tag = input.tag.trim();
      if (input.namespace.trim()) {
        base.namespace = input.namespace.trim();
      }
      break;
    case "namespace":
      base.namespace = input.namespace.trim();
      break;
    case "key":
      base.key = input.key.trim();
      if (input.namespace.trim()) {
        base.namespace = input.namespace.trim();
      }
      break;
    case "clear_all":
      base.clear_all = true;
      break;
  }
  return base;
}

export function canSubmitCachePurge(input: {
  canPurgeInCurrentMode: boolean;
  purging: boolean;
  purgeMode: PurgeMode;
  url: string;
  tag: string;
  namespace: string;
  key: string;
  isMemoryTargetOnly: boolean;
}): boolean {
  if (!input.canPurgeInCurrentMode || input.purging) {
    return false;
  }
  switch (input.purgeMode) {
    case "url":
    case "prefix":
      return input.url.trim().length > 0;
    case "tag":
      return input.tag.trim().length > 0;
    case "namespace":
      return input.namespace.trim().length > 0 && !input.isMemoryTargetOnly;
    case "key":
      return input.key.trim().length > 0;
    case "clear_all":
      return true;
  }
}
