import type {
  EntityTraffic,
  StreamTrafficSummary,
  TrafficWindow,
  UpstreamTraffic,
} from "../states/traffic.ts";

export type BreakdownTab = "hosts" | "locations" | "upstreams" | "streams";

export interface EntityBreakdownRow {
  name: string;
  requests: number;
  rps: number;
  s4xx: number;
  s5xx: number;
  rx: number;
  tx: number;
  totalBytes: number;
  timed: number;
  avg: number;
  trend: number[];
}

export interface UpstreamBreakdownRow {
  name: string;
  requests: number;
  rps: number;
  errors: number;
  rx: number;
  tx: number;
  totalBytes: number;
  timed: number;
  avg: number;
  max: number;
  tokens: number;
  trend: number[];
}

export interface StreamBreakdownRow extends StreamTrafficSummary {
  name: string;
}

/** Formats a byte count into `0 B` or 1-decimal binary units (`KiB`..`TiB`). */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(1)} ${units[idx]}`;
}

export function sum(values?: number[]): number {
  return values ? values.reduce((acc, item) => acc + item, 0) : 0;
}

export function weightedAvg(averages?: number[], counts?: number[]): number {
  if (!averages || !counts) {
    return 0;
  }
  const total = sum(counts);
  if (total === 0) {
    return 0;
  }
  return sum(averages.map((value, idx) => value * (counts[idx] ?? 0))) / total;
}

export function formatRate(value: number): string {
  return value === 0
    ? "0"
    : value < 10
      ? value.toFixed(1)
      : Math.round(value).toLocaleString();
}

export function formatMs(value: number): string {
  return value >= 1000
    ? `${(value / 1000).toFixed(1)} s`
    : `${Math.round(value)} ms`;
}

export function formatShare(part: number, whole: number): string {
  return whole === 0 ? "—" : `${((part / whole) * 100).toFixed(part ? 1 : 0)}%`;
}

export function formatBytesPerSec(value: number): string {
  return `${formatBytes(value)}/s`;
}

export function formatTokenRate(value: number): string {
  return value === 0
    ? "0"
    : value < 10
      ? value.toFixed(1)
      : Math.round(value).toLocaleString();
}

export function parseStatsWindowParam(raw: string | null): TrafficWindow {
  if (raw === "1h" || raw === "24h" || raw === "7d") {
    return raw;
  }
  return "15m";
}

export function parseStatsTabParam(raw: string | null): BreakdownTab {
  if (
    raw === "locations" ||
    raw === "upstreams" ||
    raw === "streams" ||
    raw === "hosts"
  ) {
    return raw;
  }
  return "hosts";
}

/**
 * Omit the trailing in-progress 10s bucket on 15m so rates do not dip
 * artificially at the right edge; longer windows retain all buckets.
 */
export function sliceTrafficSeriesForWindow<T>(
  values: T[] | undefined,
  timesLength: number,
  activeWindow: TrafficWindow,
): T[] {
  const chartEnd =
    activeWindow === "15m" && timesLength > 2 ? timesLength - 1 : timesLength;
  return (values ?? []).slice(0, chartEnd);
}

export function deriveEntityBreakdownRows(
  entities: Record<string, EntityTraffic> | undefined,
  totalSpanSeconds: number,
): EntityBreakdownRow[] {
  return Object.entries(entities || {})
    .map(([name, item]) => {
      const requests = sum(item.requests);
      const s4xx = sum(item.status_4xx);
      const s5xx = sum(item.status_5xx);
      const rx = sum(item.rx_bytes);
      const tx = sum(item.tx_bytes);
      const timed = sum(item.latency_count);
      const avg = weightedAvg(item.latency_avg, item.latency_count);
      return {
        name,
        requests,
        rps: requests / totalSpanSeconds,
        s4xx,
        s5xx,
        rx,
        tx,
        totalBytes: rx + tx,
        timed,
        avg,
        trend: item.requests,
      };
    })
    .sort((a, b) => b.requests - a.requests || a.name.localeCompare(b.name));
}

export function deriveUpstreamBreakdownRows(
  upstreams: Record<string, UpstreamTraffic> | undefined,
  totalSpanSeconds: number,
): UpstreamBreakdownRow[] {
  return Object.entries(upstreams || {})
    .map(([name, item]) => {
      const requests = sum(item.requests);
      const errors = sum(item.errors);
      const rx = sum(item.rx_bytes);
      const tx = sum(item.tx_bytes);
      const timed = sum(item.latency_count);
      const avg = weightedAvg(item.latency_avg, item.latency_count);
      const max = Math.max(0, ...(item.latency_max ?? [0]));
      const tokens =
        sum(item.llm_prompt_tokens) + sum(item.llm_completion_tokens);
      return {
        name,
        requests,
        rps: requests / totalSpanSeconds,
        errors,
        rx,
        tx,
        totalBytes: rx + tx,
        timed,
        avg,
        max,
        tokens,
        trend: item.requests,
      };
    })
    .sort((a, b) => b.requests - a.requests || a.name.localeCompare(b.name));
}

export function deriveStreamBreakdownRows(
  streams: Record<string, StreamTrafficSummary> | undefined,
): StreamBreakdownRow[] {
  return Object.entries(streams || {})
    .map(([name, item]) => ({
      name,
      ...item,
    }))
    .sort(
      (a, b) =>
        b.active_connections - a.active_connections ||
        b.connections_total - a.connections_total ||
        a.name.localeCompare(b.name),
    );
}

export function isSpecialHostOrLocation(name: string): boolean {
  return name === "(unmatched)" || name === "(other)";
}

export function isBannableTopKey(key: string): boolean {
  return Boolean(key) && key !== "-" && key !== "(unknown)";
}
