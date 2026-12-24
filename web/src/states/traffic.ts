import request from "@/helpers/request";
import { create } from "zustand";

export type TrafficWindow = "15m" | "1h" | "24h" | "7d";

export interface TopTrafficItem {
  key: string;
  requests: number;
  errors: number;
  bytes: number;
}

export interface StreamTrafficSummary {
  active_connections: number;
  connections_total: number;
  tx_bytes: number;
  rx_bytes: number;
}

export interface EntityTraffic {
  requests: number[];
  status_4xx: number[];
  status_5xx: number[];
  rx_bytes: number[];
  tx_bytes: number[];
  latency_count: number[];
  latency_avg: number[];
  latency_max: number[];
}

export interface UpstreamTraffic {
  requests: number[];
  errors: number[];
  rx_bytes?: number[];
  tx_bytes?: number[];
  /** The requests that got a response header: what the wait is of. */
  latency_count: number[];
  latency_avg: number[];
  latency_max: number[];
  /** Prompt/input LLM tokens routed to this upstream per bucket. */
  llm_prompt_tokens?: number[];
  /** Completion/output LLM tokens routed to this upstream per bucket. */
  llm_completion_tokens?: number[];
}

/** What `/api/traffic` answers: one value per bucket, the oldest first. */
export interface TrafficSnapshot {
  enabled?: boolean;
  window?: TrafficWindow | string;
  control_panel?: boolean;
  persistence_enabled?: boolean;
  persisted_path?: string | null;
  memory_bytes?: number;
  interval: number;
  time: number[];
  requests: number[];
  status_2xx: number[];
  status_3xx: number[];
  status_4xx: number[];
  status_5xx: number[];
  rx_bytes?: number[];
  tx_bytes?: number[];
  /** The requests the latency is of: not the upgraded connections. */
  latency_count: number[];
  latency_avg: number[];
  latency_p95: number[];
  latency_max: number[];
  /** Prompt/input LLM tokens across all upstreams per bucket. */
  llm_prompt_tokens?: number[];
  /** Completion/output LLM tokens across all upstreams per bucket. */
  llm_completion_tokens?: number[];
  hosts?: Record<string, EntityTraffic>;
  locations?: Record<string, EntityTraffic>;
  upstreams: Record<string, UpstreamTraffic>;
  streams?: Record<string, StreamTrafficSummary>;
  cache_memory_evictions?: number;
  top_client_ips?: TopTrafficItem[];
  top_paths?: TopTrafficItem[];
  top_ua_categories?: TopTrafficItem[];
  top_referers?: TopTrafficItem[]; // spellchecker:disable-line
  top_countries?: TopTrafficItem[];
  bot_requests?: number;
  bot_ratio?: number;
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

export async function fetchTrafficWindow(
  window: TrafficWindow,
): Promise<TrafficSnapshot> {
  const { data } = await request.get<TrafficSnapshot>(
    `/traffic?window=${encodeURIComponent(window)}`,
  );
  return data;
}

export async function clearTrafficStats(): Promise<{
  cleared: boolean;
  memory_bytes: number;
}> {
  const { data } = await request.post<{
    cleared: boolean;
    memory_bytes: number;
  }>("/traffic/clear");
  return data;
}

interface TrafficState {
  data: TrafficSnapshot | null;
  initialized: boolean;
  fetch: () => Promise<TrafficSnapshot | null>;
}

export const useTrafficState = create<TrafficState>()((set) => ({
  data: null,
  initialized: false,
  fetch: async () => {
    const { data } = await request.get<TrafficSnapshot>("/traffic");
    set({
      data,
      initialized: true,
    });
    return data ?? null;
  },
}));

export default useTrafficState;
