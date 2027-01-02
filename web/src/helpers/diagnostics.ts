export type DiagnosticsTab =
  | "route-match"
  | "live-requests"
  | "events"
  | "bans";

export type SampleRateOption = "100" | "50" | "10";

export type EventKindFilter =
  | "all"
  | "5xx"
  | "slow"
  | "stream_error"
  | "dry_run"
  | "reload_fail";

export interface MatchedRouteDetail {
  name: string;
  weight: number;
  upstream: string;
  fallback_upstream: string;
  plugins: string[];
  rewritten_uri?: string | null;
}

export interface RouteCandidateResult {
  name: string;
  weight: number;
  matched: boolean;
  host_path_matched: boolean;
  conditions_matched: boolean;
  reason: string;
  upstream: string;
  plugins: string[];
}

export interface RouteMatchResponse {
  server: string;
  normalized_path: string;
  matched: MatchedRouteDetail | null;
  candidates: RouteCandidateResult[];
}

export interface RecentEventItem {
  id: number;
  ts: number;
  kind: "5xx" | "slow" | "stream_error" | "dry_run" | "reload_fail";
  server?: string;
  location?: string;
  status?: number;
  method?: string;
  host?: string;
  uri?: string;
  client_ip?: string;
  category?: string;
  message: string;
}

export interface LiveRequestEntry {
  id: number;
  timestamp: number;
  server: string;
  scheme: string;
  host: string;
  method: string;
  uri: string;
  path: string;
  location: string;
  upstream: string;
  upstream_addr: string;
  status: number;
  latency_ms: number;
  upstream_latency_ms?: number;
  req_bytes: number;
  resp_bytes: number;
  client_ip: string;
  request_id?: string;
  proto: string;
  tls_version?: string;
}

export interface BanEntry {
  ip: string;
  banned_at: number;
  expires_at: number;
  reason: string;
  source: string;
  hits: number;
}

export const HTTP_METHODS = [
  "GET",
  "POST",
  "PUT",
  "DELETE",
  "PATCH",
  "HEAD",
  "OPTIONS",
];

export const DURATION_PRESETS = [
  { label: "5m", secs: "300" },
  { label: "15m", secs: "900" },
  { label: "1h", secs: "3600" },
  { label: "24h", secs: "86400" },
];

export function parseHeaderLines(raw: string): Record<string, string> {
  const headers: Record<string, string> = {};
  raw.split("\n").forEach((line) => {
    const trimmed = line.trim();
    if (!trimmed) {
      return;
    }
    const idx = trimmed.indexOf(":");
    if (idx <= 0) {
      return;
    }
    const key = trimmed.slice(0, idx).trim();
    const val = trimmed.slice(idx + 1).trim();
    if (key) {
      headers[key] = val;
    }
  });
  return headers;
}

export function parseDiagnosticsTabParam(raw: string | null): DiagnosticsTab {
  if (
    raw === "live-requests" ||
    raw === "events" ||
    raw === "bans" ||
    raw === "route-match"
  ) {
    return raw;
  }
  return "route-match";
}

export function formatRemainingSec(
  expiresAtSec: number,
  nowSec = Math.floor(Date.now() / 1000),
): string {
  const rem = Math.max(0, Math.round(expiresAtSec - nowSec));
  if (rem < 60) {
    return `${rem}s`;
  }
  const mins = Math.floor(rem / 60);
  if (mins < 60) {
    return `${mins}m ${rem % 60}s`;
  }
  const hours = Math.floor(mins / 60);
  if (hours < 24) {
    return `${hours}h ${mins % 60}m`;
  }
  const days = Math.floor(hours / 24);
  return `${days}d ${hours % 24}h`;
}

export function statusMatchesExpr(status: number, expr: string): boolean {
  const trimmed = expr.trim();
  if (!trimmed) {
    return true;
  }
  const lower = trimmed.toLowerCase();
  if (/^[1-5]xx$/.test(lower)) {
    const base = Number(lower[0]) * 100;
    return status >= base && status <= base + 99;
  }
  const rangeIdx = trimmed.indexOf("-");
  if (rangeIdx > 0) {
    const start = Number(trimmed.slice(0, rangeIdx).trim());
    const end = Number(trimmed.slice(rangeIdx + 1).trim());
    if (Number.isFinite(start) && Number.isFinite(end)) {
      return start <= end && status >= start && status <= end;
    }
    return false;
  }
  const exact = Number(trimmed);
  return Number.isFinite(exact) && status === exact;
}

export function matchesLiveFilter(
  entry: LiveRequestEntry,
  filter: {
    host: string;
    status: string;
    pathPrefix: string;
    location: string;
    method: string;
  },
): boolean {
  const host = filter.host.trim().toLowerCase();
  if (host) {
    const entryHost = entry.host.toLowerCase();
    const matchExact = host.includes(":")
      ? entryHost === host
      : entryHost.split(":")[0] === host;
    if (!matchExact) {
      return false;
    }
  }
  if (
    filter.method &&
    filter.method !== "ALL" &&
    entry.method.toUpperCase() !== filter.method.toUpperCase()
  ) {
    return false;
  }
  const loc = filter.location.trim();
  if (loc && entry.location !== loc) {
    return false;
  }
  const prefix = filter.pathPrefix.trim();
  if (
    prefix &&
    !entry.path.startsWith(prefix) &&
    !entry.uri.startsWith(prefix)
  ) {
    return false;
  }
  if (filter.status.trim() && !statusMatchesExpr(entry.status, filter.status)) {
    return false;
  }
  return true;
}

export function buildCurlCommand(entry: LiveRequestEntry): string {
  const scheme = entry.scheme || (entry.tls_version ? "https" : "http");
  const hostPart = entry.host || "localhost";
  const uriPart = entry.uri || entry.path || "/";
  const method = entry.method || "GET";
  const fullUrl = `${scheme}://${hostPart}${uriPart}`.replace(/'/g, "'\\''");
  return `curl -i -X ${method} '${fullUrl}'`;
}

export function deriveSimulateTargetFromLiveEntry(
  entry: LiveRequestEntry,
  serverNames: string[],
  fallbackServer: string,
): {
  server: string;
  method: string;
  host: string;
  path: string;
  query: string;
} {
  const server =
    entry.server && serverNames.includes(entry.server)
      ? entry.server
      : fallbackServer;
  const method = entry.method || "GET";
  const host = entry.host || "";
  const rawUri = entry.uri || entry.path || "/";
  const qIdx = rawUri.indexOf("?");
  const path = qIdx === -1 ? rawUri : rawUri.slice(0, qIdx) || "/";
  const query = qIdx === -1 ? "" : rawUri.slice(qIdx + 1);
  return { server, method, host, path, query };
}

export function mergeLiveRequestsBuffer(
  prev: LiveRequestEntry[],
  incoming: LiveRequestEntry[],
  limit = 500,
): LiveRequestEntry[] {
  const byId = new Map<number, LiveRequestEntry>();
  for (const item of incoming) {
    byId.set(item.id, item);
  }
  for (const item of prev) {
    if (!byId.has(item.id)) {
      byId.set(item.id, item);
    }
  }
  return Array.from(byId.values())
    .sort((a, b) => b.id - a.id)
    .slice(0, limit);
}

export interface SseParseState {
  buffer: string;
  dataLines: string[];
}

export function parseSseChunkLines(
  chunk: string,
  prevState: SseParseState,
  flushEnd = false,
): { entries: LiveRequestEntry[]; state: SseParseState } {
  let buffer = prevState.buffer + chunk;
  let dataLines = [...prevState.dataLines];
  const entries: LiveRequestEntry[] = [];

  const flushEvent = () => {
    if (dataLines.length === 0) {
      return;
    }
    const payload = dataLines.join("\n").trim();
    dataLines = [];
    if (!payload) {
      return;
    }
    try {
      const parsed = JSON.parse(payload) as LiveRequestEntry;
      if (parsed && typeof parsed.id === "number") {
        entries.push(parsed);
      }
    } catch {
      // Ignore heartbeat or malformed SSE frame.
    }
  };

  let newlineIdx = buffer.indexOf("\n");
  while (newlineIdx !== -1) {
    const rawLine = buffer.slice(0, newlineIdx);
    buffer = buffer.slice(newlineIdx + 1);
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    if (line === "") {
      flushEvent();
    } else if (!line.startsWith(":") && line.startsWith("data:")) {
      dataLines.push(line.slice(5).trimStart());
    }
    newlineIdx = buffer.indexOf("\n");
  }

  if (flushEnd) {
    flushEvent();
  }

  return {
    entries,
    state: { buffer, dataLines },
  };
}
