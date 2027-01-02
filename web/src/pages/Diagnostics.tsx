import React from "react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import { LOCATIONS, UPSTREAMS, goToLogin } from "@/routers";
import {
  Activity,
  Ban,
  CheckCircle2,
  ClipboardCopy,
  Eraser,
  LoaderCircle,
  Pause,
  Play,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { PageShell } from "@/components/page-shell";
import { Loading } from "@/components/loading";
import { useIsMobile } from "@/hooks/use-mobile";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import request from "@/helpers/request";
import { copyToClipboard, formatError } from "@/helpers/util";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import useBasicState from "@/states/basic";
import useConfigState from "@/states/config";
import {
  getLoginToken,
  getTotpSession,
  removeLoginToken,
} from "@/states/token";
import { formatBytes } from "@/states/traffic";

interface MatchedRouteDetail {
  name: string;
  weight: number;
  upstream: string;
  fallback_upstream: string;
  plugins: string[];
  rewritten_uri?: string | null;
}

interface RouteCandidateResult {
  name: string;
  weight: number;
  matched: boolean;
  host_path_matched: boolean;
  conditions_matched: boolean;
  reason: string;
  upstream: string;
  plugins: string[];
}

interface RouteMatchResponse {
  server: string;
  normalized_path: string;
  matched: MatchedRouteDetail | null;
  candidates: RouteCandidateResult[];
}

type EventKindFilter =
  "all" | "5xx" | "slow" | "stream_error" | "dry_run" | "reload_fail";

interface RecentEventItem {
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

interface LiveRequestEntry {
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

interface BanEntry {
  ip: string;
  banned_at: number;
  expires_at: number;
  reason: string;
  source: string;
  hits: number;
}

type DiagnosticsTab = "route-match" | "live-requests" | "events" | "bans";
type SampleRateOption = "100" | "50" | "10";

const HTTP_METHODS = [
  "GET",
  "POST",
  "PUT",
  "DELETE",
  "PATCH",
  "HEAD",
  "OPTIONS",
];

const DURATION_PRESETS = [
  { label: "5m", secs: "300" },
  { label: "15m", secs: "900" },
  { label: "1h", secs: "3600" },
  { label: "24h", secs: "86400" },
];

function parseTabParam(raw: string | null): DiagnosticsTab {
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

function parseHeaderLines(raw: string): Record<string, string> {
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

function formatEventTime(ts: number): string {
  if (!ts) {
    return "—";
  }
  return new Date(ts * 1000).toLocaleString();
}

function formatLiveTime(ms: number): string {
  if (!ms) {
    return "—";
  }
  return new Date(ms).toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function formatRemainingSec(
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

function eventBadgeVariant(
  kind: RecentEventItem["kind"],
): "destructive" | "secondary" | "outline" {
  switch (kind) {
    case "5xx":
    case "stream_error":
      return "destructive";
    case "slow":
    case "reload_fail":
      return "secondary";
    default:
      return "outline";
  }
}

function statusBadgeClass(status: number): string {
  if (status >= 500) {
    return "border-down/35 bg-down/12 text-down";
  }
  if (status >= 400) {
    return "border-warn/35 bg-warn/12 text-warn";
  }
  if (status >= 300) {
    return "border-border bg-secondary text-secondary-foreground";
  }
  return "border-ok/35 bg-ok/12 text-ok";
}

function statusMatchesExpr(status: number, expr: string): boolean {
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

function matchesLiveFilter(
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

function buildCurlCommand(entry: LiveRequestEntry): string {
  const scheme = entry.scheme || (entry.tls_version ? "https" : "http");
  const hostPart = entry.host || "localhost";
  const uriPart = entry.uri || entry.path || "/";
  const method = entry.method || "GET";
  const fullUrl = `${scheme}://${hostPart}${uriPart}`.replace(/'/g, "'\\''");
  return `curl -i -X ${method} '${fullUrl}'`;
}

export default function Diagnostics() {
  const i18n = useI18n();
  const diagI18n = useI18n("diagnostics");
  const isMobile = useIsMobile();
  const [searchParams, setSearchParams] = useSearchParams();
  const [config] = useConfigState(useShallow((state) => [state.data]));
  const [basicInfo] = useBasicState(useShallow((state) => [state.data]));
  const serverNames = React.useMemo(
    () => Object.keys(config.servers || {}).sort(),
    [config.servers],
  );

  const serverParam = searchParams.get("server") || "";
  const methodParam = searchParams.get("method") || "";
  const hostParam = searchParams.get("host") || "";
  const pathParam = searchParams.get("path") || "";
  const autorunParam = searchParams.get("autorun") || "";
  const tabParam = searchParams.get("tab");

  const activeTab = parseTabParam(tabParam);

  const handleTabChange = (next: string) => {
    const parsed = parseTabParam(next);
    setSearchParams(
      (prev) => {
        const updated = new URLSearchParams(prev);
        updated.set("tab", parsed);
        return updated;
      },
      { replace: true },
    );
  };

  // Route Match Simulator state
  const [server, setServer] = React.useState(() => serverParam);
  const selectedServer = server || serverNames[0] || "";
  const [method, setMethod] = React.useState(() => methodParam || "GET");
  const [host, setHost] = React.useState(() => hostParam);
  const [path, setPath] = React.useState(() => pathParam || "/");
  const [query, setQuery] = React.useState("");
  const [cookie, setCookie] = React.useState("");
  const [headersText, setHeadersText] = React.useState("");
  const [simulating, setSimulating] = React.useState(false);
  const [simResult, setSimResult] = React.useState<RouteMatchResponse | null>(
    null,
  );
  const handledAutorunRef = React.useRef("");
  const querySyncKey =
    autorunParam === "1"
      ? ""
      : `${serverParam}|${methodParam}|${hostParam}|${pathParam}`;
  const [prevQuerySyncKey, setPrevQuerySyncKey] = React.useState(querySyncKey);
  if (
    querySyncKey &&
    querySyncKey !== "|||" &&
    querySyncKey !== prevQuerySyncKey
  ) {
    setPrevQuerySyncKey(querySyncKey);
    if (serverParam) {
      setServer(serverParam);
    }
    if (methodParam) {
      setMethod(methodParam);
    }
    if (hostParam) {
      setHost(hostParam);
    }
    if (pathParam) {
      setPath(pathParam);
    }
  }

  React.useEffect(() => {
    if (autorunParam !== "1" || serverNames.length === 0) {
      return;
    }
    const targetServer =
      serverParam && serverNames.includes(serverParam)
        ? serverParam
        : serverNames[0] || "";
    const targetMethod = methodParam || "GET";
    const targetHost = hostParam;
    const targetPath = pathParam || "/";
    const runKey = `${targetServer}|${targetMethod}|${targetHost}|${targetPath}`;
    if (handledAutorunRef.current === runKey) {
      return;
    }
    handledAutorunRef.current = runKey;

    let active = true;
    const runAutorun = async () => {
      await Promise.resolve();
      if (!active) {
        return;
      }
      setSimulating(true);
      try {
        const res = await request.post<RouteMatchResponse>(
          "/debug/route-match",
          {
            server: targetServer || undefined,
            method: targetMethod,
            host: targetHost.trim() || undefined,
            path: targetPath.trim() || "/",
          },
        );
        if (!active) {
          return;
        }
        setServer(targetServer);
        setMethod(targetMethod);
        setHost(targetHost);
        setPath(targetPath);
        setSimResult(res.data);
        setSearchParams(
          (prev) => {
            const next = new URLSearchParams(prev);
            next.delete("autorun");
            return next;
          },
          { replace: true },
        );
      } catch (err) {
        if (active) {
          toast.error(diagI18n("simulateFail"), {
            description: formatError(err),
          });
        }
      } finally {
        if (active) {
          setSimulating(false);
        }
      }
    };
    void runAutorun();
    return () => {
      active = false;
    };
  }, [
    autorunParam,
    serverParam,
    methodParam,
    hostParam,
    pathParam,
    serverNames,
    setSearchParams,
    diagI18n,
  ]);

  const executeRouteMatch = React.useCallback(
    async (params: {
      server?: string;
      method: string;
      host?: string;
      path: string;
      query?: string;
      cookie?: string;
      headers?: Record<string, string>;
    }) => {
      setSimulating(true);
      try {
        const res = await request.post<RouteMatchResponse>(
          "/debug/route-match",
          params,
        );
        setSimResult(res.data);
      } catch (err) {
        toast.error(diagI18n("simulateFail"), {
          description: formatError(err),
        });
      } finally {
        setSimulating(false);
      }
    },
    [diagI18n],
  );

  const handleSimulate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (simulating) {
      return;
    }
    const headers = parseHeaderLines(headersText);
    await executeRouteMatch({
      server: selectedServer || undefined,
      method,
      host: host.trim() || undefined,
      path: path.trim() || "/",
      query: query.trim() || undefined,
      cookie: cookie.trim() || undefined,
      headers: Object.keys(headers).length > 0 ? headers : undefined,
    });
  };

  // Live Requests state
  const [liveRequests, setLiveRequests] = React.useState<LiveRequestEntry[]>(
    [],
  );
  const [livePaused, setLivePaused] = React.useState(false);
  const [liveSampleRate, setLiveSampleRate] =
    React.useState<SampleRateOption>("100");
  const [liveHost, setLiveHost] = React.useState("");
  const [liveStatus, setLiveStatus] = React.useState("");
  const [livePathPrefix, setLivePathPrefix] = React.useState("");
  const [liveLocation, setLiveLocation] = React.useState("");
  const [liveMethod, setLiveMethod] = React.useState("ALL");
  const [liveStreamState, setLiveStreamState] = React.useState<
    "idle" | "connecting" | "streaming" | "error"
  >("idle");
  const displayLiveStreamState = livePaused ? "paused" : liveStreamState;
  const [liveStreamError, setLiveStreamError] = React.useState("");
  const [liveReconnectSeq, setLiveReconnectSeq] = React.useState(0);

  const filteredLiveRequests = React.useMemo(
    () =>
      liveRequests.filter((entry) =>
        matchesLiveFilter(entry, {
          host: liveHost,
          status: liveStatus,
          pathPrefix: livePathPrefix,
          location: liveLocation,
          method: liveMethod,
        }),
      ),
    [
      liveRequests,
      liveHost,
      liveStatus,
      livePathPrefix,
      liveLocation,
      liveMethod,
    ],
  );

  React.useEffect(() => {
    if (activeTab !== "live-requests" || livePaused) {
      return;
    }

    const controller = new AbortController();
    let mounted = true;

    const loadInitialAndStream = async () => {
      await Promise.resolve();
      if (!mounted || controller.signal.aborted) {
        return;
      }
      setLiveStreamState("connecting");
      setLiveStreamError("");

      try {
        const snapshotRes = await request.get<{
          requests?: LiveRequestEntry[];
        }>("/debug/requests", {
          params: {
            limit: 200,
            sample_rate: liveSampleRate,
          },
          signal: controller.signal,
        });
        if (!mounted || controller.signal.aborted) {
          return;
        }
        const initial = Array.isArray(snapshotRes.data?.requests)
          ? snapshotRes.data.requests
          : [];
        setLiveRequests((prev) => {
          const byId = new Map<number, LiveRequestEntry>();
          for (const item of initial) {
            byId.set(item.id, item);
          }
          for (const item of prev) {
            if (!byId.has(item.id)) {
              byId.set(item.id, item);
            }
          }
          return Array.from(byId.values())
            .sort((a, b) => b.id - a.id)
            .slice(0, 500);
        });
      } catch (err) {
        if (
          !mounted ||
          controller.signal.aborted ||
          (err instanceof DOMException && err.name === "AbortError")
        ) {
          return;
        }
        const status = (err as { status?: number })?.status;
        if (status === 401) {
          removeLoginToken();
          goToLogin();
          return;
        }
        setLiveStreamState("error");
        setLiveStreamError(formatError(err));
        return;
      }

      try {
        const headers: Record<string, string> = {
          Accept: "text/event-stream",
        };
        const token = getLoginToken();
        if (token) {
          headers["Authorization"] = token;
        }
        const totpSession = getTotpSession();
        if (totpSession) {
          headers["X-Pingap-Totp-Session"] = totpSession;
        }
        const streamUrl = `./api/debug/requests/stream?sample_rate=${encodeURIComponent(liveSampleRate)}`;
        const response = await fetch(streamUrl, {
          method: "GET",
          headers,
          credentials: "same-origin",
          signal: controller.signal,
        });
        if (response.status === 401) {
          removeLoginToken();
          const hash = window.location.hash || "";
          if (hash.startsWith("#/") && !hash.startsWith("#/login")) {
            try {
              window.sessionStorage.setItem("pingap:returnTo", hash);
            } catch {
              // ignore storage error
            }
          }
          goToLogin();
          return;
        }
        if (!response.ok || !response.body) {
          throw new Error(`HTTP ${response.status}`);
        }
        if (!mounted || controller.signal.aborted) {
          return;
        }
        setLiveStreamState("streaming");

        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        let dataLines: string[] = [];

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
              setLiveRequests((prev) => {
                if (prev.some((item) => item.id === parsed.id)) {
                  return prev;
                }
                return [parsed, ...prev].slice(0, 500);
              });
            }
          } catch {
            // Ignore heartbeat or malformed SSE frame.
          }
        };

        while (!controller.signal.aborted && mounted) {
          const { value, done } = await reader.read();
          if (done) {
            flushEvent();
            break;
          }
          buffer += decoder.decode(value, { stream: true });
          let newlineIdx = buffer.indexOf("\n");
          while (newlineIdx !== -1) {
            const rawLine = buffer.slice(0, newlineIdx);
            buffer = buffer.slice(newlineIdx + 1);
            const line = rawLine.endsWith("\r")
              ? rawLine.slice(0, -1)
              : rawLine;
            if (line === "") {
              flushEvent();
            } else if (!line.startsWith(":") && line.startsWith("data:")) {
              dataLines.push(line.slice(5).trimStart());
            }
            newlineIdx = buffer.indexOf("\n");
          }
        }
        if (mounted && !controller.signal.aborted) {
          setLiveStreamState("connecting");
          await new Promise((resolve) => window.setTimeout(resolve, 1000));
          if (mounted && !controller.signal.aborted) {
            setLiveReconnectSeq((prev) => prev + 1);
          }
        }
      } catch (err) {
        if (
          !mounted ||
          controller.signal.aborted ||
          (err instanceof DOMException && err.name === "AbortError")
        ) {
          return;
        }
        setLiveStreamState("error");
        setLiveStreamError(
          err instanceof Error ? err.message : String(err || "Stream closed"),
        );
      }
    };

    void loadInitialAndStream();

    return () => {
      mounted = false;
      controller.abort();
    };
  }, [activeTab, livePaused, liveSampleRate, liveReconnectSeq]);

  const handleSimulateFromLive = (entry: LiveRequestEntry) => {
    const targetServer =
      entry.server && serverNames.includes(entry.server)
        ? entry.server
        : selectedServer;
    const targetMethod = entry.method || "GET";
    const targetHost = entry.host || "";
    const rawUri = entry.uri || entry.path || "/";
    const qIdx = rawUri.indexOf("?");
    const targetPath = qIdx === -1 ? rawUri : rawUri.slice(0, qIdx) || "/";
    const targetQuery = qIdx === -1 ? "" : rawUri.slice(qIdx + 1);

    if (targetServer) {
      setServer(targetServer);
    }
    setMethod(targetMethod);
    setHost(targetHost);
    setPath(targetPath);
    setQuery(targetQuery);
    setCookie("");
    setHeadersText("");
    handleTabChange("route-match");

    void executeRouteMatch({
      server: targetServer || undefined,
      method: targetMethod,
      host: targetHost.trim() || undefined,
      path: targetPath,
      query: targetQuery || undefined,
    });
  };

  const handleCopyCurl = async (entry: LiveRequestEntry) => {
    const ok = await copyToClipboard(buildCurlCommand(entry));
    if (ok) {
      toast.success(diagI18n("curlCopied"));
    } else {
      toast.error(diagI18n("curlCopyFail"));
    }
  };

  // Recent Events state
  const [kindFilter, setKindFilter] = React.useState<EventKindFilter>("all");
  const [autoRefresh, setAutoRefresh] = React.useState(false);
  const [loadingEvents, setLoadingEvents] = React.useState(false);
  const [eventsLoaded, setEventsLoaded] = React.useState(false);
  const [events, setEvents] = React.useState<RecentEventItem[]>([]);
  const [eventsError, setEventsError] = React.useState<string | null>(null);
  const eventsMountedRef = React.useRef(true);
  const eventsInFlightRef = React.useRef(false);
  const eventsReqSeqRef = React.useRef(0);

  React.useEffect(() => {
    eventsMountedRef.current = true;
    return () => {
      eventsMountedRef.current = false;
    };
  }, []);

  const fetchEvents = React.useCallback(
    async (options?: { silent?: boolean }) => {
      const silent = Boolean(options?.silent);
      if (silent && (document.hidden || eventsInFlightRef.current)) {
        return;
      }
      const reqId = ++eventsReqSeqRef.current;
      eventsInFlightRef.current = true;
      if (!silent) {
        setLoadingEvents(true);
      }
      try {
        const res = await request.get<{ events: RecentEventItem[] }>(
          "/debug/events",
          {
            params: {
              kind: kindFilter === "all" ? "" : kindFilter,
              limit: 200,
            },
          },
        );
        if (eventsMountedRef.current && reqId === eventsReqSeqRef.current) {
          setEvents(res.data.events || []);
          setEventsError(null);
        }
      } catch (err) {
        if (!eventsMountedRef.current || reqId !== eventsReqSeqRef.current) {
          return;
        }
        const status = (err as { status?: number })?.status;
        if (status === 401) {
          removeLoginToken();
          goToLogin();
          return;
        }
        const msg = formatError(err);
        setEventsError(msg);
        if (!silent) {
          toast.error(diagI18n("eventsFetchFail"), {
            description: msg,
          });
        }
      } finally {
        eventsInFlightRef.current = false;
        if (eventsMountedRef.current && reqId === eventsReqSeqRef.current) {
          setEventsLoaded(true);
          if (!silent) {
            setLoadingEvents(false);
          }
        }
      }
    },
    [kindFilter, diagI18n],
  );

  React.useEffect(() => {
    if (activeTab !== "events") {
      return;
    }
    let active = true;
    void Promise.resolve().then(() => {
      if (active) {
        void fetchEvents();
      }
    });
    return () => {
      active = false;
    };
  }, [activeTab, fetchEvents]);

  React.useEffect(() => {
    if (!autoRefresh || activeTab !== "events") {
      return;
    }
    const tick = () => {
      if (!document.hidden) {
        void fetchEvents({ silent: true });
      }
    };
    const id = window.setInterval(tick, 5000);
    document.addEventListener("visibilitychange", tick);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [autoRefresh, activeTab, fetchEvents]);

  // Banned IPs state
  const [bans, setBans] = React.useState<BanEntry[]>([]);
  const [loadingBans, setLoadingBans] = React.useState(false);
  const [bansLoaded, setBansLoaded] = React.useState(false);
  const [banIp, setBanIp] = React.useState("");
  const [banDurationSecs, setBanDurationSecs] = React.useState("900");
  const [banReason, setBanReason] = React.useState("");
  const [banning, setBanning] = React.useState(false);
  const [unbanningIp, setUnbanningIp] = React.useState<string | null>(null);
  const [nowSec, setNowSec] = React.useState(() =>
    Math.floor(Date.now() / 1000),
  );

  React.useEffect(() => {
    if (activeTab !== "bans" || bans.length === 0) {
      return;
    }
    const id = window.setInterval(() => {
      setNowSec(Math.floor(Date.now() / 1000));
    }, 1000);
    return () => window.clearInterval(id);
  }, [activeTab, bans.length]);

  const fetchBans = React.useCallback(async () => {
    setLoadingBans(true);
    try {
      const res = await request.get<{ bans?: BanEntry[] }>("/bans");
      setBans(Array.isArray(res.data?.bans) ? res.data.bans : []);
    } catch (err) {
      toast.error(diagI18n("bansFetchFail"), {
        description: formatError(err),
      });
    } finally {
      setBansLoaded(true);
      setLoadingBans(false);
    }
  }, [diagI18n]);

  React.useEffect(() => {
    if (activeTab !== "bans") {
      return;
    }
    let active = true;
    const loadInitial = async () => {
      await Promise.resolve();
      if (!active) {
        return;
      }
      setLoadingBans(true);
      try {
        const res = await request.get<{ bans?: BanEntry[] }>("/bans");
        if (active) {
          setBans(Array.isArray(res.data?.bans) ? res.data.bans : []);
        }
      } catch (err) {
        if (active) {
          toast.error(diagI18n("bansFetchFail"), {
            description: formatError(err),
          });
        }
      } finally {
        if (active) {
          setBansLoaded(true);
          setLoadingBans(false);
        }
      }
    };
    void loadInitial();
    return () => {
      active = false;
    };
  }, [activeTab, diagI18n]);

  const handleManualBan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (basicInfo.read_only || banning) {
      return;
    }
    const targetIp = banIp.trim();
    if (!targetIp) {
      toast.error(diagI18n("banIpRequired"));
      return;
    }
    const secs = Math.max(1, Math.floor(Number(banDurationSecs) || 900));
    setBanning(true);
    const toastId = toast.loading(diagI18n("banSubmitting", { ip: targetIp }));
    try {
      await request.post("/bans", {
        ip: targetIp,
        duration_secs: secs,
        reason: banReason.trim() || "Manual ban",
      });
      toast.success(diagI18n("banSuccess", { ip: targetIp }), { id: toastId });
      setBanIp("");
      setBanReason("");
      await fetchBans();
    } catch (err) {
      toast.error(diagI18n("banFail"), {
        id: toastId,
        description: formatError(err),
      });
    } finally {
      setBanning(false);
    }
  };

  const handleUnban = async (ip: string) => {
    if (basicInfo.read_only || unbanningIp) {
      return;
    }
    setUnbanningIp(ip);
    const toastId = toast.loading(diagI18n("unbanSubmitting", { ip }));
    try {
      await request.delete(`/bans/${encodeURIComponent(ip)}`);
      toast.success(diagI18n("unbanSuccess", { ip }), { id: toastId });
      await fetchBans();
    } catch (err) {
      toast.error(diagI18n("unbanFail"), {
        id: toastId,
        description: formatError(err),
      });
    } finally {
      setUnbanningIp(null);
    }
  };

  return (
    <PageShell title={diagI18n("title")} description={diagI18n("description")}>
      <Tabs
        value={activeTab}
        onValueChange={handleTabChange}
        className="space-y-4"
      >
        <TabsList className="grid h-auto w-full grid-cols-2 gap-1 sm:inline-flex sm:h-9 sm:w-fit">
          <TabsTrigger
            value="route-match"
            title={diagI18n("tabRouteMatch")}
            className="min-w-0 max-w-full cursor-pointer px-2 text-xs sm:px-4 sm:text-[13px]"
          >
            <span className="min-w-0 truncate">
              {diagI18n("tabRouteMatch")}
            </span>
          </TabsTrigger>
          <TabsTrigger
            value="live-requests"
            title={diagI18n("tabLiveRequests")}
            className="min-w-0 max-w-full cursor-pointer px-2 text-xs sm:px-4 sm:text-[13px]"
          >
            <span className="min-w-0 truncate">
              {diagI18n("tabLiveRequests")}
            </span>
          </TabsTrigger>
          <TabsTrigger
            value="events"
            title={diagI18n("tabRecentEvents")}
            className="min-w-0 max-w-full cursor-pointer px-2 text-xs sm:px-4 sm:text-[13px]"
          >
            <span className="min-w-0 truncate">
              {diagI18n("tabRecentEvents")}
            </span>
          </TabsTrigger>
          <TabsTrigger
            value="bans"
            title={diagI18n("tabBannedIps")}
            className="min-w-0 max-w-full cursor-pointer px-2 text-xs sm:px-4 sm:text-[13px]"
          >
            <span className="min-w-0 truncate">{diagI18n("tabBannedIps")}</span>
          </TabsTrigger>
        </TabsList>

        <TabsContent value="route-match" className="space-y-4">
          <Card className="border-border">
            <CardHeader className="border-b px-4 py-2.5 sm:px-5">
              <CardTitle className="region-label">
                {diagI18n("simulatorTitle")}
              </CardTitle>
            </CardHeader>
            <CardContent className="p-4 sm:p-5">
              <form onSubmit={handleSimulate} className="space-y-4">
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                  <div className="space-y-2">
                    <Label className="text-[13px] font-medium text-muted-foreground">
                      {diagI18n("serverLabel")}
                    </Label>
                    <Select
                      value={selectedServer}
                      onValueChange={setServer}
                      disabled={serverNames.length === 0}
                    >
                      <SelectTrigger className="w-full cursor-pointer">
                        <SelectValue
                          placeholder={diagI18n("serverPlaceholder")}
                        />
                      </SelectTrigger>
                      <SelectContent>
                        {serverNames.map((name) => (
                          <SelectItem key={name} value={name}>
                            {name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label className="text-[13px] font-medium text-muted-foreground">
                      {diagI18n("methodLabel")}
                    </Label>
                    <Select value={method} onValueChange={setMethod}>
                      <SelectTrigger className="w-full cursor-pointer">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {HTTP_METHODS.map((m) => (
                          <SelectItem key={m} value={m}>
                            {m}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label className="text-[13px] font-medium text-muted-foreground">
                      {diagI18n("hostLabel")}
                    </Label>
                    <Input
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      className="machine text-base sm:text-sm"
                      value={host}
                      onChange={(e) => setHost(e.target.value)}
                      placeholder="api.example.com"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label className="text-[13px] font-medium text-muted-foreground">
                      {diagI18n("pathLabel")}
                    </Label>
                    <Input
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      className="machine text-base sm:text-sm"
                      value={path}
                      onChange={(e) => setPath(e.target.value)}
                      placeholder="/v1/chat/completions"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div className="space-y-2">
                    <Label className="text-[13px] font-medium text-muted-foreground">
                      {diagI18n("queryLabel")}
                    </Label>
                    <Input
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      className="machine text-base sm:text-sm"
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder="version=2&debug=1"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label className="text-[13px] font-medium text-muted-foreground">
                      {diagI18n("cookieLabel")}
                    </Label>
                    <Input
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      className="machine text-base sm:text-sm"
                      value={cookie}
                      onChange={(e) => setCookie(e.target.value)}
                      placeholder="canary=1; session=abc"
                    />
                  </div>
                </div>

                <div className="space-y-2">
                  <Label className="text-[13px] font-medium text-muted-foreground">
                    {diagI18n("headersLabel")}
                  </Label>
                  <Textarea
                    rows={3}
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    className="machine text-base sm:text-xs"
                    value={headersText}
                    onChange={(e) => setHeadersText(e.target.value)}
                    placeholder={"x-canary: yes\nauthorization: Bearer token"}
                  />
                </div>

                <div className="flex items-center justify-end border-t border-border-subtle pt-4">
                  <Button
                    type="submit"
                    className="cursor-pointer gap-2"
                    disabled={simulating || serverNames.length === 0}
                  >
                    {simulating ? (
                      <LoaderCircle className="h-4 w-4 animate-spin" />
                    ) : (
                      <Play className="h-4 w-4" />
                    )}
                    {diagI18n("runSimulation")}
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>

          {(simulating || (autorunParam === "1" && serverNames.length > 0)) &&
            !simResult && <Loading className="py-2" />}

          {simResult && (
            <div className="space-y-4">
              <Card className="border-border">
                <CardHeader
                  className={cn(
                    "px-4 py-3 sm:px-5",
                    simResult.matched && "border-b",
                  )}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <CardTitle className="flex items-center gap-2 text-base">
                      {simResult.matched ? (
                        <CheckCircle2 className="size-4 shrink-0 text-ok" />
                      ) : (
                        <XCircle className="size-4 shrink-0 text-muted-foreground" />
                      )}
                      {simResult.matched ? (
                        <Link
                          to={`${LOCATIONS}?name=${encodeURIComponent(simResult.matched.name)}`}
                          className="text-primary hover:underline"
                        >
                          {diagI18n("matchedLocation", {
                            name: simResult.matched.name,
                          })}
                        </Link>
                      ) : (
                        diagI18n("noRouteMatched")
                      )}
                    </CardTitle>
                    <Badge
                      variant="outline"
                      title={simResult.normalized_path}
                      className="machine max-w-full truncate text-xs"
                    >
                      {diagI18n("normalizedPath")}: {simResult.normalized_path}
                    </Badge>
                  </div>
                </CardHeader>
                {simResult.matched && (
                  <CardContent className="grid grid-cols-1 gap-4 p-4 text-sm sm:grid-cols-2 sm:p-5 lg:grid-cols-4">
                    <div>
                      <div className="text-xs text-muted-foreground">
                        {diagI18n("upstreamLabel")}
                      </div>
                      <div className="machine font-medium break-all">
                        {simResult.matched.upstream ? (
                          <Link
                            to={`${UPSTREAMS}?name=${encodeURIComponent(simResult.matched.upstream)}`}
                            className="text-primary hover:underline"
                          >
                            {simResult.matched.upstream}
                          </Link>
                        ) : (
                          "—"
                        )}
                      </div>
                    </div>
                    <div>
                      <div className="text-xs text-muted-foreground">
                        {diagI18n("fallbackUpstreamLabel")}
                      </div>
                      <div className="machine font-medium break-all">
                        {simResult.matched.fallback_upstream ? (
                          <Link
                            to={`${UPSTREAMS}?name=${encodeURIComponent(simResult.matched.fallback_upstream)}`}
                            className="text-primary hover:underline"
                          >
                            {simResult.matched.fallback_upstream}
                          </Link>
                        ) : (
                          "—"
                        )}
                      </div>
                    </div>
                    <div>
                      <div className="text-xs text-muted-foreground">
                        {diagI18n("weightLabel")}
                      </div>
                      <div className="figure font-medium">
                        {simResult.matched.weight.toLocaleString()}
                      </div>
                    </div>
                    <div>
                      <div className="text-xs text-muted-foreground">
                        {diagI18n("rewrittenUriLabel")}
                      </div>
                      <div className="machine font-medium break-all">
                        {simResult.matched.rewritten_uri || "—"}
                      </div>
                    </div>
                    <div className="sm:col-span-2 lg:col-span-4">
                      <div className="mb-1 text-xs text-muted-foreground">
                        {diagI18n("pluginsChainLabel")}
                      </div>
                      {simResult.matched.plugins.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5">
                          {simResult.matched.plugins.map((p, idx) => (
                            <Badge key={`${p}-${idx}`} variant="secondary">
                              {idx + 1}. {p}
                            </Badge>
                          ))}
                        </div>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </div>
                  </CardContent>
                )}
              </Card>

              <Card className="border-border">
                <CardHeader className="border-b px-4 py-2.5 sm:px-5">
                  <CardTitle className="region-label">
                    {diagI18n("candidatesTitle")}
                  </CardTitle>
                </CardHeader>
                <CardContent className="p-0">
                  {simResult.candidates.length === 0 ? (
                    <p className="px-4 py-6 text-center text-sm text-muted-foreground">
                      {diagI18n("noCandidates")}
                    </p>
                  ) : isMobile ? (
                    <div className="divide-y divide-border">
                      {simResult.candidates.map((item) => (
                        <div key={item.name} className="space-y-2 px-4 py-3">
                          <div className="flex items-start justify-between gap-2">
                            <Link
                              to={`${LOCATIONS}?name=${encodeURIComponent(item.name)}`}
                              title={item.name}
                              className="machine min-w-0 flex-1 truncate text-xs font-medium text-primary hover:underline"
                            >
                              {item.name}
                            </Link>
                            <Badge
                              variant={item.matched ? "default" : "outline"}
                              className="shrink-0"
                            >
                              {item.reason}
                            </Badge>
                          </div>
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                            <span className="figure">
                              {diagI18n("colWeight")}:{" "}
                              <span className="font-medium text-foreground">
                                {item.weight}
                              </span>
                            </span>
                            <span
                              className="min-w-0 truncate"
                              title={item.upstream || undefined}
                            >
                              {diagI18n("colUpstream")}:{" "}
                              {item.upstream ? (
                                <Link
                                  to={`${UPSTREAMS}?name=${encodeURIComponent(item.upstream)}`}
                                  className="machine text-primary hover:underline"
                                  title={item.upstream}
                                >
                                  {item.upstream}
                                </Link>
                              ) : (
                                "—"
                              )}
                            </span>
                          </div>
                          <div className="flex flex-wrap items-center gap-2 text-xs">
                            <Badge
                              variant={
                                item.host_path_matched ? "secondary" : "outline"
                              }
                            >
                              {diagI18n("colHostPath")}{" "}
                              {item.host_path_matched ? "✓" : "✕"}
                            </Badge>
                            <Badge
                              variant={
                                item.conditions_matched
                                  ? "secondary"
                                  : "outline"
                              }
                            >
                              {diagI18n("colConditions")}{" "}
                              {item.conditions_matched ? "✓" : "✕"}
                            </Badge>
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead className="pl-5">
                              {diagI18n("colLocation")}
                            </TableHead>
                            <TableHead className="figure text-right">
                              {diagI18n("colWeight")}
                            </TableHead>
                            <TableHead>{diagI18n("colUpstream")}</TableHead>
                            <TableHead>{diagI18n("colHostPath")}</TableHead>
                            <TableHead>{diagI18n("colConditions")}</TableHead>
                            <TableHead className="pr-5">
                              {diagI18n("colReason")}
                            </TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {simResult.candidates.map((item) => (
                            <TableRow key={item.name}>
                              <TableCell
                                className="machine max-w-[220px] truncate pl-5 font-medium"
                                title={item.name}
                              >
                                <Link
                                  to={`${LOCATIONS}?name=${encodeURIComponent(item.name)}`}
                                  className="text-primary hover:underline"
                                >
                                  {item.name}
                                </Link>
                              </TableCell>
                              <TableCell className="figure text-right font-mono">
                                {item.weight}
                              </TableCell>
                              <TableCell
                                className="machine max-w-[220px] truncate text-xs"
                                title={item.upstream || undefined}
                              >
                                {item.upstream ? (
                                  <Link
                                    to={`${UPSTREAMS}?name=${encodeURIComponent(item.upstream)}`}
                                    className="text-primary hover:underline"
                                  >
                                    {item.upstream}
                                  </Link>
                                ) : (
                                  "—"
                                )}
                              </TableCell>
                              <TableCell>
                                <Badge
                                  variant={
                                    item.host_path_matched
                                      ? "secondary"
                                      : "outline"
                                  }
                                >
                                  {item.host_path_matched ? "✓" : "✕"}
                                </Badge>
                              </TableCell>
                              <TableCell>
                                <Badge
                                  variant={
                                    item.conditions_matched
                                      ? "secondary"
                                      : "outline"
                                  }
                                >
                                  {item.conditions_matched ? "✓" : "✕"}
                                </Badge>
                              </TableCell>
                              <TableCell className="pr-5">
                                <Badge
                                  variant={item.matched ? "default" : "outline"}
                                >
                                  {item.reason}
                                </Badge>
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          )}
        </TabsContent>

        <TabsContent value="live-requests" className="space-y-4">
          <Card className="border-border">
            <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3 border-b px-4 py-3 sm:px-5">
              <div className="flex min-w-0 items-center gap-2">
                <Radio
                  className={cn(
                    "size-3.5 shrink-0",
                    displayLiveStreamState === "streaming"
                      ? "text-ok"
                      : displayLiveStreamState === "error"
                        ? "text-down"
                        : "text-muted-foreground",
                  )}
                />
                <CardTitle className="region-label truncate">
                  {diagI18n("liveTitle")}
                </CardTitle>
                <Badge
                  variant="outline"
                  className={cn(
                    "figure shrink-0 text-[11px]",
                    displayLiveStreamState === "streaming" &&
                      "border-ok/35 bg-ok/10 text-ok",
                    displayLiveStreamState === "paused" &&
                      "border-warn/35 bg-warn/10 text-warn",
                    displayLiveStreamState === "error" &&
                      "border-down/35 bg-down/10 text-down",
                  )}
                >
                  {displayLiveStreamState === "streaming"
                    ? diagI18n("liveStateStreaming")
                    : displayLiveStreamState === "connecting"
                      ? diagI18n("liveStateConnecting")
                      : displayLiveStreamState === "paused"
                        ? diagI18n("liveStatePaused")
                        : displayLiveStreamState === "error"
                          ? diagI18n("liveStateError")
                          : diagI18n("liveStateIdle")}
                </Badge>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-1.5">
                  <Label className="text-xs text-muted-foreground">
                    {diagI18n("liveSampleRate")}
                  </Label>
                  <Select
                    value={liveSampleRate}
                    onValueChange={(val) =>
                      setLiveSampleRate(val as SampleRateOption)
                    }
                  >
                    <SelectTrigger className="h-8 w-24 cursor-pointer text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="100">100%</SelectItem>
                      <SelectItem value="50">50%</SelectItem>
                      <SelectItem value="10">10%</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant={livePaused ? "default" : "outline"}
                  className="h-8 cursor-pointer gap-1.5 text-xs"
                  onClick={() => setLivePaused((prev) => !prev)}
                >
                  {livePaused ? (
                    <Play className="size-3.5" />
                  ) : (
                    <Pause className="size-3.5" />
                  )}
                  {livePaused ? diagI18n("liveResume") : diagI18n("livePause")}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-8 cursor-pointer gap-1.5 text-xs"
                  onClick={() => setLiveRequests([])}
                >
                  <Eraser className="size-3.5" />
                  {diagI18n("liveClear")}
                </Button>
                {displayLiveStreamState === "error" && !livePaused && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-8 cursor-pointer gap-1.5 text-xs"
                    onClick={() => setLiveReconnectSeq((n) => n + 1)}
                  >
                    <RefreshCw className="size-3.5" />
                    {diagI18n("liveReconnect")}
                  </Button>
                )}
              </div>
            </CardHeader>
            <CardContent className="space-y-3 border-b border-border bg-surface-subtle/40 px-4 py-3 sm:px-5">
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  enterKeyHint="search"
                  className="machine h-9 min-w-[140px] flex-1 text-base sm:h-8 sm:max-w-[200px] sm:text-sm"
                  value={liveHost}
                  onChange={(e) => setLiveHost(e.target.value)}
                  placeholder={diagI18n("liveFilterHost")}
                />
                <Input
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  enterKeyHint="search"
                  className="machine h-9 w-[140px] text-base sm:h-8 sm:text-sm"
                  value={liveStatus}
                  onChange={(e) => setLiveStatus(e.target.value)}
                  placeholder={diagI18n("liveFilterStatus")}
                />
                <Input
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  enterKeyHint="search"
                  className="machine h-9 min-w-[140px] flex-1 text-base sm:h-8 sm:max-w-[220px] sm:text-sm"
                  value={livePathPrefix}
                  onChange={(e) => setLivePathPrefix(e.target.value)}
                  placeholder={diagI18n("liveFilterPath")}
                />
                <Input
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  enterKeyHint="search"
                  className="machine h-9 min-w-[130px] flex-1 text-base sm:h-8 sm:max-w-[180px] sm:text-sm"
                  value={liveLocation}
                  onChange={(e) => setLiveLocation(e.target.value)}
                  placeholder={diagI18n("liveFilterLocation")}
                />
                <Select value={liveMethod} onValueChange={setLiveMethod}>
                  <SelectTrigger className="h-9 w-[110px] cursor-pointer text-base sm:h-8 sm:text-sm">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ALL">{diagI18n("filterAll")}</SelectItem>
                    {HTTP_METHODS.map((m) => (
                      <SelectItem key={m} value={m}>
                        {m}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <span className="figure ml-auto text-xs text-muted-foreground">
                  {filteredLiveRequests.length.toLocaleString()} /{" "}
                  {liveRequests.length.toLocaleString()}
                </span>
              </div>
              {displayLiveStreamState === "error" && liveStreamError && (
                <p className="min-w-0 break-words text-xs text-down">
                  {liveStreamError}
                </p>
              )}
            </CardContent>
            <CardContent className="p-0">
              {!livePaused &&
              (liveStreamState === "idle" ||
                liveStreamState === "connecting") &&
              liveRequests.length === 0 ? (
                <Loading className="p-5" />
              ) : filteredLiveRequests.length === 0 ? (
                <div className="px-4 py-8 text-center text-sm text-muted-foreground">
                  {diagI18n("liveEmpty")}
                </div>
              ) : isMobile ? (
                <div className="divide-y divide-border">
                  {filteredLiveRequests.map((entry) => (
                    <div key={entry.id} className="space-y-2 px-4 py-3 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-1.5">
                          <span
                            className={cn(
                              "figure inline-flex shrink-0 items-center rounded-full border px-2 py-0.5 text-[11px] font-medium",
                              statusBadgeClass(entry.status),
                            )}
                          >
                            {entry.status}
                          </span>
                          <Badge
                            variant="outline"
                            className="machine shrink-0 text-[11px]"
                          >
                            {entry.method}
                          </Badge>
                          <span
                            title={entry.host || undefined}
                            className="machine min-w-0 truncate font-medium text-foreground"
                          >
                            {entry.host || "—"}
                          </span>
                        </div>
                        <span className="figure shrink-0 font-mono text-[11px] text-muted-foreground">
                          {formatLiveTime(entry.timestamp)}
                        </span>
                      </div>
                      <div
                        title={entry.uri || entry.path}
                        className="machine min-w-0 truncate text-secondary-foreground"
                      >
                        {entry.uri || entry.path || "/"}
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
                        <span className="figure">
                          {entry.latency_ms} ms
                          {entry.upstream_latency_ms != null
                            ? ` (up ${entry.upstream_latency_ms} ms)`
                            : ""}
                        </span>
                        <span className="figure">
                          {formatBytes(entry.resp_bytes)}
                        </span>
                        {entry.client_ip && (
                          <span
                            title={entry.client_ip}
                            className="machine min-w-0 truncate"
                          >
                            {entry.client_ip}
                          </span>
                        )}
                        {entry.location && (
                          <Link
                            to={`${LOCATIONS}?name=${encodeURIComponent(entry.location)}`}
                            title={entry.location}
                            className="machine min-w-0 truncate text-primary hover:underline"
                          >
                            {entry.location}
                          </Link>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          className="h-7 cursor-pointer gap-1 px-2 text-[11px]"
                          onClick={() => handleSimulateFromLive(entry)}
                        >
                          <Play className="size-3" />
                          {diagI18n("liveSimulateRoute")}
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          className="h-7 cursor-pointer gap-1 px-2 text-[11px]"
                          onClick={() => void handleCopyCurl(entry)}
                        >
                          <ClipboardCopy className="size-3" />
                          {diagI18n("liveCopyCurl")}
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="pl-5">
                          {diagI18n("colTime")}
                        </TableHead>
                        <TableHead>{diagI18n("colStatus")}</TableHead>
                        <TableHead>{diagI18n("colRequest")}</TableHead>
                        <TableHead>{diagI18n("colLocation")}</TableHead>
                        <TableHead>{diagI18n("colUpstream")}</TableHead>
                        <TableHead className="figure text-right">
                          {diagI18n("colLatency")}
                        </TableHead>
                        <TableHead>{diagI18n("colClientIp")}</TableHead>
                        <TableHead className="pr-5 text-right">
                          {diagI18n("colActions")}
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredLiveRequests.map((entry) => {
                        const reqSummary = `${entry.method} ${entry.host ? `${entry.host}` : ""}${entry.uri || entry.path || "/"}`;
                        return (
                          <TableRow key={entry.id}>
                            <TableCell className="figure pl-5 font-mono text-xs whitespace-nowrap text-muted-foreground">
                              {formatLiveTime(entry.timestamp)}
                            </TableCell>
                            <TableCell>
                              <span
                                className={cn(
                                  "figure inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium",
                                  statusBadgeClass(entry.status),
                                )}
                              >
                                {entry.status}
                              </span>
                            </TableCell>
                            <TableCell className="max-w-[280px]">
                              <div className="flex min-w-0 items-center gap-1.5">
                                <Badge
                                  variant="outline"
                                  className="machine shrink-0 text-[10.5px]"
                                >
                                  {entry.method}
                                </Badge>
                                <span
                                  title={reqSummary}
                                  className="machine min-w-0 flex-1 truncate text-xs"
                                >
                                  {entry.host ? `${entry.host}` : ""}
                                  {entry.uri || entry.path || "/"}
                                </span>
                              </div>
                            </TableCell>
                            <TableCell
                              className="machine max-w-[140px] truncate text-xs"
                              title={entry.location || undefined}
                            >
                              {entry.location ? (
                                <Link
                                  to={`${LOCATIONS}?name=${encodeURIComponent(entry.location)}`}
                                  className="text-primary hover:underline"
                                >
                                  {entry.location}
                                </Link>
                              ) : (
                                "—"
                              )}
                            </TableCell>
                            <TableCell
                              className="machine max-w-[160px] truncate text-xs"
                              title={
                                entry.upstream_addr ||
                                entry.upstream ||
                                undefined
                              }
                            >
                              {entry.upstream ? (
                                <Link
                                  to={`${UPSTREAMS}?name=${encodeURIComponent(entry.upstream)}`}
                                  className="text-primary hover:underline"
                                >
                                  {entry.upstream}
                                </Link>
                              ) : (
                                "—"
                              )}
                            </TableCell>
                            <TableCell className="figure text-right font-mono text-xs whitespace-nowrap">
                              {entry.latency_ms} ms
                            </TableCell>
                            <TableCell
                              className="machine max-w-[130px] truncate text-xs"
                              title={entry.client_ip || undefined}
                            >
                              {entry.client_ip || "—"}
                            </TableCell>
                            <TableCell className="pr-5 text-right whitespace-nowrap">
                              <div className="inline-flex items-center gap-1">
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="outline"
                                  className="h-7 cursor-pointer gap-1 px-2 text-[11px]"
                                  onClick={() => handleSimulateFromLive(entry)}
                                >
                                  <Play className="size-3" />
                                  {diagI18n("liveSimulateRoute")}
                                </Button>
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="ghost"
                                  className="h-7 cursor-pointer gap-1 px-2 text-[11px]"
                                  title={buildCurlCommand(entry)}
                                  onClick={() => void handleCopyCurl(entry)}
                                >
                                  <ClipboardCopy className="size-3" />
                                  cURL
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="events" className="space-y-4">
          <Card className="border-border">
            <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3 border-b px-4 py-3 sm:px-5">
              <div className="flex items-center gap-2">
                <Activity className="size-3.5 text-primary" />
                <CardTitle className="region-label">
                  {diagI18n("eventsTitle")}
                </CardTitle>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div
                  className="flex flex-wrap items-center gap-0.5 rounded-lg border border-border bg-muted/75 p-[3px] dark:bg-input-surface"
                  role="group"
                >
                  {(
                    [
                      "all",
                      "5xx",
                      "slow",
                      "stream_error",
                      "dry_run",
                      "reload_fail",
                    ] as const
                  ).map((kind) => (
                    <button
                      key={kind}
                      type="button"
                      className={cn(
                        "cursor-pointer rounded-md px-2.5 py-1 text-xs font-medium transition-[color,background-color,box-shadow,transform] duration-150 ease-out active:scale-[0.98]",
                        kindFilter === kind
                          ? "bg-card text-foreground shadow-2xs dark:bg-surface-subtle"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                      onClick={() => setKindFilter(kind)}
                    >
                      {kind === "all" ? diagI18n("filterAll") : kind}
                    </button>
                  ))}
                </div>
                <div className="inline-flex h-8 items-center gap-2 rounded-md border border-border bg-card px-2.5">
                  <Switch
                    size="sm"
                    checked={autoRefresh}
                    onCheckedChange={setAutoRefresh}
                    id="events-auto-refresh"
                    className="cursor-pointer"
                  />
                  <Label
                    htmlFor="events-auto-refresh"
                    className="cursor-pointer text-xs font-normal text-secondary-foreground"
                  >
                    {diagI18n("autoRefresh")}
                  </Label>
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-8 cursor-pointer gap-1.5 text-xs"
                  disabled={loadingEvents}
                  onClick={() => void fetchEvents()}
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${loadingEvents ? "animate-spin" : ""}`}
                  />
                  {diagI18n("refresh")}
                </Button>
              </div>
            </CardHeader>
            <CardContent className="p-0">
              {eventsError && events.length > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-down/30 bg-down/5 px-4 py-2 text-xs">
                  <div className="flex min-w-0 items-center gap-2 text-down">
                    <ShieldAlert className="size-3.5 shrink-0" />
                    <span className="min-w-0 truncate" title={eventsError}>
                      {diagI18n("eventsFetchFail")}: {eventsError}
                    </span>
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-6 cursor-pointer px-2 text-xs"
                    disabled={loadingEvents}
                    onClick={() => void fetchEvents()}
                  >
                    {i18n("retry")}
                  </Button>
                </div>
              )}
              {!eventsLoaded || (loadingEvents && events.length === 0) ? (
                <Loading className="p-5" />
              ) : eventsError && events.length === 0 ? (
                <div className="flex flex-col items-center justify-center gap-3 px-5 py-8 text-center">
                  <ShieldAlert className="size-5 text-down" />
                  <div className="space-y-1 text-sm">
                    <p className="font-medium text-foreground">
                      {diagI18n("eventsFetchFail")}
                    </p>
                    <p className="break-words text-xs text-muted-foreground">
                      {eventsError}
                    </p>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="cursor-pointer gap-1.5"
                    disabled={loadingEvents}
                    onClick={() => void fetchEvents()}
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${loadingEvents ? "animate-spin" : ""}`}
                    />
                    {i18n("retry")}
                  </Button>
                </div>
              ) : events.length === 0 ? (
                <div className="py-8 text-center text-sm text-muted-foreground">
                  {diagI18n("noEvents")}
                </div>
              ) : isMobile ? (
                <div className="divide-y divide-border">
                  {events.map((ev) => {
                    const target = [ev.server, ev.location, ev.category]
                      .filter(Boolean)
                      .join(" / ");
                    const requestText = [ev.method, ev.host, ev.uri]
                      .filter(Boolean)
                      .join(" ");
                    return (
                      <div
                        key={ev.id}
                        className="space-y-1.5 px-4 py-3 text-xs"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <Badge variant={eventBadgeVariant(ev.kind)}>
                              {ev.kind}
                            </Badge>
                            {ev.status != null && (
                              <span className="figure font-mono font-medium">
                                {ev.status}
                              </span>
                            )}
                          </div>
                          <span className="figure font-mono text-[11px] text-muted-foreground">
                            {formatEventTime(ev.ts)}
                          </span>
                        </div>
                        {target && (
                          <div className="font-mono break-all text-secondary-foreground">
                            {target}
                          </div>
                        )}
                        {(requestText || ev.client_ip) && (
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[11px] text-muted-foreground">
                            {requestText && (
                              <span className="min-w-0 break-all">
                                {requestText}
                              </span>
                            )}
                            {ev.client_ip && (
                              <span className="shrink-0">{ev.client_ip}</span>
                            )}
                          </div>
                        )}
                        <p className="break-words text-foreground">
                          {ev.message || "—"}
                        </p>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="pl-5">
                          {diagI18n("colTime")}
                        </TableHead>
                        <TableHead>{diagI18n("colKind")}</TableHead>
                        <TableHead className="figure text-right">
                          {diagI18n("colStatus")}
                        </TableHead>
                        <TableHead>{diagI18n("colTarget")}</TableHead>
                        <TableHead>{diagI18n("colRequest")}</TableHead>
                        <TableHead>{diagI18n("colClientIp")}</TableHead>
                        <TableHead className="pr-5">
                          {diagI18n("colMessage")}
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {events.map((ev) => {
                        const target = [ev.server, ev.location, ev.category]
                          .filter(Boolean)
                          .join(" / ");
                        const requestText = [ev.method, ev.host, ev.uri]
                          .filter(Boolean)
                          .join(" ");
                        return (
                          <TableRow key={ev.id}>
                            <TableCell className="pl-5 whitespace-nowrap font-mono text-xs text-muted-foreground">
                              {formatEventTime(ev.ts)}
                            </TableCell>
                            <TableCell>
                              <Badge variant={eventBadgeVariant(ev.kind)}>
                                {ev.kind}
                              </Badge>
                            </TableCell>
                            <TableCell className="figure text-right font-mono text-xs">
                              {ev.status ?? "—"}
                            </TableCell>
                            <TableCell
                              className="max-w-[220px] truncate font-mono text-xs"
                              title={target || undefined}
                            >
                              {target || "—"}
                            </TableCell>
                            <TableCell
                              className="max-w-[200px] truncate font-mono text-xs"
                              title={requestText || undefined}
                            >
                              {requestText || "—"}
                            </TableCell>
                            <TableCell
                              className="max-w-[140px] truncate font-mono text-xs"
                              title={ev.client_ip || undefined}
                            >
                              {ev.client_ip || "—"}
                            </TableCell>
                            <TableCell className="min-w-[240px] max-w-[460px] pr-5 whitespace-normal break-words text-xs">
                              {ev.message || "—"}
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="bans" className="space-y-4">
          {!basicInfo.read_only && (
            <Card className="border-border">
              <CardHeader className="border-b px-4 py-2.5 sm:px-5">
                <CardTitle className="region-label flex items-center gap-2">
                  <ShieldAlert className="size-3.5 text-warn" />
                  <span>{diagI18n("banFormTitle")}</span>
                </CardTitle>
              </CardHeader>
              <CardContent className="p-4 sm:p-5">
                <form onSubmit={handleManualBan} className="space-y-3">
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <div className="space-y-1.5">
                      <Label
                        htmlFor="ban-ip-input"
                        className="text-xs font-medium text-muted-foreground"
                      >
                        {diagI18n("banIpLabel")}
                      </Label>
                      <Input
                        id="ban-ip-input"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="machine text-base sm:text-sm"
                        value={banIp}
                        onChange={(e) => setBanIp(e.target.value)}
                        placeholder="203.0.113.10"
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label
                        htmlFor="ban-duration-input"
                        className="text-xs font-medium text-muted-foreground"
                      >
                        {diagI18n("banDurationLabel")}
                      </Label>
                      <Input
                        id="ban-duration-input"
                        type="number"
                        min={1}
                        className="figure text-base sm:text-sm"
                        value={banDurationSecs}
                        onChange={(e) => setBanDurationSecs(e.target.value)}
                        placeholder="900"
                      />
                      <div className="flex flex-wrap items-center gap-1">
                        {DURATION_PRESETS.map((preset) => (
                          <button
                            key={preset.secs}
                            type="button"
                            onClick={() => setBanDurationSecs(preset.secs)}
                            className={cn(
                              "machine cursor-pointer rounded border px-1.5 py-0.5 text-[11px] transition-colors",
                              banDurationSecs === preset.secs
                                ? "border-primary/50 bg-primary/10 text-foreground"
                                : "border-border bg-surface-subtle text-muted-foreground hover:text-foreground",
                            )}
                          >
                            {preset.label}
                          </button>
                        ))}
                      </div>
                    </div>
                    <div className="space-y-1.5">
                      <Label
                        htmlFor="ban-reason-input"
                        className="text-xs font-medium text-muted-foreground"
                      >
                        {diagI18n("banReasonLabel")}
                      </Label>
                      <Input
                        id="ban-reason-input"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="text-base sm:text-sm"
                        value={banReason}
                        onChange={(e) => setBanReason(e.target.value)}
                        placeholder={diagI18n("banReasonPlaceholder")}
                      />
                    </div>
                  </div>
                  <div className="flex justify-end">
                    <Button
                      type="submit"
                      size="sm"
                      disabled={banning || !banIp.trim()}
                      className="cursor-pointer gap-1.5"
                    >
                      {banning ? (
                        <LoaderCircle className="size-3.5 animate-spin" />
                      ) : (
                        <Ban className="size-3.5" />
                      )}
                      {diagI18n("banSubmit")}
                    </Button>
                  </div>
                </form>
              </CardContent>
            </Card>
          )}

          <Card className="border-border">
            <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5 sm:px-5">
              <div className="flex items-center gap-2">
                <Ban className="size-3.5 text-down" />
                <CardTitle className="region-label">
                  {diagI18n("bansTitle")} ({bans.length.toLocaleString()})
                </CardTitle>
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-8 cursor-pointer gap-1.5 text-xs"
                disabled={loadingBans}
                onClick={() => void fetchBans()}
              >
                <RefreshCw
                  className={cn("size-3.5", loadingBans && "animate-spin")}
                />
                {diagI18n("refresh")}
              </Button>
            </CardHeader>
            <CardContent className="p-0">
              {!bansLoaded || (loadingBans && bans.length === 0) ? (
                <Loading className="p-5" />
              ) : bans.length === 0 ? (
                <p className="px-4 py-8 text-center text-sm text-muted-foreground">
                  {diagI18n("bansEmpty")}
                </p>
              ) : isMobile ? (
                <div className="divide-y divide-border">
                  {bans.map((entry) => (
                    <div key={entry.ip} className="space-y-2 px-4 py-3 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span
                          title={entry.ip}
                          className="machine min-w-0 flex-1 truncate font-medium text-foreground"
                        >
                          {entry.ip}
                        </span>
                        <Badge variant="outline" className="shrink-0">
                          {entry.source || "—"}
                        </Badge>
                      </div>
                      <p
                        title={entry.reason || undefined}
                        className="min-w-0 break-words text-secondary-foreground"
                      >
                        {entry.reason || "—"}
                      </p>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                        <span className="figure">
                          {diagI18n("banExpiresIn")}:{" "}
                          {formatRemainingSec(entry.expires_at, nowSec)} ·{" "}
                          {diagI18n("banHits")}: {entry.hits.toLocaleString()}
                        </span>
                        {!basicInfo.read_only && (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={Boolean(unbanningIp)}
                            className="h-7 cursor-pointer gap-1 px-2 text-[11px]"
                            onClick={() => void handleUnban(entry.ip)}
                          >
                            {unbanningIp === entry.ip ? (
                              <LoaderCircle className="size-3 animate-spin" />
                            ) : (
                              <ShieldCheck className="size-3" />
                            )}
                            {diagI18n("unban")}
                          </Button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="pl-5">
                          {diagI18n("colClientIp")}
                        </TableHead>
                        <TableHead>{diagI18n("banSource")}</TableHead>
                        <TableHead>{diagI18n("banReasonLabel")}</TableHead>
                        <TableHead className="figure text-right">
                          {diagI18n("banHits")}
                        </TableHead>
                        <TableHead>{diagI18n("banBannedAt")}</TableHead>
                        <TableHead>{diagI18n("banExpiresAt")}</TableHead>
                        {!basicInfo.read_only && (
                          <TableHead className="pr-5 text-right">
                            {diagI18n("colActions")}
                          </TableHead>
                        )}
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {bans.map((entry) => (
                        <TableRow key={entry.ip}>
                          <TableCell
                            className="machine max-w-[180px] truncate pl-5 font-medium"
                            title={entry.ip}
                          >
                            {entry.ip}
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline">
                              {entry.source || "—"}
                            </Badge>
                          </TableCell>
                          <TableCell
                            className="max-w-[260px] truncate text-xs"
                            title={entry.reason || undefined}
                          >
                            {entry.reason || "—"}
                          </TableCell>
                          <TableCell className="figure text-right font-mono text-xs">
                            {entry.hits.toLocaleString()}
                          </TableCell>
                          <TableCell className="figure font-mono text-xs whitespace-nowrap text-muted-foreground">
                            {formatEventTime(entry.banned_at)}
                          </TableCell>
                          <TableCell
                            className="figure font-mono text-xs whitespace-nowrap"
                            title={formatEventTime(entry.expires_at)}
                          >
                            {formatRemainingSec(entry.expires_at, nowSec)}
                          </TableCell>
                          {!basicInfo.read_only && (
                            <TableCell className="pr-5 text-right whitespace-nowrap">
                              <Button
                                type="button"
                                size="sm"
                                variant="outline"
                                disabled={Boolean(unbanningIp)}
                                className="h-7 cursor-pointer gap-1 px-2.5 text-xs"
                                onClick={() => void handleUnban(entry.ip)}
                              >
                                {unbanningIp === entry.ip ? (
                                  <LoaderCircle className="size-3 animate-spin" />
                                ) : (
                                  <ShieldCheck className="size-3" />
                                )}
                                {diagI18n("unban")}
                              </Button>
                            </TableCell>
                          )}
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </PageShell>
  );
}
