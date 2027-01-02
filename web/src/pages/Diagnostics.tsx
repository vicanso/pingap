import React from "react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import { goToLogin } from "@/routers";
import { BannedIpsTab } from "@/components/diagnostics/banned-ips-tab";
import { LiveRequestsTab } from "@/components/diagnostics/live-requests-tab";
import { RecentEventsTab } from "@/components/diagnostics/recent-events-tab";
import { RouteMatchTab } from "@/components/diagnostics/route-match-tab";
import { PageShell } from "@/components/page-shell";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useIsMobile } from "@/hooks/use-mobile";
import {
  buildCurlCommand,
  deriveSimulateTargetFromLiveEntry,
  matchesLiveFilter,
  mergeLiveRequestsBuffer,
  parseDiagnosticsTabParam,
  parseHeaderLines,
  parseSseChunkLines,
  type BanEntry,
  type EventKindFilter,
  type LiveRequestEntry,
  type RecentEventItem,
  type RouteMatchResponse,
  type SampleRateOption,
  type SseParseState,
} from "@/helpers/diagnostics";
import request from "@/helpers/request";
import { copyToClipboard, formatError } from "@/helpers/util";
import { useI18n } from "@/i18n";
import useBasicState from "@/states/basic";
import useConfigState from "@/states/config";
import {
  getLoginToken,
  getTotpSession,
  removeLoginToken,
} from "@/states/token";

export default function Diagnostics() {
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
  const activeTab = parseDiagnosticsTabParam(searchParams.get("tab"));

  const handleTabChange = (next: string) => {
    const parsed = parseDiagnosticsTabParam(next);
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
    if (serverParam) setServer(serverParam);
    if (methodParam) setMethod(methodParam);
    if (hostParam) setHost(hostParam);
    if (pathParam) setPath(pathParam);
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
        setLiveRequests((prev) => mergeLiveRequestsBuffer(prev, initial, 500));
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
        let parseState: SseParseState = { buffer: "", dataLines: [] };

        while (!controller.signal.aborted && mounted) {
          const { value, done } = await reader.read();
          const chunk = done
            ? decoder.decode()
            : decoder.decode(value, { stream: true });
          const parsed = parseSseChunkLines(chunk, parseState, done);
          parseState = parsed.state;
          if (parsed.entries.length > 0) {
            setLiveRequests((prev) =>
              mergeLiveRequestsBuffer(prev, parsed.entries, 500),
            );
          }
          if (done) {
            break;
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
    const target = deriveSimulateTargetFromLiveEntry(
      entry,
      serverNames,
      selectedServer,
    );
    if (target.server) {
      setServer(target.server);
    }
    setMethod(target.method);
    setHost(target.host);
    setPath(target.path);
    setQuery(target.query);
    setCookie("");
    setHeadersText("");
    handleTabChange("route-match");

    void executeRouteMatch({
      server: target.server || undefined,
      method: target.method,
      host: target.host.trim() || undefined,
      path: target.path,
      query: target.query || undefined,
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

        <TabsContent value="route-match">
          <RouteMatchTab
            isMobile={isMobile}
            serverNames={serverNames}
            selectedServer={selectedServer}
            method={method}
            host={host}
            path={path}
            query={query}
            cookie={cookie}
            headersText={headersText}
            simulating={simulating}
            autorunPending={autorunParam === "1"}
            simResult={simResult}
            onServerChange={setServer}
            onMethodChange={setMethod}
            onHostChange={setHost}
            onPathChange={setPath}
            onQueryChange={setQuery}
            onCookieChange={setCookie}
            onHeadersTextChange={setHeadersText}
            onSubmit={handleSimulate}
          />
        </TabsContent>

        <TabsContent value="live-requests">
          <LiveRequestsTab
            isMobile={isMobile}
            liveRequests={liveRequests}
            filteredLiveRequests={filteredLiveRequests}
            livePaused={livePaused}
            liveSampleRate={liveSampleRate}
            liveHost={liveHost}
            liveStatus={liveStatus}
            livePathPrefix={livePathPrefix}
            liveLocation={liveLocation}
            liveMethod={liveMethod}
            liveStreamState={liveStreamState}
            liveStreamError={liveStreamError}
            onSampleRateChange={setLiveSampleRate}
            onTogglePaused={() => setLivePaused((prev) => !prev)}
            onClear={() => setLiveRequests([])}
            onReconnect={() => setLiveReconnectSeq((n) => n + 1)}
            onHostChange={setLiveHost}
            onStatusChange={setLiveStatus}
            onPathPrefixChange={setLivePathPrefix}
            onLocationChange={setLiveLocation}
            onMethodChange={setLiveMethod}
            onSimulateFromLive={handleSimulateFromLive}
            onCopyCurl={(entry) => void handleCopyCurl(entry)}
          />
        </TabsContent>

        <TabsContent value="events">
          <RecentEventsTab
            isMobile={isMobile}
            kindFilter={kindFilter}
            autoRefresh={autoRefresh}
            loadingEvents={loadingEvents}
            eventsLoaded={eventsLoaded}
            events={events}
            eventsError={eventsError}
            onKindFilterChange={setKindFilter}
            onAutoRefreshChange={setAutoRefresh}
            onRefresh={() => void fetchEvents()}
          />
        </TabsContent>

        <TabsContent value="bans">
          <BannedIpsTab
            isMobile={isMobile}
            readOnly={basicInfo.read_only}
            bans={bans}
            loadingBans={loadingBans}
            bansLoaded={bansLoaded}
            banIp={banIp}
            banDurationSecs={banDurationSecs}
            banReason={banReason}
            banning={banning}
            unbanningIp={unbanningIp}
            nowSec={nowSec}
            onBanIpChange={setBanIp}
            onBanDurationChange={setBanDurationSecs}
            onBanReasonChange={setBanReason}
            onManualBan={handleManualBan}
            onRefreshBans={() => void fetchBans()}
            onUnban={(ip) => void handleUnban(ip)}
          />
        </TabsContent>
      </Tabs>
    </PageShell>
  );
}
