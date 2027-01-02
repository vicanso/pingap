import React from "react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import {
  ChevronRight,
  Database,
  Eraser,
  HardDrive,
  Info,
  LoaderCircle,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
  Zap,
} from "lucide-react";
import { LOCATIONS, PLUGINS } from "@/routers";
import { PageShell } from "@/components/page-shell";
import { Loading } from "@/components/loading";
import { HoldDeleteButton } from "@/components/hold-delete-button";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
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
import { formatError } from "@/helpers/util";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import useBasicState from "@/states/basic";
import { formatBytes } from "@/states/traffic";

interface CacheStorageRuntimeInfo {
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

interface CachePhaseCounts {
  hits: number;
  misses: number;
  stales: number;
  revalidated: number;
  expired: number;
  bypasses: number;
}

interface CacheBackendStatusItem {
  id: string;
  directory?: string;
  runtime: CacheStorageRuntimeInfo;
  meta_index_entries: number;
  phases: CachePhaseCounts;
  hit_rate_percent?: number;
  plugins: string[];
  locations: string[];
}

interface CachePluginSummary {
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

interface CacheStatusResponse {
  control_panel: boolean;
  cluster_purge_enabled: boolean;
  backends: CacheBackendStatusItem[];
  plugins: CachePluginSummary[];
}

interface CacheLookupEntryItem {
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

interface InspectedSliceGroup {
  slice_size: number;
  cached_indices: number[];
}

interface CacheLookupSliceInfo {
  backend_id: string;
  manifest_key: string;
  groups: InspectedSliceGroup[];
}

interface CacheLookupResponse {
  backend_initialized: boolean;
  computed_primary?: string;
  computed_key?: string;
  namespace: string;
  entries: CacheLookupEntryItem[];
  slices: CacheLookupSliceInfo[];
}

interface CachePurgeResponse {
  removed: number;
  broadcast: boolean;
}

type LookupMode = "url" | "key";
type PurgeMode = "url" | "prefix" | "tag" | "namespace" | "key" | "clear_all";

const MANUAL_SENTINEL = "__manual__";
const ALL_BACKENDS_SENTINEL = "__all__";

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

function formatDurationSeconds(secs: number): string {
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

function currentEpochSec(): number {
  return Math.floor(Date.now() / 1000);
}

function formatUnixSec(ts: number): string {
  if (!ts) {
    return "—";
  }
  return new Date(ts * 1000).toLocaleString();
}

function formatCompactIndices(indices: number[]): string {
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

function freshnessBadgeClass(freshness: CacheLookupEntryItem["freshness"]) {
  switch (freshness) {
    case "fresh":
      return "border-ok/35 bg-ok/15 text-ok";
    case "stale":
      return "border-warn/35 bg-warn/15 text-warn";
    default:
      return "border-down/35 bg-down/15 text-down";
  }
}

export default function Cache() {
  const cacheI18n = useI18n("cachePage");
  const i18n = useI18n();
  const [basicInfo] = useBasicState(useShallow((state) => [state.data]));
  const [searchParams, setSearchParams] = useSearchParams();
  const pluginParam = searchParams.get("plugin") || "";

  const [status, setStatus] = React.useState<CacheStatusResponse | null>(null);
  const [statusError, setStatusError] = React.useState<string | null>(null);
  const [loadingStatus, setLoadingStatus] = React.useState(true);
  const [autoRefresh, setAutoRefresh] = React.useState(false);
  const mountedRef = React.useRef(true);
  const inFlightStatusRef = React.useRef(false);
  const tabParam = searchParams.get("tab");
  const activeTab: "probe" | "purge" = tabParam === "purge" ? "purge" : "probe";

  // Shared context & probe state
  const [probePlugin, setProbePlugin] = React.useState<string>(MANUAL_SENTINEL);
  const [probeBackend, setProbeBackend] = React.useState<string>(
    ALL_BACKENDS_SENTINEL,
  );
  const [lookupMode, setLookupMode] = React.useState<LookupMode>("url");
  const [probeMethod, setProbeMethod] = React.useState<"GET" | "HEAD">("GET");
  const [probeUrl, setProbeUrl] = React.useState("");
  const [probeKey, setProbeKey] = React.useState("");
  const [probeNamespace, setProbeNamespace] = React.useState("");
  const [probeHeadersOpen, setProbeHeadersOpen] = React.useState(false);
  const [probeHeadersText, setProbeHeadersText] = React.useState("");
  const [probing, setProbing] = React.useState(false);
  const [probeResult, setProbeResult] =
    React.useState<CacheLookupResponse | null>(null);
  const [probeTimestampSec, setProbeTimestampSec] = React.useState(0);
  const [openHeadersKeys, setOpenHeadersKeys] = React.useState<
    Record<string, boolean>
  >({});

  // Purge tab state
  const [purgeMode, setPurgeMode] = React.useState<PurgeMode>("url");
  const [purgePlugin, setPurgePlugin] = React.useState<string>(MANUAL_SENTINEL);
  const [purgeBackend, setPurgeBackend] = React.useState<string>(
    ALL_BACKENDS_SENTINEL,
  );
  const [purgeUrl, setPurgeUrl] = React.useState("");
  const [purgeTag, setPurgeTag] = React.useState("");
  const [purgeNamespace, setPurgeNamespace] = React.useState("");
  const [purgeKey, setPurgeKey] = React.useState("");
  const [purging, setPurging] = React.useState(false);

  // Confirm dialogs (lifted outside menus per DESIGN.md)
  const [batchConfirmOpen, setBatchConfirmOpen] = React.useState(false);
  const [clearAllConfirmTarget, setClearAllConfirmTarget] = React.useState<{
    directory?: string;
    label: string;
  } | null>(null);

  const setActiveTab = React.useCallback(
    (nextTab: "probe" | "purge") => {
      if (nextTab === "probe") {
        setProbeTimestampSec(currentEpochSec());
      }
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.set("tab", nextTab);
          return next;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const fetchStatus = React.useCallback(
    async (options?: { silent?: boolean }) => {
      const silent = Boolean(options?.silent);
      if ((silent && document.hidden) || inFlightStatusRef.current) {
        return;
      }
      inFlightStatusRef.current = true;
      if (!silent) {
        setLoadingStatus(true);
      }
      try {
        const res = await request.get<CacheStatusResponse>("/cache/status");
        if (mountedRef.current) {
          setStatus(res.data);
          setStatusError(null);
        }
      } catch (err) {
        const msg = formatError(err);
        if (mountedRef.current) {
          setStatusError(msg);
          if (!silent) {
            toast.error(cacheI18n("fetchStatusFail"), {
              description: msg,
            });
          }
        }
      } finally {
        inFlightStatusRef.current = false;
        if (mountedRef.current && !silent) {
          setLoadingStatus(false);
        }
      }
    },
    [cacheI18n],
  );

  React.useEffect(() => {
    let active = true;
    void Promise.resolve().then(() => {
      if (active) {
        void fetchStatus();
      }
    });
    return () => {
      active = false;
    };
  }, [fetchStatus]);

  React.useEffect(() => {
    if (!status || !pluginParam) {
      return;
    }
    let active = true;
    const found = status.plugins.find((p) => p.name === pluginParam);
    void Promise.resolve().then(() => {
      if (!active) {
        return;
      }
      if (found) {
        setProbePlugin(found.name);
        setProbeBackend(found.backend_id);
        setProbeNamespace(found.namespace || "");
        setPurgePlugin(found.name);
        setPurgeBackend(found.backend_id);
        setPurgeNamespace(found.namespace || "");
      }
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.delete("plugin");
          return next;
        },
        { replace: true },
      );
    });
    return () => {
      active = false;
    };
  }, [status, pluginParam, setSearchParams]);

  React.useEffect(() => {
    if (
      activeTab !== "probe" ||
      !probeResult ||
      probeResult.entries.length === 0
    ) {
      return;
    }
    const timer = window.setInterval(() => {
      setProbeTimestampSec(currentEpochSec());
    }, 1000);
    return () => window.clearInterval(timer);
  }, [activeTab, probeResult]);

  React.useEffect(() => {
    if (!autoRefresh) {
      return;
    }
    const tick = () => {
      if (!document.hidden) {
        void fetchStatus({ silent: true });
      }
    };
    const timer = window.setInterval(tick, 5000);
    document.addEventListener("visibilitychange", tick);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [autoRefresh, fetchStatus]);

  const pluginOptions = React.useMemo(
    () => status?.plugins || [],
    [status?.plugins],
  );
  const backendOptions = React.useMemo(() => {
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
  }, [status?.backends, status?.plugins]);

  const handleSelectProbePlugin = (val: string) => {
    setProbePlugin(val);
    if (val === MANUAL_SENTINEL) {
      return;
    }
    const found = pluginOptions.find((p) => p.name === val);
    if (found) {
      setProbeBackend(found.backend_id);
      setProbeNamespace(found.namespace || "");
    }
  };

  const handleSelectPurgePlugin = (val: string) => {
    setPurgePlugin(val);
    if (val === MANUAL_SENTINEL) {
      return;
    }
    const found = pluginOptions.find((p) => p.name === val);
    if (found) {
      setPurgeBackend(found.backend_id);
      setPurgeNamespace(found.namespace || "");
    }
  };

  const runProbe = async (e?: React.FormEvent) => {
    if (e) {
      e.preventDefault();
    }
    if (probing || status?.control_panel) {
      return;
    }
    setProbing(true);
    try {
      const parsedHeaders = parseHeaderLines(probeHeadersText);
      const payload: Record<string, unknown> = {
        plugin: probePlugin === MANUAL_SENTINEL ? undefined : probePlugin,
        directory:
          probeBackend === ALL_BACKENDS_SENTINEL ? undefined : probeBackend,
        namespace: probeNamespace.trim() || undefined,
        method: probeMethod,
        headers:
          Object.keys(parsedHeaders).length > 0 ? parsedHeaders : undefined,
      };
      if (lookupMode === "url") {
        payload.url = probeUrl.trim();
      } else {
        payload.key = probeKey.trim();
      }
      const res = await request.post<CacheLookupResponse>(
        "/cache/lookup",
        payload,
      );
      setProbeResult(res.data);
      setProbeTimestampSec(currentEpochSec());
      setOpenHeadersKeys({});
    } catch (err) {
      toast.error(cacheI18n("probeFail"), {
        description: formatError(err),
      });
    } finally {
      setProbing(false);
    }
  };

  const executePurgePayload = async (payload: Record<string, unknown>) => {
    if (purging || basicInfo.read_only) {
      return;
    }
    setPurging(true);
    const toastId = toast.loading(cacheI18n("purging"));
    try {
      const res = await request.post<CachePurgeResponse>(
        "/cache/purge",
        payload,
      );
      const message =
        res.data.broadcast && status?.control_panel
          ? cacheI18n("purgeBroadcastSuccess")
          : cacheI18n("purgeSuccess", {
              total: res.data.removed.toLocaleString(),
            });
      toast.success(message, { id: toastId });
      await fetchStatus();
      return res.data;
    } catch (err) {
      toast.error(cacheI18n("purgeFail"), {
        id: toastId,
        description: formatError(err),
      });
      return null;
    } finally {
      setPurging(false);
    }
  };

  const handlePurgeSingleHit = async (entry: CacheLookupEntryItem) => {
    const res = await executePurgePayload({
      directory: entry.backend_id,
      namespace: entry.namespace || undefined,
      key: entry.key,
    });
    if (res) {
      await runProbe();
    }
  };

  const buildCurrentPurgePayload = (): Record<string, unknown> => {
    const base: Record<string, unknown> = {
      plugin: purgePlugin === MANUAL_SENTINEL ? undefined : purgePlugin,
      directory:
        purgeBackend === ALL_BACKENDS_SENTINEL ? undefined : purgeBackend,
    };
    switch (purgeMode) {
      case "url":
      case "prefix":
        base.url = purgeUrl.trim();
        if (purgeNamespace.trim()) {
          base.namespace = purgeNamespace.trim();
        }
        break;
      case "tag":
        base.tag = purgeTag.trim();
        if (purgeNamespace.trim()) {
          base.namespace = purgeNamespace.trim();
        }
        break;
      case "namespace":
        base.namespace = purgeNamespace.trim();
        break;
      case "key":
        base.key = purgeKey.trim();
        if (purgeNamespace.trim()) {
          base.namespace = purgeNamespace.trim();
        }
        break;
      case "clear_all":
        base.clear_all = true;
        break;
    }
    return base;
  };

  const targetBackendLabel =
    purgeBackend === ALL_BACKENDS_SENTINEL
      ? cacheI18n("allBackends")
      : purgeBackend;

  const handleSubmitPurge = async (e: React.FormEvent) => {
    e.preventDefault();
    if (basicInfo.read_only || purging) {
      return;
    }
    if (purgeMode === "clear_all") {
      setClearAllConfirmTarget({
        directory:
          purgeBackend === ALL_BACKENDS_SENTINEL ? undefined : purgeBackend,
        label: targetBackendLabel,
      });
      return;
    }
    if (
      purgeMode === "prefix" ||
      purgeMode === "tag" ||
      purgeMode === "namespace"
    ) {
      setBatchConfirmOpen(true);
      return;
    }
    await executePurgePayload(buildCurrentPurgePayload());
  };

  const confirmScopeLabel = () => {
    switch (purgeMode) {
      case "prefix":
        return {
          scope: cacheI18n("purgeModePrefixUrl"),
          value: purgeUrl.trim(),
        };
      case "tag":
        return { scope: cacheI18n("purgeModeTag"), value: purgeTag.trim() };
      case "namespace":
        return {
          scope: cacheI18n("purgeModeNamespace"),
          value: purgeNamespace.trim(),
        };
      default:
        return { scope: "", value: "" };
    }
  };

  const canPurgeInCurrentMode =
    !basicInfo.read_only &&
    (!status?.control_panel || Boolean(status?.cluster_purge_enabled));
  const isMemoryTargetOnly = purgeBackend === "memory://";
  const showEmptyGuide =
    status !== null &&
    status.backends.length === 0 &&
    status.plugins.length === 0;

  return (
    <PageShell
      title={cacheI18n("title")}
      description={cacheI18n("description")}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          {status && (
            <div className="inline-flex h-8 items-center gap-2 rounded-md border border-border bg-card px-2.5 text-xs text-secondary-foreground">
              <span
                className={
                  status.cluster_purge_enabled
                    ? "size-1.5 shrink-0 rounded-full bg-ok"
                    : "size-1.5 shrink-0 rounded-full bg-muted-foreground"
                }
              />
              <span>
                {status.cluster_purge_enabled
                  ? cacheI18n("clusterSyncActive")
                  : cacheI18n("clusterSyncStandalone")}
              </span>
            </div>
          )}
          <div className="inline-flex h-8 items-center gap-2 rounded-md border border-border bg-card px-2.5">
            <Switch
              id="cache-auto-refresh"
              size="sm"
              checked={autoRefresh}
              onCheckedChange={setAutoRefresh}
              className="cursor-pointer"
            />
            <Label
              htmlFor="cache-auto-refresh"
              className="cursor-pointer text-xs font-normal text-secondary-foreground"
            >
              {cacheI18n("autoRefresh")}
            </Label>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void fetchStatus()}
            disabled={loadingStatus}
            className="cursor-pointer"
          >
            {loadingStatus ? (
              <LoaderCircle className="size-3.5 animate-spin" />
            ) : (
              <RefreshCw className="size-3.5" />
            )}
            {cacheI18n("refresh")}
          </Button>
        </div>
      }
    >
      <div className="space-y-6">
        {status?.control_panel && (
          <Card className="border-warn/40 bg-warn/5">
            <CardContent className="flex items-start gap-3 p-4">
              <Info className="mt-0.5 size-4 shrink-0 text-warn" />
              <div className="min-w-0 space-y-1 text-sm">
                <p className="font-medium text-foreground">
                  {cacheI18n("cpTitle")}
                </p>
                <p className="text-muted-foreground">
                  {cacheI18n("cpDescription")}
                </p>
                <p className="text-xs text-muted-foreground">
                  {status.cluster_purge_enabled
                    ? cacheI18n("cpBroadcastReady")
                    : cacheI18n("cpNoBroadcast")}
                </p>
              </div>
            </CardContent>
          </Card>
        )}

        {!status && statusError ? (
          <Card className="border-down/40 bg-down/5">
            <CardContent className="flex flex-col items-start justify-between gap-4 p-5 sm:flex-row sm:items-center">
              <div className="flex min-w-0 items-start gap-3">
                <ShieldAlert className="mt-0.5 size-5 shrink-0 text-down" />
                <div className="min-w-0 space-y-1 text-sm">
                  <p className="font-medium text-foreground">
                    {cacheI18n("fetchStatusFail")}
                  </p>
                  <p className="break-words text-xs text-muted-foreground">
                    {statusError}
                  </p>
                </div>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="shrink-0 cursor-pointer gap-1.5"
                disabled={loadingStatus}
                onClick={() => void fetchStatus()}
              >
                {loadingStatus ? (
                  <LoaderCircle className="size-3.5 animate-spin" />
                ) : (
                  <RefreshCw className="size-3.5" />
                )}
                {i18n("retry")}
              </Button>
            </CardContent>
          </Card>
        ) : showEmptyGuide ? (
          <Card className="border-border">
            <CardContent className="flex flex-col items-start justify-between gap-4 p-6 sm:flex-row sm:items-center">
              <div className="min-w-0 space-y-1">
                <p className="text-base font-medium">
                  {cacheI18n("emptyTitle")}
                </p>
                <p className="text-sm text-muted-foreground">
                  {cacheI18n("emptyDescription")}
                </p>
              </div>
              {!basicInfo.read_only && (
                <Button asChild size="sm" className="shrink-0">
                  <Link to={`${PLUGINS}?name=*`}>
                    {cacheI18n("createCachePlugin")}
                  </Link>
                </Button>
              )}
            </CardContent>
          </Card>
        ) : (
          <Card className="border-border">
            <CardHeader className="flex flex-row items-center justify-between gap-2 border-b px-4 py-2.5 sm:px-5">
              <CardTitle className="region-label flex items-center gap-2">
                <Database className="size-3.5 text-primary" />
                <span>{cacheI18n("backendsTitle")}</span>
              </CardTitle>
              {status && status.backends.length > 0 && (
                <span className="figure text-xs text-muted-foreground">
                  {status.backends.length}
                </span>
              )}
            </CardHeader>
            <CardContent className="p-0">
              {statusError && (
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-down/30 bg-down/5 px-4 py-2 text-xs">
                  <div className="flex min-w-0 items-center gap-2 text-down">
                    <ShieldAlert className="size-3.5 shrink-0" />
                    <span className="min-w-0 truncate" title={statusError}>
                      {cacheI18n("fetchStatusFail")}: {statusError}
                    </span>
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-6 cursor-pointer px-2 text-xs"
                    disabled={loadingStatus}
                    onClick={() => void fetchStatus()}
                  >
                    {i18n("retry")}
                  </Button>
                </div>
              )}
              {loadingStatus && !status ? (
                <Loading className="p-5" />
              ) : !status || status.backends.length === 0 ? (
                <p className="px-5 py-8 text-center text-sm text-muted-foreground">
                  {cacheI18n("noActiveBackends")}
                </p>
              ) : (
                <>
                  <div className="hidden md:block">
                    <Table className="table-fixed">
                      <colgroup>
                        <col className="w-[23%]" />
                        <col className="w-[16%]" />
                        <col className="w-[24%]" />
                        <col className="w-[14%]" />
                        <col className="w-[13%]" />
                        <col className="w-[10%]" />
                      </colgroup>
                      <TableHeader>
                        <TableRow>
                          <TableHead className="pl-5">
                            {cacheI18n("colBackend")}
                          </TableHead>
                          <TableHead>{cacheI18n("colUsage")}</TableHead>
                          <TableHead>{cacheI18n("colHitRate")}</TableHead>
                          <TableHead>{cacheI18n("colIoIndex")}</TableHead>
                          <TableHead>{cacheI18n("colBindings")}</TableHead>
                          <TableHead className="pr-5 text-right">
                            {cacheI18n("colActions")}
                          </TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {status.backends.map((backend) => {
                          const isMem = backend.runtime.kind === "memory";
                          const usedLabel = isMem
                            ? `Max ${formatBytes(backend.runtime.max_size_bytes)}`
                            : `${formatBytes(backend.runtime.current_size_bytes || 0)} / ${
                                backend.runtime.max_size_bytes > 0
                                  ? formatBytes(backend.runtime.max_size_bytes)
                                  : cacheI18n("unlimited")
                              }`;
                          return (
                            <TableRow key={backend.id}>
                              <TableCell className="min-w-0 pl-5">
                                <div className="flex min-w-0 items-center gap-2">
                                  {isMem ? (
                                    <Zap className="size-3.5 shrink-0 text-primary" />
                                  ) : (
                                    <HardDrive className="size-3.5 shrink-0 text-primary" />
                                  )}
                                  <span
                                    className="machine min-w-0 truncate text-xs font-medium"
                                    title={backend.id}
                                  >
                                    {backend.id}
                                  </span>
                                </div>
                                <div className="mt-1 flex flex-wrap gap-1">
                                  <Badge
                                    variant="outline"
                                    className="text-[10px]"
                                  >
                                    {isMem
                                      ? `${cacheI18n("memoryBackend")}${backend.runtime.mode ? ` · ${backend.runtime.mode}` : ""}`
                                      : cacheI18n("fileBackend")}
                                  </Badge>
                                  {backend.runtime.hot_cache_max_bytes && (
                                    <Badge
                                      variant="secondary"
                                      className="text-[10px]"
                                    >
                                      {cacheI18n("hotLayer", {
                                        size: formatBytes(
                                          backend.runtime.hot_cache_max_bytes,
                                        ),
                                      })}
                                    </Badge>
                                  )}
                                  {backend.runtime.size_scan_pending && (
                                    <Badge
                                      variant="secondary"
                                      className="text-[10px]"
                                    >
                                      {cacheI18n("scanPending")}
                                    </Badge>
                                  )}
                                  {backend.runtime.evicting && (
                                    <Badge
                                      variant="secondary"
                                      className="text-[10px]"
                                    >
                                      {cacheI18n("evictingNow")}
                                    </Badge>
                                  )}
                                </div>
                              </TableCell>
                              <TableCell>
                                <div className="figure text-xs font-medium">
                                  {usedLabel}
                                </div>
                                {backend.runtime.evictions !== undefined && (
                                  <div className="figure mt-0.5 text-[11px] text-muted-foreground">
                                    {cacheI18n("evictions", {
                                      total:
                                        backend.runtime.evictions.toLocaleString(),
                                    })}
                                  </div>
                                )}
                              </TableCell>
                              <TableCell>
                                <div className="figure text-xs font-semibold">
                                  {backend.hit_rate_percent !== undefined ? (
                                    <span
                                      className={
                                        backend.hit_rate_percent >= 50
                                          ? "text-ok"
                                          : "text-warn"
                                      }
                                    >
                                      {backend.hit_rate_percent.toFixed(2)}%
                                    </span>
                                  ) : (
                                    <span className="text-muted-foreground">
                                      {cacheI18n("noLookupsYet")}
                                    </span>
                                  )}
                                </div>
                                <div className="figure mt-0.5 text-[11px] text-muted-foreground">
                                  {cacheI18n("phasesSummary", {
                                    hit: backend.phases.hits.toLocaleString(),
                                    miss: backend.phases.misses.toLocaleString(),
                                    stale:
                                      backend.phases.stales.toLocaleString(),
                                    reval:
                                      backend.phases.revalidated.toLocaleString(),
                                    bypass:
                                      backend.phases.bypasses.toLocaleString(),
                                  })}
                                </div>
                              </TableCell>
                              <TableCell>
                                <div className="figure text-xs">
                                  {cacheI18n("metaIndex", {
                                    total:
                                      backend.meta_index_entries.toLocaleString(),
                                  })}
                                </div>
                                {backend.runtime.reading !== undefined && (
                                  <div className="figure mt-0.5 text-[11px] text-muted-foreground">
                                    {cacheI18n("readingWriting", {
                                      reading:
                                        backend.runtime.reading.toLocaleString(),
                                      writing: (
                                        backend.runtime.writing || 0
                                      ).toLocaleString(),
                                    })}
                                  </div>
                                )}
                              </TableCell>
                              <TableCell className="min-w-0">
                                <div className="flex flex-wrap gap-1">
                                  {backend.plugins.map((name) => (
                                    <Link
                                      key={`p:${name}`}
                                      to={`${PLUGINS}?name=${encodeURIComponent(name)}`}
                                      title={name}
                                      className="machine max-w-full truncate rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-primary hover:underline"
                                    >
                                      {name}
                                    </Link>
                                  ))}
                                  {backend.locations.map((loc) => (
                                    <Link
                                      key={`l:${loc}`}
                                      to={`${LOCATIONS}?name=${encodeURIComponent(loc)}`}
                                      title={loc}
                                      className="machine max-w-full truncate rounded border border-border bg-muted/50 px-1.5 py-0.5 text-[11px] text-foreground hover:underline"
                                    >
                                      @{loc}
                                    </Link>
                                  ))}
                                </div>
                              </TableCell>
                              <TableCell className="pr-5 text-right">
                                <div className="flex justify-end gap-1">
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="sm"
                                    onClick={() => {
                                      setProbeBackend(backend.id);
                                      setActiveTab("probe");
                                    }}
                                    className="h-7 cursor-pointer px-2 text-xs"
                                  >
                                    {cacheI18n("probeBackend")}
                                  </Button>
                                  {canPurgeInCurrentMode && (
                                    <Button
                                      type="button"
                                      variant="ghost"
                                      size="sm"
                                      onClick={() =>
                                        setClearAllConfirmTarget({
                                          directory: backend.id,
                                          label: backend.id,
                                        })
                                      }
                                      className="h-7 cursor-pointer px-2 text-xs text-destructive hover:text-destructive"
                                    >
                                      {cacheI18n("clearBackend")}
                                    </Button>
                                  )}
                                </div>
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                  </div>

                  <div className="divide-y divide-border md:hidden">
                    {status.backends.map((backend) => {
                      const isMem = backend.runtime.kind === "memory";
                      return (
                        <div
                          key={`m:${backend.id}`}
                          className="space-y-2 px-4 py-3.5"
                        >
                          <div className="flex items-start justify-between gap-2">
                            <div className="min-w-0">
                              <p
                                className="machine truncate text-xs font-medium"
                                title={backend.id}
                              >
                                {backend.id}
                              </p>
                              <p className="mt-0.5 text-[11px] text-muted-foreground">
                                {isMem
                                  ? cacheI18n("memoryBackend")
                                  : cacheI18n("fileBackend")}
                              </p>
                            </div>
                            <span className="figure shrink-0 text-xs font-semibold">
                              {backend.hit_rate_percent !== undefined
                                ? `${backend.hit_rate_percent.toFixed(2)}%`
                                : "—"}
                            </span>
                          </div>
                          <div className="figure flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
                            <span>
                              {isMem
                                ? `Max ${formatBytes(backend.runtime.max_size_bytes)}`
                                : `${formatBytes(backend.runtime.current_size_bytes || 0)} / ${
                                    backend.runtime.max_size_bytes > 0
                                      ? formatBytes(
                                          backend.runtime.max_size_bytes,
                                        )
                                      : cacheI18n("unlimited")
                                  }`}
                            </span>
                            <span>
                              {cacheI18n("metaIndex", {
                                total:
                                  backend.meta_index_entries.toLocaleString(),
                              })}
                            </span>
                          </div>
                          <div className="flex flex-wrap gap-1.5 pt-1">
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() => {
                                setProbeBackend(backend.id);
                                setActiveTab("probe");
                              }}
                              className="h-7 cursor-pointer px-2.5 text-xs"
                            >
                              {cacheI18n("probeBackend")}
                            </Button>
                            {canPurgeInCurrentMode && (
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                onClick={() =>
                                  setClearAllConfirmTarget({
                                    directory: backend.id,
                                    label: backend.id,
                                  })
                                }
                                className="h-7 cursor-pointer px-2.5 text-xs text-destructive"
                              >
                                {cacheI18n("clearBackend")}
                              </Button>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </>
              )}
            </CardContent>
          </Card>
        )}

        <Tabs
          value={activeTab}
          onValueChange={(val) => setActiveTab(val as "probe" | "purge")}
          className="space-y-4"
        >
          <TabsList className="grid w-full grid-cols-2 sm:inline-flex sm:w-fit">
            <TabsTrigger value="probe" className="cursor-pointer px-4">
              {cacheI18n("tabProbe")}
            </TabsTrigger>
            <TabsTrigger value="purge" className="cursor-pointer px-4">
              {cacheI18n("tabPurge")}
            </TabsTrigger>
          </TabsList>

          <TabsContent value="probe" className="space-y-4">
            <Card className="border-border">
              <CardHeader className="border-b px-4 py-2.5 sm:px-5">
                <CardTitle className="region-label flex items-center gap-2">
                  <Search className="size-3.5 text-primary" />
                  <span>{cacheI18n("probeTitle")}</span>
                </CardTitle>
              </CardHeader>
              <CardContent className="p-4 sm:p-5">
                <form onSubmit={runProbe} className="space-y-4">
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                    <div className="space-y-2">
                      <Label className="text-[13px] font-medium text-muted-foreground">
                        {cacheI18n("pluginContext")}
                      </Label>
                      <Select
                        value={probePlugin}
                        onValueChange={handleSelectProbePlugin}
                      >
                        <SelectTrigger className="w-full cursor-pointer">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value={MANUAL_SENTINEL}>
                            {cacheI18n("pluginContextManual")}
                          </SelectItem>
                          {pluginOptions.map((p) => (
                            <SelectItem key={p.name} value={p.name}>
                              {p.name}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>

                    <div className="space-y-2">
                      <Label className="text-[13px] font-medium text-muted-foreground">
                        {cacheI18n("targetBackend")}
                      </Label>
                      <Select
                        value={probeBackend}
                        onValueChange={setProbeBackend}
                      >
                        <SelectTrigger className="w-full cursor-pointer">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value={ALL_BACKENDS_SENTINEL}>
                            {cacheI18n("allBackends")}
                          </SelectItem>
                          {backendOptions.map((b) => (
                            <SelectItem key={b.id} value={b.id}>
                              {b.label}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>

                    <div className="space-y-2">
                      <Label className="text-[13px] font-medium text-muted-foreground">
                        {cacheI18n("lookupMode")}
                      </Label>
                      <Select
                        value={lookupMode}
                        onValueChange={(val) =>
                          setLookupMode(val as LookupMode)
                        }
                      >
                        <SelectTrigger className="w-full cursor-pointer">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="url">
                            {cacheI18n("modeUrl")}
                          </SelectItem>
                          <SelectItem value="key">
                            {cacheI18n("modeKey")}
                          </SelectItem>
                        </SelectContent>
                      </Select>
                    </div>

                    <div className="space-y-2">
                      <Label
                        htmlFor="probe-namespace"
                        className="text-[13px] font-medium text-muted-foreground"
                      >
                        {cacheI18n("namespaceLabel")}
                      </Label>
                      <Input
                        id="probe-namespace"
                        value={probeNamespace}
                        onChange={(e) => setProbeNamespace(e.target.value)}
                        placeholder={cacheI18n("namespacePlaceholder")}
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                      />
                    </div>
                  </div>

                  {lookupMode === "url" ? (
                    <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
                      <div className="space-y-2">
                        <Label className="text-[13px] font-medium text-muted-foreground">
                          {cacheI18n("methodLabel")}
                        </Label>
                        <Select
                          value={probeMethod}
                          onValueChange={(val) =>
                            setProbeMethod(val as "GET" | "HEAD")
                          }
                        >
                          <SelectTrigger className="w-full cursor-pointer">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="GET">GET</SelectItem>
                            <SelectItem value="HEAD">HEAD</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      <div className="space-y-2 sm:col-span-3">
                        <Label
                          htmlFor="probe-url"
                          className="text-[13px] font-medium text-muted-foreground"
                        >
                          {cacheI18n("urlLabel")}
                        </Label>
                        <Input
                          id="probe-url"
                          value={probeUrl}
                          onChange={(e) => setProbeUrl(e.target.value)}
                          placeholder={cacheI18n("urlPlaceholder")}
                          autoCapitalize="none"
                          autoCorrect="off"
                          spellCheck={false}
                          enterKeyHint="search"
                          className="machine"
                        />
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      <Label
                        htmlFor="probe-key"
                        className="text-[13px] font-medium text-muted-foreground"
                      >
                        {cacheI18n("keyLabel")}
                      </Label>
                      <Input
                        id="probe-key"
                        value={probeKey}
                        onChange={(e) => setProbeKey(e.target.value)}
                        placeholder={cacheI18n("keyPlaceholder")}
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        enterKeyHint="search"
                        className="machine"
                      />
                    </div>
                  )}

                  {lookupMode === "url" && (
                    <div className="space-y-2">
                      <button
                        type="button"
                        onClick={() => setProbeHeadersOpen((v) => !v)}
                        className="inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                      >
                        <ChevronRight
                          className={cn(
                            "size-3.5 transition-transform duration-150 ease-out",
                            probeHeadersOpen && "rotate-90",
                          )}
                        />
                        {cacheI18n("headersToggle")}
                      </button>
                      {probeHeadersOpen && (
                        <div className="space-y-2">
                          <Label
                            htmlFor="probe-headers"
                            className="text-[13px] font-medium text-muted-foreground"
                          >
                            {cacheI18n("headersLabel")}
                          </Label>
                          <Textarea
                            id="probe-headers"
                            rows={3}
                            value={probeHeadersText}
                            onChange={(e) =>
                              setProbeHeadersText(e.target.value)
                            }
                            placeholder={cacheI18n("headersPlaceholder")}
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            className="machine"
                          />
                        </div>
                      )}
                    </div>
                  )}

                  <div className="flex items-center justify-end border-t border-border-subtle pt-4">
                    <Button
                      type="submit"
                      disabled={
                        probing ||
                        Boolean(status?.control_panel) ||
                        (lookupMode === "url"
                          ? !probeUrl.trim()
                          : !probeKey.trim())
                      }
                      className="cursor-pointer"
                    >
                      {probing ? (
                        <LoaderCircle className="size-4 animate-spin" />
                      ) : (
                        <Search className="size-4" />
                      )}
                      {probing ? cacheI18n("probing") : cacheI18n("runProbe")}
                    </Button>
                  </div>
                </form>
              </CardContent>
            </Card>

            {probeResult && (
              <div className="space-y-4">
                <Card className="border-border">
                  <CardContent className="space-y-2.5 p-4 text-xs sm:px-5">
                    {probeResult.computed_primary && (
                      <div className="flex min-w-0 flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
                        <span className="shrink-0 text-muted-foreground">
                          {cacheI18n("computedPrimary")}
                        </span>
                        <span
                          className="machine min-w-0 break-all font-medium"
                          title={probeResult.computed_primary}
                        >
                          {probeResult.computed_primary}
                        </span>
                      </div>
                    )}
                    {probeResult.computed_key && (
                      <div className="flex min-w-0 flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
                        <span className="shrink-0 text-muted-foreground">
                          {cacheI18n("computedKey")}
                        </span>
                        <span
                          className="machine min-w-0 break-all font-medium"
                          title={probeResult.computed_key}
                        >
                          {probeResult.computed_key}
                        </span>
                      </div>
                    )}
                    {!probeResult.backend_initialized ? (
                      <p className="text-muted-foreground">
                        {cacheI18n("backendUninitialized")}
                      </p>
                    ) : probeResult.entries.length === 0 &&
                      probeResult.slices.length === 0 ? (
                      <p className="text-muted-foreground">
                        {cacheI18n("probeMiss")}
                      </p>
                    ) : (
                      <p className="font-medium text-foreground">
                        {cacheI18n("probeHitsCount", {
                          total: probeResult.entries.length.toLocaleString(),
                        })}
                      </p>
                    )}
                  </CardContent>
                </Card>

                {probeResult.slices.map((sliceInfo) => (
                  <Card
                    key={`${sliceInfo.backend_id}:${sliceInfo.manifest_key}`}
                    className="border-border"
                  >
                    <CardHeader className="border-b px-4 py-2.5 sm:px-5">
                      <CardTitle className="region-label">
                        {cacheI18n("sliceManifestTitle")}
                      </CardTitle>
                    </CardHeader>
                    <CardContent className="space-y-1.5 p-4 text-xs sm:px-5">
                      <p
                        className="machine truncate text-muted-foreground"
                        title={`${sliceInfo.backend_id} · ${sliceInfo.manifest_key}`}
                      >
                        {sliceInfo.backend_id} · {sliceInfo.manifest_key}
                      </p>
                      {sliceInfo.groups.map((g) => (
                        <p key={g.slice_size} className="machine">
                          {cacheI18n("sliceChunks", {
                            size: formatBytes(g.slice_size),
                            total: g.cached_indices.length.toLocaleString(),
                            ranges: formatCompactIndices(g.cached_indices),
                          })}
                        </p>
                      ))}
                    </CardContent>
                  </Card>
                ))}

                {probeResult.entries.map((entry) => {
                  const remainingSec = entry.fresh_until - probeTimestampSec;
                  const entryId = `${entry.backend_id}:${entry.namespace}:${entry.key}`;
                  const headersExpanded = Boolean(openHeadersKeys[entryId]);
                  return (
                    <Card key={entryId} className="border-border">
                      <CardHeader className="border-b px-4 py-3 sm:px-5">
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="min-w-0 space-y-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Badge
                                variant="outline"
                                className={freshnessBadgeClass(entry.freshness)}
                              >
                                {entry.freshness === "fresh"
                                  ? cacheI18n("freshnessFresh")
                                  : entry.freshness === "stale"
                                    ? cacheI18n("freshnessStale")
                                    : cacheI18n("freshnessExpired")}
                              </Badge>
                              <Badge variant="secondary">
                                {entry.storage_tier === "memory"
                                  ? cacheI18n("tierMemory")
                                  : cacheI18n("tierDisk")}
                              </Badge>
                              <Badge variant="outline" className="figure">
                                {cacheI18n("statusLabel")} {entry.status}
                              </Badge>
                              {entry.has_variance && (
                                <Badge variant="outline">
                                  {cacheI18n("varyVariant")}
                                </Badge>
                              )}
                              {entry.stale_while_revalidate_secs > 0 && (
                                <Badge variant="outline" className="figure">
                                  {cacheI18n("swrWindow", {
                                    secs: entry.stale_while_revalidate_secs,
                                  })}
                                </Badge>
                              )}
                              {entry.stale_if_error_secs > 0 && (
                                <Badge variant="outline" className="figure">
                                  {cacheI18n("staleIfErrorWindow", {
                                    secs: entry.stale_if_error_secs,
                                  })}
                                </Badge>
                              )}
                            </div>
                            <p
                              className="machine truncate text-xs text-muted-foreground"
                              title={entry.primary || entry.key}
                            >
                              {entry.primary || entry.key}
                            </p>
                          </div>
                          {!basicInfo.read_only && (
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              disabled={purging}
                              onClick={() => void handlePurgeSingleHit(entry)}
                              className="cursor-pointer text-destructive hover:text-destructive"
                            >
                              <Trash2 className="size-3.5" />
                              {cacheI18n("purgeThisEntry")}
                            </Button>
                          )}
                        </div>
                      </CardHeader>
                      <CardContent className="space-y-3 p-4 text-xs sm:p-5">
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
                          <div className="min-w-0">
                            <span className="text-muted-foreground">
                              {cacheI18n("colBackend")}:{" "}
                            </span>
                            <span
                              className="machine block truncate font-medium"
                              title={entry.backend_id}
                            >
                              {entry.backend_id}
                            </span>
                          </div>
                          <div>
                            <span className="text-muted-foreground">
                              {cacheI18n("bodySize")}:{" "}
                            </span>
                            <span className="figure block font-medium">
                              {formatBytes(entry.body_size)} (
                              {entry.body_size.toLocaleString()} B)
                            </span>
                          </div>
                          <div>
                            <span className="text-muted-foreground">
                              {cacheI18n("ttlRemaining")}:{" "}
                            </span>
                            <span className="figure block font-medium">
                              {remainingSec >= 0
                                ? formatDurationSeconds(remainingSec)
                                : cacheI18n("ttlExpired", {
                                    ago: formatDurationSeconds(-remainingSec),
                                  })}
                            </span>
                          </div>
                          <div>
                            <span className="text-muted-foreground">
                              {cacheI18n("freshUntil")}:{" "}
                            </span>
                            <span className="figure block font-medium">
                              {formatUnixSec(entry.fresh_until)}
                            </span>
                          </div>
                        </div>

                        {entry.tags.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="text-muted-foreground">
                              Cache-Tag:
                            </span>
                            {entry.tags.map((t) => (
                              <Badge
                                key={t}
                                variant="secondary"
                                className="machine text-[11px]"
                              >
                                {t}
                              </Badge>
                            ))}
                          </div>
                        )}

                        <div className="space-y-1.5">
                          <button
                            type="button"
                            onClick={() =>
                              setOpenHeadersKeys((prev) => ({
                                ...prev,
                                [entryId]: !prev[entryId],
                              }))
                            }
                            className="inline-flex cursor-pointer items-center gap-1.5 font-medium text-muted-foreground transition-colors hover:text-foreground"
                          >
                            <ChevronRight
                              className={cn(
                                "size-3.5 transition-transform duration-150 ease-out",
                                headersExpanded && "rotate-90",
                              )}
                            />
                            {cacheI18n("responseHeaders", {
                              total: entry.headers.length.toLocaleString(),
                            })}
                          </button>
                          {headersExpanded && (
                            <div className="max-h-60 overflow-y-auto overscroll-contain rounded-md border border-border">
                              <Table>
                                <TableHeader>
                                  <TableRow>
                                    <TableHead className="w-1/3">
                                      {cacheI18n("headerName")}
                                    </TableHead>
                                    <TableHead>
                                      {cacheI18n("headerValue")}
                                    </TableHead>
                                  </TableRow>
                                </TableHeader>
                                <TableBody>
                                  {entry.headers.map(([hName, hVal], idx) => (
                                    <TableRow key={`${hName}:${idx}`}>
                                      <TableCell className="machine text-[11px] font-medium">
                                        {hName}
                                      </TableCell>
                                      <TableCell className="machine whitespace-normal break-all text-[11px]">
                                        {hVal}
                                      </TableCell>
                                    </TableRow>
                                  ))}
                                </TableBody>
                              </Table>
                            </div>
                          )}
                        </div>
                      </CardContent>
                    </Card>
                  );
                })}
              </div>
            )}
          </TabsContent>

          <TabsContent value="purge" className="space-y-4">
            <Card className="border-border">
              <CardHeader className="border-b px-4 py-2.5 sm:px-5">
                <CardTitle className="region-label flex items-center gap-2">
                  <Eraser className="size-3.5 text-primary" />
                  <span>{cacheI18n("purgeTitle")}</span>
                </CardTitle>
              </CardHeader>
              <CardContent className="p-4 sm:p-5">
                {basicInfo.read_only ? (
                  <div className="flex items-center gap-2 rounded-md border border-border bg-muted/40 p-4 text-sm text-muted-foreground">
                    <ShieldAlert className="size-4 shrink-0" />
                    <span>{cacheI18n("purgeReadOnly")}</span>
                  </div>
                ) : (
                  <form onSubmit={handleSubmitPurge} className="space-y-4">
                    <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                      <div className="space-y-2">
                        <Label className="text-[13px] font-medium text-muted-foreground">
                          {cacheI18n("purgeMode")}
                        </Label>
                        <Select
                          value={purgeMode}
                          onValueChange={(val) =>
                            setPurgeMode(val as PurgeMode)
                          }
                        >
                          <SelectTrigger className="w-full cursor-pointer">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="url">
                              {cacheI18n("purgeModeExactUrl")}
                            </SelectItem>
                            <SelectItem value="prefix">
                              {cacheI18n("purgeModePrefixUrl")}
                            </SelectItem>
                            <SelectItem value="tag">
                              {cacheI18n("purgeModeTag")}
                            </SelectItem>
                            <SelectItem value="namespace">
                              {cacheI18n("purgeModeNamespace")}
                            </SelectItem>
                            <SelectItem value="key">
                              {cacheI18n("purgeModeKey")}
                            </SelectItem>
                            <SelectItem value="clear_all">
                              {cacheI18n("purgeModeClearAll")}
                            </SelectItem>
                          </SelectContent>
                        </Select>
                      </div>

                      <div className="space-y-2">
                        <Label className="text-[13px] font-medium text-muted-foreground">
                          {cacheI18n("pluginContext")}
                        </Label>
                        <Select
                          value={purgePlugin}
                          onValueChange={handleSelectPurgePlugin}
                          disabled={purgeMode === "clear_all"}
                        >
                          <SelectTrigger className="w-full cursor-pointer">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value={MANUAL_SENTINEL}>
                              {cacheI18n("pluginContextManual")}
                            </SelectItem>
                            {pluginOptions.map((p) => (
                              <SelectItem key={p.name} value={p.name}>
                                {p.name}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>

                      <div className="space-y-2">
                        <Label className="text-[13px] font-medium text-muted-foreground">
                          {cacheI18n("targetBackend")}
                        </Label>
                        <Select
                          value={purgeBackend}
                          onValueChange={setPurgeBackend}
                        >
                          <SelectTrigger className="w-full cursor-pointer">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value={ALL_BACKENDS_SENTINEL}>
                              {cacheI18n("allBackends")}
                            </SelectItem>
                            {backendOptions.map((b) => (
                              <SelectItem key={b.id} value={b.id}>
                                {b.label}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>
                    </div>

                    {(purgeMode === "url" || purgeMode === "prefix") && (
                      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                        <div className="space-y-2 sm:col-span-2">
                          <Label
                            htmlFor="purge-url"
                            className="text-[13px] font-medium text-muted-foreground"
                          >
                            {cacheI18n("urlLabel")}
                          </Label>
                          <Input
                            id="purge-url"
                            value={purgeUrl}
                            onChange={(e) => setPurgeUrl(e.target.value)}
                            placeholder={
                              purgeMode === "prefix"
                                ? cacheI18n("prefixUrlPlaceholder")
                                : cacheI18n("urlPlaceholder")
                            }
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            className="machine"
                          />
                        </div>
                        <div className="space-y-2">
                          <Label
                            htmlFor="purge-ns-url"
                            className="text-[13px] font-medium text-muted-foreground"
                          >
                            {cacheI18n("namespaceLabel")}
                          </Label>
                          <Input
                            id="purge-ns-url"
                            value={purgeNamespace}
                            onChange={(e) => setPurgeNamespace(e.target.value)}
                            placeholder={cacheI18n("namespacePlaceholder")}
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                          />
                        </div>
                      </div>
                    )}

                    {purgeMode === "tag" && (
                      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                        <div className="space-y-2 sm:col-span-2">
                          <Label
                            htmlFor="purge-tag"
                            className="text-[13px] font-medium text-muted-foreground"
                          >
                            {cacheI18n("tagLabel")}
                          </Label>
                          <Input
                            id="purge-tag"
                            value={purgeTag}
                            onChange={(e) => setPurgeTag(e.target.value)}
                            placeholder={cacheI18n("tagPlaceholder")}
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            className="machine"
                          />
                        </div>
                        <div className="space-y-2">
                          <Label
                            htmlFor="purge-ns-tag"
                            className="text-[13px] font-medium text-muted-foreground"
                          >
                            {cacheI18n("namespaceLabel")}
                          </Label>
                          <Input
                            id="purge-ns-tag"
                            value={purgeNamespace}
                            onChange={(e) => setPurgeNamespace(e.target.value)}
                            placeholder={cacheI18n("namespacePlaceholder")}
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                          />
                        </div>
                      </div>
                    )}

                    {purgeMode === "namespace" && (
                      <div className="space-y-2">
                        <div className="space-y-2">
                          <Label
                            htmlFor="purge-ns-only"
                            className="text-[13px] font-medium text-muted-foreground"
                          >
                            {cacheI18n("namespaceLabel")}
                          </Label>
                          <Input
                            id="purge-ns-only"
                            value={purgeNamespace}
                            onChange={(e) => setPurgeNamespace(e.target.value)}
                            placeholder={cacheI18n("namespacePlaceholder")}
                            disabled={isMemoryTargetOnly}
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                          />
                        </div>
                        {isMemoryTargetOnly && (
                          <p className="text-xs text-warn">
                            {cacheI18n("memoryNoNamespaceTips")}
                          </p>
                        )}
                      </div>
                    )}

                    {purgeMode === "key" && (
                      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                        <div className="space-y-2 sm:col-span-2">
                          <Label
                            htmlFor="purge-key"
                            className="text-[13px] font-medium text-muted-foreground"
                          >
                            {cacheI18n("keyLabel")}
                          </Label>
                          <Input
                            id="purge-key"
                            value={purgeKey}
                            onChange={(e) => setPurgeKey(e.target.value)}
                            placeholder={cacheI18n("keyPlaceholder")}
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            className="machine"
                          />
                        </div>
                        <div className="space-y-2">
                          <Label
                            htmlFor="purge-ns-key"
                            className="text-[13px] font-medium text-muted-foreground"
                          >
                            {cacheI18n("namespaceLabel")}
                          </Label>
                          <Input
                            id="purge-ns-key"
                            value={purgeNamespace}
                            onChange={(e) => setPurgeNamespace(e.target.value)}
                            placeholder={cacheI18n("namespacePlaceholder")}
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                          />
                        </div>
                      </div>
                    )}

                    {purgeMode === "clear_all" && (
                      <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
                        {cacheI18n("clearAllWarning")}
                      </div>
                    )}

                    <div className="flex justify-end border-t border-border-subtle pt-4">
                      <Button
                        type="submit"
                        variant={
                          purgeMode === "clear_all" ? "destructive" : "default"
                        }
                        disabled={
                          !canPurgeInCurrentMode ||
                          purging ||
                          ((purgeMode === "url" || purgeMode === "prefix") &&
                            !purgeUrl.trim()) ||
                          (purgeMode === "tag" && !purgeTag.trim()) ||
                          (purgeMode === "namespace" &&
                            (!purgeNamespace.trim() || isMemoryTargetOnly)) ||
                          (purgeMode === "key" && !purgeKey.trim())
                        }
                        className="cursor-pointer"
                      >
                        {purging ? (
                          <LoaderCircle className="size-4 animate-spin" />
                        ) : (
                          <Trash2 className="size-4" />
                        )}
                        {purging ? cacheI18n("purging") : cacheI18n("runPurge")}
                      </Button>
                    </div>
                  </form>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>

      <AlertDialog open={batchConfirmOpen} onOpenChange={setBatchConfirmOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {cacheI18n("confirmPurgeTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {cacheI18n("confirmPurgeDescription", {
                target: targetBackendLabel,
                ...confirmScopeLabel(),
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="cursor-pointer" disabled={purging}>
              {i18n("cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="cursor-pointer"
              disabled={purging}
              onClick={(e) => {
                e.preventDefault();
                setBatchConfirmOpen(false);
                void executePurgePayload(buildCurrentPurgePayload());
              }}
            >
              {i18n("confirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={clearAllConfirmTarget !== null}
        onOpenChange={(open) => {
          if (!open && !purging) {
            setClearAllConfirmTarget(null);
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {cacheI18n("clearAllConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {cacheI18n("clearAllConfirmDescription", {
                target: clearAllConfirmTarget?.label || "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter className="flex-col gap-2 sm:flex-row sm:items-center">
            <AlertDialogCancel className="cursor-pointer" disabled={purging}>
              {i18n("cancel")}
            </AlertDialogCancel>
            <HoldDeleteButton
              label={cacheI18n("holdToClear")}
              holdingLabel={cacheI18n("holdingToClear")}
              loading={purging}
              className="sm:w-auto sm:min-w-44"
              onConfirm={async () => {
                if (!clearAllConfirmTarget) {
                  return;
                }
                await executePurgePayload({
                  directory: clearAllConfirmTarget.directory,
                  clear_all: true,
                });
                setClearAllConfirmTarget(null);
              }}
            />
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </PageShell>
  );
}
