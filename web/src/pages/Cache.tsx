import React from "react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import { Info, LoaderCircle, RefreshCw, ShieldAlert } from "lucide-react";
import { PLUGINS } from "@/routers";
import { CacheBackendsCard } from "@/components/cache/cache-backends-card";
import { CacheProbeTab } from "@/components/cache/cache-probe-tab";
import { CachePurgeTab } from "@/components/cache/cache-purge-tab";
import { HoldDeleteButton } from "@/components/hold-delete-button";
import { PageShell } from "@/components/page-shell";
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
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  ALL_BACKENDS_SENTINEL,
  buildCacheLookupPayload,
  buildCachePurgePayload,
  deriveCacheBackendOptions,
  MANUAL_SENTINEL,
  type CacheLookupEntryItem,
  type CacheLookupResponse,
  type CachePurgeResponse,
  type CacheStatusResponse,
  type LookupMode,
  type PurgeMode,
} from "@/helpers/cache";
import request from "@/helpers/request";
import { formatError } from "@/helpers/util";
import { useI18n } from "@/i18n";
import useBasicState from "@/states/basic";

function currentEpochSec(): number {
  return Math.floor(Date.now() / 1000);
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
  const backendOptions = React.useMemo(
    () => deriveCacheBackendOptions(status),
    [status],
  );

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
      const payload = buildCacheLookupPayload({
        plugin: probePlugin,
        backend: probeBackend,
        namespace: probeNamespace,
        method: probeMethod,
        lookupMode,
        url: probeUrl,
        key: probeKey,
        headersText: probeHeadersText,
      });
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

  const buildCurrentPurgePayload = () =>
    buildCachePurgePayload({
      purgeMode,
      plugin: purgePlugin,
      backend: purgeBackend,
      url: purgeUrl,
      tag: purgeTag,
      namespace: purgeNamespace,
      key: purgeKey,
    });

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
          <CacheBackendsCard
            status={status}
            statusError={statusError}
            loadingStatus={loadingStatus}
            canPurgeInCurrentMode={canPurgeInCurrentMode}
            onRetry={() => void fetchStatus()}
            onProbeBackend={(backendId) => {
              setProbeBackend(backendId);
              setActiveTab("probe");
            }}
            onClearBackend={(backendId) =>
              setClearAllConfirmTarget({
                directory: backendId,
                label: backendId,
              })
            }
          />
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

          <TabsContent value="probe">
            <CacheProbeTab
              readOnly={basicInfo.read_only}
              controlPanel={status?.control_panel}
              pluginOptions={pluginOptions}
              backendOptions={backendOptions}
              probePlugin={probePlugin}
              probeBackend={probeBackend}
              lookupMode={lookupMode}
              probeMethod={probeMethod}
              probeUrl={probeUrl}
              probeKey={probeKey}
              probeNamespace={probeNamespace}
              probeHeadersOpen={probeHeadersOpen}
              probeHeadersText={probeHeadersText}
              probing={probing}
              purging={purging}
              probeResult={probeResult}
              probeTimestampSec={probeTimestampSec}
              openHeadersKeys={openHeadersKeys}
              onSelectPlugin={handleSelectProbePlugin}
              onBackendChange={setProbeBackend}
              onLookupModeChange={setLookupMode}
              onMethodChange={setProbeMethod}
              onUrlChange={setProbeUrl}
              onKeyChange={setProbeKey}
              onNamespaceChange={setProbeNamespace}
              onToggleHeadersOpen={() => setProbeHeadersOpen((v) => !v)}
              onHeadersTextChange={setProbeHeadersText}
              onSubmitProbe={(e) => void runProbe(e)}
              onToggleEntryHeaders={(entryId) =>
                setOpenHeadersKeys((prev) => ({
                  ...prev,
                  [entryId]: !prev[entryId],
                }))
              }
              onPurgeSingleHit={(entry) => void handlePurgeSingleHit(entry)}
            />
          </TabsContent>

          <TabsContent value="purge">
            <CachePurgeTab
              readOnly={basicInfo.read_only}
              canPurgeInCurrentMode={canPurgeInCurrentMode}
              purging={purging}
              purgeMode={purgeMode}
              purgePlugin={purgePlugin}
              purgeBackend={purgeBackend}
              purgeUrl={purgeUrl}
              purgeTag={purgeTag}
              purgeNamespace={purgeNamespace}
              purgeKey={purgeKey}
              pluginOptions={pluginOptions}
              backendOptions={backendOptions}
              onPurgeModeChange={setPurgeMode}
              onSelectPlugin={handleSelectPurgePlugin}
              onBackendChange={setPurgeBackend}
              onUrlChange={setPurgeUrl}
              onTagChange={setPurgeTag}
              onNamespaceChange={setPurgeNamespace}
              onKeyChange={setPurgeKey}
              onSubmit={handleSubmitPurge}
            />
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
