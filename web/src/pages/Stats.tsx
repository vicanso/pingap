import React from "react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import {
  BarChart3,
  HardDrive,
  Info,
  LoaderCircle,
  Power,
  RefreshCw,
  Trash2,
} from "lucide-react";
import request from "@/helpers/request";
import { goToLogin } from "@/routers";
import { PageShell } from "@/components/page-shell";
import { Loading } from "@/components/loading";
import { ConfigConflictDialog } from "@/components/config-conflict-dialog";
import { StatsBreakdownTabs } from "@/components/stats/stats-breakdown-tabs";
import { StatsTopNGrid } from "@/components/stats/stats-top-n-grid";
import { TimeChart } from "@/components/time-chart";
import { useIsMobile } from "@/hooks/use-mobile";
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
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import {
  deriveEntityBreakdownRows,
  deriveStreamBreakdownRows,
  deriveUpstreamBreakdownRows,
  formatBytes,
  formatBytesPerSec,
  formatMs,
  formatRate,
  formatShare,
  formatTokenRate,
  parseStatsTabParam,
  parseStatsWindowParam,
  sliceTrafficSeriesForWindow,
  sum,
  weightedAvg,
} from "@/helpers/traffic-stats";
import { formatError } from "@/helpers/util";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import useBasicState from "@/states/basic";
import useConfigState, {
  isConfigConflictError,
  type ConfigConflictDetail,
} from "@/states/config";
import {
  clearTrafficStats,
  fetchTrafficWindow,
  type TopTrafficItem,
  type TrafficSnapshot,
  type TrafficWindow,
} from "@/states/traffic";

const WINDOWS: TrafficWindow[] = ["15m", "1h", "24h", "7d"];

export default function Stats() {
  const statsI18n = useI18n("stats");
  const i18n = useI18n();
  const isMobile = useIsMobile();
  const [searchParams, setSearchParams] = useSearchParams();
  const activeWindow = parseStatsWindowParam(searchParams.get("window"));
  const activeTab = parseStatsTabParam(searchParams.get("tab"));

  const [config, update, reloadLatest, runForceWrite] = useConfigState(
    useShallow((state) => [
      state.data,
      state.update,
      state.reloadLatest,
      state.runForceWrite,
    ]),
  );
  const basicInfo = useBasicState((state) => state.data);

  const [snapshot, setSnapshot] = React.useState<TrafficSnapshot | null>(null);
  const [initialLoaded, setInitialLoaded] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [toggling, setToggling] = React.useState(false);
  const [clearing, setClearing] = React.useState(false);
  const [clearDialogOpen, setClearDialogOpen] = React.useState(false);
  const [banningIp, setBanningIp] = React.useState<string | null>(null);
  const [conflictState, setConflictState] = React.useState<{
    detail: ConfigConflictDetail;
    localPayload: Record<string, unknown>;
    nextEnabled: boolean;
  } | null>(null);
  const [conflictBusy, setConflictBusy] = React.useState(false);

  const setWindowParam = (win: TrafficWindow) => {
    if (win !== activeWindow) {
      setRefreshing(true);
    }
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set("window", win);
        return next;
      },
      { replace: true },
    );
  };

  const setTabParam = (tab: string) => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set("tab", tab);
        return next;
      },
      { replace: true },
    );
  };

  const refreshNow = React.useCallback(
    async (win: TrafficWindow = activeWindow) => {
      setRefreshing(true);
      try {
        const data = await fetchTrafficWindow(win);
        setSnapshot(data);
      } catch (err) {
        toast.error(statsI18n("fetchFail"), {
          description: formatError(err),
        });
      } finally {
        setRefreshing(false);
      }
    },
    [activeWindow, statsI18n],
  );

  React.useEffect(() => {
    let active = true;
    const poll = () => {
      if (!active || document.hidden) {
        return;
      }
      fetchTrafficWindow(activeWindow)
        .then((data) => {
          if (active) {
            setSnapshot(data);
          }
        })
        .catch((err: { status?: number }) => {
          if (err?.status === 401) {
            active = false;
            goToLogin();
          }
        });
    };

    fetchTrafficWindow(activeWindow)
      .then((data) => {
        if (active) {
          setSnapshot(data);
        }
      })
      .catch((err: { status?: number }) => {
        if (!active) {
          return;
        }
        if (err?.status === 401) {
          active = false;
          goToLogin();
          return;
        }
        toast.error(statsI18n("fetchFail"), {
          description: formatError(err),
        });
      })
      .finally(() => {
        if (active) {
          setInitialLoaded(true);
          setRefreshing(false);
        }
      });

    const intervalMs = activeWindow === "15m" ? 10_000 : 30_000;
    const timer = window.setInterval(poll, intervalMs);
    const onVisibilityChange = () => {
      if (!document.hidden) {
        poll();
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      active = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [activeWindow, statsI18n]);

  const handleToggleEnabled = async (nextEnabled: boolean) => {
    const payload: Record<string, unknown> = {
      ...config.basic,
      traffic_enabled: nextEnabled,
    };
    setToggling(true);
    try {
      await update("pingap", "basic", payload);
      await refreshNow(activeWindow);
      toast.success(
        nextEnabled ? statsI18n("enableSuccess") : statsI18n("disableSuccess"),
      );
    } catch (err) {
      if (isConfigConflictError(err)) {
        setConflictState({
          detail: err.data,
          localPayload: payload,
          nextEnabled,
        });
        return;
      }
      toast.error(statsI18n("toggleFail"), {
        description: formatError(err),
      });
    } finally {
      setToggling(false);
    }
  };

  const handleClear = async () => {
    setClearing(true);
    try {
      await clearTrafficStats();
      setClearDialogOpen(false);
      await refreshNow(activeWindow);
      toast.success(statsI18n("clearSuccess"));
    } catch (err) {
      toast.error(statsI18n("clearFail"), {
        description: formatError(err),
      });
    } finally {
      setClearing(false);
    }
  };

  const handleBanIp = async (ip: string) => {
    if (basicInfo.read_only || banningIp || !ip) {
      return;
    }
    setBanningIp(ip);
    const toastId = toast.loading(statsI18n("banPending", { ip }));
    try {
      await request.post("/bans", {
        ip,
        duration_secs: 900,
        reason: "Banned from Stats Top-N",
      });
      toast.success(statsI18n("banSuccess", { ip }), {
        id: toastId,
        action: {
          label: i18n("unbanAction", { defaultValue: "Undo (Unban)" }),
          onClick: () => {
            void request
              .delete(`/bans/${encodeURIComponent(ip)}`)
              .then(() => {
                toast.success(
                  i18n("diagnostics.unbanSuccess", {
                    ip,
                    defaultValue: `Unbanned ${ip}`,
                  }),
                );
              })
              .catch((err) => {
                toast.error(formatError(err));
              });
          },
        },
      });
    } catch (err) {
      toast.error(statsI18n("banFail", { ip }), {
        id: toastId,
        description: formatError(err),
      });
    } finally {
      setBanningIp(null);
    }
  };

  const enabled = snapshot?.enabled ?? config.basic?.traffic_enabled ?? true;
  const memoryBytes = snapshot?.memory_bytes ?? 0;
  const interval = Math.max(1, snapshot?.interval ?? 10);
  const times = snapshot?.time ?? [];
  const totalSpanSeconds = Math.max(interval, times.length * interval);

  const totalRequests = sum(snapshot?.requests);
  const total2xx = sum(snapshot?.status_2xx);
  const total3xx = sum(snapshot?.status_3xx);
  const total4xx = sum(snapshot?.status_4xx);
  const total5xx = sum(snapshot?.status_5xx);
  const totalRx = sum(snapshot?.rx_bytes);
  const totalTx = sum(snapshot?.tx_bytes);
  const totalTimed = sum(snapshot?.latency_count);
  const avgLatency = weightedAvg(
    snapshot?.latency_avg,
    snapshot?.latency_count,
  );
  const maxLatency = Math.max(0, ...(snapshot?.latency_max ?? [0]));
  const p95Latency = weightedAvg(
    snapshot?.latency_p95,
    snapshot?.latency_count,
  );
  const totalPromptTokens = sum(snapshot?.llm_prompt_tokens);
  const totalCompletionTokens = sum(snapshot?.llm_completion_tokens);
  const totalLlmTokens = totalPromptTokens + totalCompletionTokens;
  const hasLlm = totalLlmTokens > 0;

  const sliceChart = <T,>(values?: T[]) =>
    sliceTrafficSeriesForWindow(values, times.length, activeWindow);
  const chartTimes = sliceChart(times);
  const chartPerSecond = (values?: number[]) =>
    sliceChart(values).map((v) => v / interval);

  const hostRows = deriveEntityBreakdownRows(snapshot?.hosts, totalSpanSeconds);
  const locationRows = deriveEntityBreakdownRows(
    snapshot?.locations,
    totalSpanSeconds,
  );
  const upstreamRows = deriveUpstreamBreakdownRows(
    snapshot?.upstreams,
    totalSpanSeconds,
  );
  const streamRows = deriveStreamBreakdownRows(snapshot?.streams);

  const topClientIps: TopTrafficItem[] = snapshot?.top_client_ips ?? [];
  const topPaths: TopTrafficItem[] = snapshot?.top_paths ?? [];
  const topUaCategories: TopTrafficItem[] = snapshot?.top_ua_categories ?? [];
  const topReferrers: TopTrafficItem[] = snapshot?.top_referers ?? []; // spellchecker:disable-line
  const topCountries: TopTrafficItem[] = snapshot?.top_countries ?? [];
  const botRequests = snapshot?.bot_requests ?? 0;
  const botRatio = snapshot?.bot_ratio ?? 0;
  const showTopN =
    totalRequests > 0 ||
    topClientIps.length > 0 ||
    topPaths.length > 0 ||
    topUaCategories.length > 0 ||
    topReferrers.length > 0 ||
    topCountries.length > 0;

  const persistenceTip = snapshot?.control_panel
    ? statsI18n("persistenceCpDisabled")
    : snapshot?.persistence_enabled
      ? statsI18n("persistenceOn", {
          path: snapshot.persisted_path || statsI18n("autoPath"),
        })
      : statsI18n("persistenceOff");

  return (
    <PageShell
      title={statsI18n("title")}
      description={statsI18n("description")}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <Tooltip>
            <TooltipTrigger asChild>
              <div className="inline-flex h-8 items-center gap-1.5 rounded-md border border-border bg-card px-2.5 text-xs text-secondary-foreground">
                <HardDrive className="size-3.5 text-muted-foreground" />
                <span>{statsI18n("memoryLabel")}:</span>
                <span className="figure font-medium text-foreground">
                  {formatBytes(memoryBytes)}
                </span>
                <span
                  className={cn(
                    "size-1.5 shrink-0 rounded-full",
                    snapshot?.persistence_enabled
                      ? "bg-ok"
                      : "bg-muted-foreground/60",
                  )}
                />
              </div>
            </TooltipTrigger>
            <TooltipContent side="bottom" className="max-w-xs break-all">
              {persistenceTip}
            </TooltipContent>
          </Tooltip>

          <div
            role="group"
            aria-label={statsI18n("windowSelector")}
            className="inline-flex h-8 items-center rounded-lg border border-border bg-muted/75 p-0.5 dark:bg-input-surface"
          >
            {WINDOWS.map((win) => {
              const selected = activeWindow === win;
              return (
                <button
                  key={win}
                  type="button"
                  onClick={() => setWindowParam(win)}
                  className={cn(
                    "machine h-full cursor-pointer rounded-[calc(var(--radius-md)-2px)] px-2.5 text-xs font-medium transition-colors",
                    selected
                      ? "border border-border/80 bg-card text-foreground shadow-2xs dark:border-border dark:bg-surface-subtle"
                      : "border border-transparent text-muted-foreground hover:text-foreground",
                  )}
                >
                  {win}
                </button>
              );
            })}
          </div>

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void refreshNow()}
            disabled={refreshing}
            className="cursor-pointer"
          >
            {refreshing ? (
              <LoaderCircle className="size-3.5 animate-spin" />
            ) : (
              <RefreshCw className="size-3.5" />
            )}
            {statsI18n("refresh")}
          </Button>

          {!basicInfo.read_only && (
            <>
              <div className="inline-flex h-8 items-center gap-2 rounded-md border border-border bg-card px-2.5">
                <Switch
                  id="stats-collection-enabled"
                  size="sm"
                  checked={enabled}
                  disabled={toggling}
                  onCheckedChange={(checked) =>
                    void handleToggleEnabled(checked)
                  }
                  className="cursor-pointer"
                />
                <Label
                  htmlFor="stats-collection-enabled"
                  className="cursor-pointer text-xs font-normal text-secondary-foreground"
                >
                  {enabled
                    ? statsI18n("enabledState")
                    : statsI18n("disabledState")}
                </Label>
              </div>

              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={clearing}
                onClick={() => setClearDialogOpen(true)}
                className="cursor-pointer text-down hover:text-down"
              >
                <Trash2 className="size-3.5" />
                {statsI18n("clear")}
              </Button>
            </>
          )}
        </div>
      }
    >
      <div className="space-y-4">
        {snapshot?.control_panel && (
          <Card className="border-warn/40 bg-warn/5">
            <CardContent className="flex items-start gap-3 p-4">
              <Info className="mt-0.5 size-4 shrink-0 text-warn" />
              <div className="min-w-0 space-y-1 text-sm">
                <p className="font-medium text-foreground">
                  {statsI18n("cpTitle")}
                </p>
                <p className="text-muted-foreground">
                  {statsI18n("cpDescription")}
                </p>
              </div>
            </CardContent>
          </Card>
        )}

        {!initialLoaded ? (
          <Loading className="py-4" />
        ) : !enabled ? (
          <Card className="border-border">
            <CardContent className="flex flex-col items-start justify-between gap-4 p-6 sm:flex-row sm:items-center">
              <div className="min-w-0 space-y-1">
                <p className="flex items-center gap-2 text-base font-medium">
                  <Power className="size-4 text-muted-foreground" />
                  <span>{statsI18n("disabledTitle")}</span>
                </p>
                <p className="text-sm text-muted-foreground">
                  {statsI18n("disabledDescription")}
                </p>
              </div>
              {!basicInfo.read_only && (
                <Button
                  type="button"
                  size="sm"
                  disabled={toggling}
                  onClick={() => void handleToggleEnabled(true)}
                  className="shrink-0 cursor-pointer"
                >
                  {toggling && (
                    <LoaderCircle className="size-3.5 animate-spin" />
                  )}
                  {statsI18n("enableNow")}
                </Button>
              )}
            </CardContent>
          </Card>
        ) : (
          <>
            <div
              className={cn(
                "grid gap-3 sm:grid-cols-2",
                hasLlm ? "xl:grid-cols-5" : "xl:grid-cols-4",
              )}
            >
              <Card className="border-border">
                <CardContent className="space-y-1 p-4">
                  <p className="text-xs text-muted-foreground">
                    {statsI18n("kpiRequests")}
                  </p>
                  <p className="figure text-2xl font-medium tracking-tight">
                    {totalRequests.toLocaleString()}
                  </p>
                  <p className="figure text-xs text-muted-foreground">
                    {statsI18n("avgRate", {
                      rate: formatRate(totalRequests / totalSpanSeconds),
                    })}
                  </p>
                </CardContent>
              </Card>

              <Card className="border-border">
                <CardContent className="space-y-1 p-4">
                  <p className="text-xs text-muted-foreground">
                    {statsI18n("kpiBandwidth")}
                  </p>
                  <p className="figure text-2xl font-medium tracking-tight">
                    {formatBytes(totalTx + totalRx)}
                  </p>
                  <p className="figure text-xs text-muted-foreground">
                    Tx {formatBytes(totalTx)} · Rx {formatBytes(totalRx)}
                  </p>
                </CardContent>
              </Card>

              <Card className="border-border">
                <CardContent className="space-y-1 p-4">
                  <p className="text-xs text-muted-foreground">
                    {statsI18n("kpiStatus")}
                  </p>
                  <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
                    <span className="figure text-2xl font-medium tracking-tight">
                      {formatShare(total5xx, totalRequests)}
                    </span>
                    <span className="text-xs text-muted-foreground">5xx</span>
                    <span
                      className={cn(
                        "figure text-sm",
                        total4xx > 0 && "text-warn",
                      )}
                    >
                      {formatShare(total4xx, totalRequests)} 4xx
                    </span>
                  </div>
                  <p className="figure text-xs text-muted-foreground">
                    2xx {total2xx.toLocaleString()} · 3xx{" "}
                    {total3xx.toLocaleString()}
                  </p>
                </CardContent>
              </Card>

              <Card className="border-border">
                <CardContent className="space-y-1 p-4">
                  <p className="text-xs text-muted-foreground">
                    {statsI18n("kpiLatency")}
                  </p>
                  <p className="figure text-2xl font-medium tracking-tight">
                    {totalTimed ? formatMs(avgLatency) : "—"}
                  </p>
                  <p className="figure text-xs text-muted-foreground">
                    p95 {totalTimed ? formatMs(p95Latency) : "—"} · max{" "}
                    {totalTimed ? formatMs(maxLatency) : "—"}
                  </p>
                </CardContent>
              </Card>

              {hasLlm && (
                <Card className="border-border">
                  <CardContent className="space-y-1 p-4">
                    <p className="text-xs text-muted-foreground">
                      {statsI18n("kpiTokens")}
                    </p>
                    <p className="figure text-2xl font-medium tracking-tight">
                      {totalLlmTokens.toLocaleString()}
                    </p>
                    <p className="figure text-xs text-muted-foreground">
                      {statsI18n("tokenBreakdown", {
                        prompt: totalPromptTokens.toLocaleString(),
                        completion: totalCompletionTokens.toLocaleString(),
                      })}
                    </p>
                  </CardContent>
                </Card>
              )}
            </div>

            <Card className="overflow-hidden border-border">
              <CardHeader className="flex flex-row items-center justify-between gap-2 border-b bg-surface-subtle px-4 py-2.5 sm:px-5">
                <CardTitle className="region-label flex items-center gap-2">
                  <BarChart3 className="size-3.5 text-primary" />
                  <span>{statsI18n("trendsTitle")}</span>
                </CardTitle>
                <span className="machine text-xs text-muted-foreground">
                  {statsI18n("bucketInterval", { seconds: interval })}
                </span>
              </CardHeader>
              {chartTimes.length < 2 || totalRequests === 0 ? (
                <CardContent className="px-5 py-8 text-center text-sm text-muted-foreground">
                  {statsI18n("noTrafficWindow", { window: activeWindow })}
                </CardContent>
              ) : (
                <CardContent className="grid gap-6 p-4 sm:p-5 lg:grid-cols-2">
                  <TimeChart
                    title={statsI18n("chartRequests")}
                    times={chartTimes}
                    format={formatRate}
                    defaultValues={[
                      totalRequests / totalSpanSeconds,
                      total3xx / totalSpanSeconds,
                      total4xx / totalSpanSeconds,
                      total5xx / totalSpanSeconds,
                    ]}
                    defaultTimeLabel={activeWindow}
                    series={[
                      {
                        key: "all",
                        label: statsI18n("seriesAll"),
                        values: chartPerSecond(snapshot?.requests),
                        className: "text-chart-1",
                        area: true,
                      },
                      {
                        key: "3xx",
                        label: "3xx",
                        values: chartPerSecond(snapshot?.status_3xx),
                        className: "text-muted-foreground",
                      },
                      {
                        key: "4xx",
                        label: "4xx",
                        values: chartPerSecond(snapshot?.status_4xx),
                        className: "text-warn",
                      },
                      {
                        key: "5xx",
                        label: "5xx",
                        values: chartPerSecond(snapshot?.status_5xx),
                        className: "text-down",
                      },
                    ]}
                  />

                  <TimeChart
                    title={statsI18n("chartLatency")}
                    times={chartTimes}
                    format={formatMs}
                    defaultValues={[avgLatency, p95Latency, maxLatency]}
                    defaultTimeLabel={activeWindow}
                    series={[
                      {
                        key: "avg",
                        label: statsI18n("seriesAvg"),
                        values: sliceChart(snapshot?.latency_avg),
                        className: "text-chart-2",
                        area: true,
                      },
                      {
                        key: "p95",
                        label: "p95",
                        values: sliceChart(snapshot?.latency_p95),
                        className: "text-chart-1",
                      },
                      {
                        key: "max",
                        label: "max",
                        values: sliceChart(snapshot?.latency_max),
                        className: "text-warn",
                      },
                    ]}
                  />

                  <div className={cn(!hasLlm && "lg:col-span-2")}>
                    <TimeChart
                      title={statsI18n("chartBandwidth")}
                      times={chartTimes}
                      format={formatBytesPerSec}
                      defaultValues={[
                        totalTx / totalSpanSeconds,
                        totalRx / totalSpanSeconds,
                      ]}
                      defaultTimeLabel={activeWindow}
                      series={[
                        {
                          key: "tx",
                          label: statsI18n("seriesTx"),
                          values: chartPerSecond(snapshot?.tx_bytes),
                          className: "text-chart-1",
                          area: true,
                        },
                        {
                          key: "rx",
                          label: statsI18n("seriesRx"),
                          values: chartPerSecond(snapshot?.rx_bytes),
                          className: "text-chart-2",
                        },
                      ]}
                    />
                  </div>

                  {hasLlm && (
                    <TimeChart
                      title={statsI18n("chartTokens")}
                      times={chartTimes}
                      format={formatTokenRate}
                      defaultValues={[
                        totalPromptTokens / totalSpanSeconds,
                        totalCompletionTokens / totalSpanSeconds,
                      ]}
                      defaultTimeLabel={activeWindow}
                      series={[
                        {
                          key: "prompt",
                          label: statsI18n("seriesPrompt"),
                          values: chartPerSecond(snapshot?.llm_prompt_tokens),
                          className: "text-chart-1",
                          area: true,
                        },
                        {
                          key: "completion",
                          label: statsI18n("seriesCompletion"),
                          values: chartPerSecond(
                            snapshot?.llm_completion_tokens,
                          ),
                          className: "text-chart-2",
                        },
                      ]}
                    />
                  )}
                </CardContent>
              )}
            </Card>

            {showTopN && (
              <StatsTopNGrid
                isMobile={isMobile}
                readOnly={basicInfo.read_only}
                banningIp={banningIp}
                topClientIps={topClientIps}
                topPaths={topPaths}
                topUaCategories={topUaCategories}
                topReferrers={topReferrers}
                topCountries={topCountries}
                botRequests={botRequests}
                botRatio={botRatio}
                onBanIp={(ip) => void handleBanIp(ip)}
              />
            )}

            <StatsBreakdownTabs
              activeTab={activeTab}
              isMobile={isMobile}
              totalRequests={totalRequests}
              hasLlm={hasLlm}
              hostRows={hostRows}
              locationRows={locationRows}
              upstreamRows={upstreamRows}
              streamRows={streamRows}
              config={config}
              onTabChange={setTabParam}
            />
          </>
        )}
      </div>

      <AlertDialog open={clearDialogOpen} onOpenChange={setClearDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {statsI18n("clearConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {statsI18n("clearConfirmDesc")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="cursor-pointer">
              {i18n("cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={clearing}
              onClick={() => void handleClear()}
              className="cursor-pointer"
            >
              {clearing && <LoaderCircle className="size-3.5 animate-spin" />}
              {statsI18n("clearConfirmCta")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <ConfigConflictDialog
        open={Boolean(conflictState)}
        onOpenChange={(open) => {
          if (!open && !conflictBusy) {
            setConflictState(null);
          }
        }}
        conflict={conflictState?.detail || null}
        action="save"
        pendingPayload={conflictState?.localPayload}
        busy={conflictBusy}
        onReload={async () => {
          setConflictBusy(true);
          try {
            await reloadLatest();
            await refreshNow(activeWindow);
            setConflictState(null);
            toast.success(i18n("conflictDialog.reloadedToast"));
          } catch (err) {
            toast.error(i18n("fetchFail"), {
              description: formatError(err),
            });
          } finally {
            setConflictBusy(false);
          }
        }}
        onForce={async () => {
          if (!conflictState) {
            return;
          }
          setConflictBusy(true);
          try {
            await runForceWrite(() =>
              update("pingap", "basic", conflictState.localPayload),
            );
            await refreshNow(activeWindow);
            const enabledToast = conflictState.nextEnabled
              ? statsI18n("enableSuccess")
              : statsI18n("disableSuccess");
            setConflictState(null);
            toast.success(enabledToast);
          } catch (err) {
            toast.error(statsI18n("toggleFail"), {
              description: formatError(err),
            });
          } finally {
            setConflictBusy(false);
          }
        }}
      />
    </PageShell>
  );
}
