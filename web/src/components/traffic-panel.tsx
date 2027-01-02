import React from "react";
import { Link } from "react-router-dom";
import { useShallow } from "zustand/react/shallow";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { goToLogin, STATS, STREAMS, UPSTREAMS } from "@/routers";
import { Sparkline, TimeChart } from "@/components/time-chart";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import useConfigState from "@/states/config";
import { formatBytes, useTrafficState } from "@/states/traffic";

/** The buckets of the last minute: six of ten seconds. */
const RECENT = 6;

const sum = (values: number[]) => values.reduce((a, b) => a + b, 0);

const formatRate = (value: number) =>
  value === 0
    ? "0"
    : value < 10
      ? value.toFixed(1)
      : Math.round(value).toLocaleString();

const formatMs = (value: number) =>
  value >= 1000 ? `${(value / 1000).toFixed(1)} s` : `${Math.round(value)} ms`;

const formatShare = (part: number, whole: number) =>
  whole === 0 ? "—" : `${((part / whole) * 100).toFixed(part ? 1 : 0)}%`;

/** The average of averages, each weighed by its number of requests. */
const weighted = (averages: number[], counts: number[]) => {
  const total = sum(counts);
  if (total === 0) {
    return 0;
  }
  return sum(averages.map((value, i) => value * counts[i])) / total;
};

/**
 * The requests of the last fifteen minutes: rate, status and latency over
 * time, and each upstream's share. Kept in memory by the process, so it
 * is there without Prometheus. Asked for every ten seconds, the length of
 * a bucket, while the page is on screen.
 */
export function TrafficPanel() {
  const homeI18n = useI18n("home");
  const [traffic, trafficInitialized, fetchTraffic] = useTrafficState(
    useShallow((state) => [state.data, state.initialized, state.fetch]),
  );
  const trafficEnabledConfigured = useConfigState(
    (state) => state.data.basic?.traffic_enabled,
  );
  const [loadFailed, setLoadFailed] = React.useState(false);

  React.useEffect(() => {
    let stopped = false;
    // Without the token check of the other polls: this is the only load
    // of the panel, and an admin without credentials has no token at all.
    // A 401 sends the page to the login and stops the polling.
    const refresh = () => {
      if (stopped || document.hidden) {
        return;
      }
      fetchTraffic()
        .then(() => {
          if (!stopped) {
            setLoadFailed(false);
          }
        })
        .catch((err: { status?: number }) => {
          if (err?.status === 401) {
            stopped = true;
            goToLogin();
            return;
          }
          // Anything else - an older process without the endpoint - leaves
          // the panel out rather than showing an error on the home page.
          if (!stopped) {
            setLoadFailed(true);
          }
        });
    };
    refresh();
    const timer = setInterval(refresh, 10_000);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      stopped = true;
      clearInterval(timer);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [fetchTraffic]);

  if (!trafficInitialized) {
    if (trafficEnabledConfigured === false || loadFailed) {
      return null;
    }
    return (
      <section className="mt-4 space-y-3" aria-hidden="true">
        <div className="flex items-center justify-between gap-2">
          <Skeleton className="h-4 w-56" />
          <Skeleton className="h-4 w-24" />
        </div>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {[0, 1].map((idx) => (
            <Card key={idx} className="border-border">
              <CardContent className="flex flex-col gap-3 p-4 sm:p-5">
                <div className="space-y-2">
                  <Skeleton className="h-3.5 w-28" />
                  <Skeleton className="h-6 w-36" />
                </div>
                <Skeleton className="h-3.5 w-44" />
                <Skeleton className="h-[140px] w-full" />
              </CardContent>
            </Card>
          ))}
        </div>
        <Card className="border-border">
          <CardContent className="space-y-2.5 p-4 sm:p-5">
            <Skeleton className="h-4 w-full" />
            <Skeleton className="h-8 w-full" />
            <Skeleton className="h-4 w-2/3" />
          </CardContent>
        </Card>
      </section>
    );
  }

  if (!traffic || traffic.enabled === false) {
    return null;
  }

  const evictions = traffic.cache_memory_evictions ?? 0;
  const streamEntries = Object.entries(traffic.streams || {})
    .map(([name, summary]) => ({
      name,
      ...summary,
    }))
    .sort(
      (a, b) =>
        b.active_connections - a.active_connections ||
        b.connections_total - a.connections_total ||
        a.name.localeCompare(b.name),
    );

  if (
    traffic.time.length < 2 &&
    streamEntries.length === 0 &&
    evictions === 0
  ) {
    return null;
  }

  // The bucket under way is left out: half a bucket reads as a drop.
  const end = Math.max(0, traffic.time.length - 1);
  const done = (values: number[]) => values.slice(0, end);
  const recent = (values: number[]) => done(values).slice(-RECENT);
  const perSecond = (values: number[]) =>
    done(values).map((value) => value / traffic.interval);
  const times = done(traffic.time);
  const seconds = RECENT * traffic.interval;
  const total = sum(done(traffic.requests));
  const hasHttpTraffic = traffic.time.length >= 2 && total > 0;

  const sectionHeader = (
    <div className="flex flex-wrap items-baseline justify-between gap-2">
      <div className="flex flex-wrap items-center gap-2.5">
        <h2 className="region-label">
          {homeI18n("traffic")} · {homeI18n("trafficWindow")}
        </h2>
        {evictions > 0 && (
          <span
            title={homeI18n("cacheEvictionsHint", { count: evictions })}
            className="inline-flex items-center gap-1.5 rounded border border-warn/40 bg-surface-subtle px-2 py-0.5 text-[11.5px] text-foreground dark:bg-card"
          >
            <span className="size-1.5 shrink-0 rounded-full bg-warn" />
            <span>{homeI18n("cacheEvictions")}</span>
            <span className="machine font-medium">
              {evictions.toLocaleString()}
            </span>
          </span>
        )}
      </div>
      <Link
        to={STATS}
        className="text-xs font-medium text-signal hover:underline"
      >
        {homeI18n("viewStats")} →
      </Link>
    </div>
  );

  const streamsTable = streamEntries.length > 0 && (
    <div className="border-t border-border">
      <div className="sm:hidden">
        <div className="border-b border-border-subtle bg-surface-subtle/50 px-4 py-2 text-[12px] font-normal text-muted-foreground">
          {homeI18n("trafficStreams")}
        </div>
        <div className="divide-y divide-border-subtle">
          {streamEntries.map((stream) => (
            <div
              key={stream.name}
              className="flex min-w-0 flex-col gap-1 px-4 py-2.5"
            >
              <div className="flex min-w-0 items-baseline justify-between gap-3">
                <Link
                  to={`${STREAMS}?name=${encodeURIComponent(stream.name)}`}
                  title={stream.name}
                  className="machine min-w-0 flex-1 truncate text-[13px] font-medium text-card-foreground hover:text-signal hover:underline"
                >
                  {stream.name}
                </Link>
                <span className="figure shrink-0 text-[13px] font-medium text-card-foreground">
                  {stream.active_connections.toLocaleString()}{" "}
                  <span className="text-[11.5px] font-normal text-muted-foreground">
                    {homeI18n("trafficStreamActive")}
                  </span>
                </span>
              </div>
              <div className="flex min-w-0 flex-wrap items-center justify-between gap-x-3 gap-y-0.5 text-[12px] text-muted-foreground">
                <span>
                  {homeI18n("trafficStreamTotal")}{" "}
                  <span className="figure text-secondary-foreground">
                    {stream.connections_total.toLocaleString()}
                  </span>
                </span>
                <span className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
                  <span>
                    Rx{" "}
                    <span className="figure text-secondary-foreground">
                      {formatBytes(stream.rx_bytes)}
                    </span>
                  </span>
                  <span>
                    Tx{" "}
                    <span className="figure text-secondary-foreground">
                      {formatBytes(stream.tx_bytes)}
                    </span>
                  </span>
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>
      <div className="hidden overflow-x-auto sm:block">
        <table className="w-full table-fixed text-[12.5px]">
          <colgroup>
            <col className="w-[36%]" />
            <col className="w-[16%]" />
            <col className="w-[16%]" />
            <col className="w-[16%]" />
            <col className="w-[16%]" />
          </colgroup>
          <thead>
            <tr className="bg-surface-subtle/60 text-left text-[12px] text-muted-foreground dark:bg-surface-subtle/35">
              <th className="px-4 py-2 font-normal sm:px-5">
                {homeI18n("trafficStreams")}
              </th>
              <th className="px-3 py-2 text-right font-normal">
                {homeI18n("trafficStreamActive")}
              </th>
              <th className="px-3 py-2 text-right font-normal">
                {homeI18n("trafficStreamTotal")}
              </th>
              <th className="px-3 py-2 text-right font-normal">
                {homeI18n("trafficStreamRx")}
              </th>
              <th className="px-4 py-2 text-right font-normal sm:px-5">
                {homeI18n("trafficStreamTx")}
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border-subtle">
            {streamEntries.map((stream) => (
              <tr
                key={stream.name}
                className="transition-colors hover:bg-accent/40"
              >
                <td className="px-4 py-2.5 sm:px-5">
                  <Link
                    to={`${STREAMS}?name=${encodeURIComponent(stream.name)}`}
                    title={stream.name}
                    className="machine block w-full truncate font-medium text-card-foreground hover:text-signal hover:underline"
                  >
                    {stream.name}
                  </Link>
                </td>
                <td className="figure px-3 py-2.5 text-right text-secondary-foreground">
                  {stream.active_connections.toLocaleString()}
                </td>
                <td className="figure px-3 py-2.5 text-right text-secondary-foreground">
                  {stream.connections_total.toLocaleString()}
                </td>
                <td className="figure px-3 py-2.5 text-right text-secondary-foreground">
                  {formatBytes(stream.rx_bytes)}
                </td>
                <td className="figure px-4 py-2.5 text-right text-secondary-foreground sm:px-5">
                  {formatBytes(stream.tx_bytes)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );

  if (!hasHttpTraffic) {
    return (
      <section className="mt-4 space-y-3">
        {sectionHeader}
        <Card className="overflow-hidden border-border">
          <p className="px-4 py-3.5 text-[13px] text-muted-foreground sm:px-5">
            {homeI18n("noTraffic")}
          </p>
          {streamsTable}
        </Card>
      </section>
    );
  }

  const recentRequests = sum(recent(traffic.requests));
  const recent4xx = sum(recent(traffic.status_4xx));
  const recent5xx = sum(recent(traffic.status_5xx));
  const recentTimed = sum(recent(traffic.latency_count));
  const recentLatencyAvg = recentTimed
    ? weighted(recent(traffic.latency_avg), recent(traffic.latency_count))
    : 0;
  const recentLatencyP95 = recentTimed
    ? Math.max(...recent(traffic.latency_p95))
    : 0;

  const upstreams = Object.entries(traffic.upstreams)
    .map(([name, upstream]) => {
      const requests = sum(recent(upstream.requests));
      const timed = sum(recent(upstream.latency_count));
      return {
        name,
        rate: requests / seconds,
        errors: sum(recent(upstream.errors)),
        requests,
        timed,
        latency: weighted(
          recent(upstream.latency_avg),
          recent(upstream.latency_count),
        ),
        trend: done(upstream.requests),
      };
    })
    .sort((a, b) => b.requests - a.requests || a.name.localeCompare(b.name));

  const upstreamTimedTotal = sum(upstreams.map((u) => u.timed));
  const upstreamWaitAvg =
    upstreamTimedTotal > 0
      ? sum(upstreams.map((u) => u.latency * u.timed)) / upstreamTimedTotal
      : 0;

  return (
    <section className="mt-4 space-y-3">
      {sectionHeader}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card className="flex flex-col border-border">
          <CardContent className="flex flex-1 flex-col justify-between gap-3 p-4 sm:p-5">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="text-xs font-medium text-muted-foreground">
                  {homeI18n("trafficRequests")}
                </div>
                <div className="mt-1 flex flex-wrap items-baseline gap-2">
                  <span className="machine text-2xl leading-none font-semibold text-foreground">
                    {formatRate(recentRequests / seconds)}
                  </span>
                  <span className="text-xs text-muted-foreground">
                    req/s · {homeI18n("trafficRecentWindow")}
                  </span>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <span className="inline-flex items-center gap-1.5">
                  <span
                    className={cn(
                      "size-1.5 shrink-0 rounded-full",
                      recent4xx > 0 ? "bg-warn" : "bg-muted-foreground/50",
                    )}
                  />
                  <span className="text-muted-foreground">4xx</span>
                  <span className="machine font-medium text-foreground">
                    {formatShare(recent4xx, recentRequests)}
                  </span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span
                    className={cn(
                      "size-1.5 shrink-0 rounded-full",
                      recent5xx > 0 ? "bg-down" : "bg-muted-foreground/50",
                    )}
                  />
                  <span className="text-muted-foreground">5xx</span>
                  <span
                    className={cn(
                      "machine font-medium",
                      recent5xx > 0 ? "text-down" : "text-foreground",
                    )}
                  >
                    {formatShare(recent5xx, recentRequests)}
                  </span>
                </span>
              </div>
            </div>
            <TimeChart
              title={homeI18n("trafficRequests")}
              hideTitle
              times={times}
              format={formatRate}
              defaultValues={[
                recentRequests / seconds,
                recent4xx / seconds,
                recent5xx / seconds,
              ]}
              defaultTimeLabel={homeI18n("trafficRecentWindow")}
              series={[
                {
                  key: "all",
                  label: homeI18n("trafficAll"),
                  values: perSecond(traffic.requests),
                  className: "text-chart-1",
                  area: true,
                },
                {
                  key: "4xx",
                  label: "4xx",
                  values: perSecond(traffic.status_4xx),
                  className: "text-warn",
                },
                {
                  key: "5xx",
                  label: "5xx",
                  values: perSecond(traffic.status_5xx),
                  className: "text-down",
                },
              ]}
            />
          </CardContent>
        </Card>

        <Card className="flex flex-col border-border">
          <CardContent className="flex flex-1 flex-col justify-between gap-3 p-4 sm:p-5">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <div className="text-xs font-medium text-muted-foreground">
                {homeI18n("trafficLatency")}
              </div>
              {upstreamTimedTotal > 0 && (
                <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
                  <span>{homeI18n("trafficUpstreamWait")}</span>
                  <span className="machine font-medium text-foreground">
                    {formatMs(upstreamWaitAvg)}
                  </span>
                </span>
              )}
            </div>
            <TimeChart
              title={homeI18n("trafficLatency")}
              hideTitle
              times={times}
              format={formatMs}
              defaultValues={[recentLatencyAvg, recentLatencyP95]}
              defaultTimeLabel={homeI18n("trafficRecentWindow")}
              series={[
                {
                  key: "avg",
                  label: homeI18n("trafficAverage"),
                  values: done(traffic.latency_avg),
                  className: "text-chart-1 dark:text-chart-2",
                  area: true,
                },
                {
                  key: "p95",
                  label: "p95",
                  values: done(traffic.latency_p95),
                  className: "text-chart-3 dark:text-chart-1",
                  dashed: true,
                },
              ]}
            />
          </CardContent>
        </Card>
      </div>

      {(upstreams.length > 0 || streamEntries.length > 0) && (
        <Card className="overflow-hidden border-border">
          {upstreams.length > 0 && (
            <div>
              <div className="sm:hidden">
                <div className="border-b border-border-subtle bg-surface-subtle/50 px-4 py-2 text-[12px] font-normal text-muted-foreground">
                  {homeI18n("trafficUpstream")}
                </div>
                <div className="divide-y divide-border-subtle">
                  {upstreams.map((upstream) => (
                    <div
                      key={upstream.name}
                      className="flex min-w-0 flex-col gap-1 px-4 py-2.5"
                    >
                      <div className="flex min-w-0 items-baseline justify-between gap-3">
                        <Link
                          to={`${UPSTREAMS}?name=${encodeURIComponent(upstream.name)}`}
                          title={upstream.name}
                          className="machine min-w-0 flex-1 truncate text-[13px] font-medium text-card-foreground hover:text-signal hover:underline"
                        >
                          {upstream.name}
                        </Link>
                        <span className="figure shrink-0 text-[13px] font-medium text-card-foreground">
                          {formatRate(upstream.rate)}{" "}
                          <span className="text-[11.5px] font-normal text-muted-foreground">
                            {homeI18n("trafficRateUnit")}
                          </span>
                        </span>
                      </div>
                      <div className="flex min-w-0 items-center justify-between gap-3 text-[12px] text-muted-foreground">
                        <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-0.5">
                          <span>
                            {homeI18n("trafficErrors")}{" "}
                            <span
                              className={cn(
                                "figure",
                                upstream.errors > 0
                                  ? "font-medium text-down"
                                  : "text-secondary-foreground",
                              )}
                            >
                              {formatShare(upstream.errors, upstream.requests)}
                            </span>
                          </span>
                          <span>
                            {homeI18n("trafficWait")}{" "}
                            <span className="figure text-secondary-foreground">
                              {upstream.timed ? formatMs(upstream.latency) : "—"}
                            </span>
                          </span>
                        </div>
                        <Sparkline
                          values={upstream.trend}
                          width={64}
                          height={18}
                          className="shrink-0 text-chart-1"
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
              <div className="hidden overflow-x-auto sm:block">
                <table className="w-full table-fixed text-[12.5px]">
                  <colgroup>
                    <col className="w-[36%]" />
                    <col className="w-[16%]" />
                    <col className="w-[16%]" />
                    <col className="w-[16%]" />
                    <col className="w-[16%]" />
                  </colgroup>
                  <thead>
                    <tr className="bg-surface-subtle/60 text-left text-[12px] text-muted-foreground dark:bg-surface-subtle/35">
                      <th className="px-4 py-2 font-normal sm:px-5">
                        {homeI18n("trafficUpstream")}
                      </th>
                      <th className="px-3 py-2 text-right font-normal">
                        {homeI18n("trafficRate")}
                      </th>
                      <th className="px-3 py-2 text-right font-normal">
                        {homeI18n("trafficErrors")}
                      </th>
                      <th className="px-3 py-2 text-right font-normal">
                        {homeI18n("trafficWait")}
                      </th>
                      <th className="px-4 py-2 text-right font-normal sm:px-5">
                        {homeI18n("trafficTrend")}
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle">
                    {upstreams.map((upstream) => (
                      <tr
                        key={upstream.name}
                        className="transition-colors hover:bg-accent/40"
                      >
                        <td className="px-4 py-2.5 sm:px-5">
                          <Link
                            to={`${UPSTREAMS}?name=${encodeURIComponent(upstream.name)}`}
                            title={upstream.name}
                            className="machine block w-full truncate font-medium text-card-foreground hover:text-signal hover:underline"
                          >
                            {upstream.name}
                          </Link>
                        </td>
                        <td className="figure px-3 py-2.5 text-right text-secondary-foreground">
                          {formatRate(upstream.rate)}
                        </td>
                        <td
                          className={cn(
                            "figure px-3 py-2.5 text-right text-secondary-foreground",
                            upstream.errors > 0 && "font-medium text-down",
                          )}
                        >
                          {formatShare(upstream.errors, upstream.requests)}
                        </td>
                        <td className="figure px-3 py-2.5 text-right text-secondary-foreground">
                          {upstream.timed ? formatMs(upstream.latency) : "—"}
                        </td>
                        <td className="px-4 py-2.5 sm:px-5">
                          <Sparkline
                            values={upstream.trend}
                            className="ml-auto text-chart-1"
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
          {streamsTable}
          <p className="border-t border-border px-4 py-2 text-[12px] text-muted-foreground sm:px-5">
            {homeI18n("trafficNote")}
          </p>
        </Card>
      )}
    </section>
  );
}
