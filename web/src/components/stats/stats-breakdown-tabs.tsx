import { Link } from "react-router-dom";
import { Sparkline } from "@/components/time-chart";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  formatBytes,
  formatMs,
  formatRate,
  formatShare,
  isSpecialHostOrLocation,
  type BreakdownTab,
  type EntityBreakdownRow,
  type StreamBreakdownRow,
  type UpstreamBreakdownRow,
} from "@/helpers/traffic-stats";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { DIAGNOSTICS, LOCATIONS, STREAMS, UPSTREAMS } from "@/routers";
import type { ConfigData } from "@/helpers/sites";

export function StatsBreakdownTabs({
  activeTab,
  isMobile,
  totalRequests,
  hasLlm,
  hostRows,
  locationRows,
  upstreamRows,
  streamRows,
  config,
  onTabChange,
}: {
  activeTab: BreakdownTab;
  isMobile: boolean;
  totalRequests: number;
  hasLlm: boolean;
  hostRows: EntityBreakdownRow[];
  locationRows: EntityBreakdownRow[];
  upstreamRows: UpstreamBreakdownRow[];
  streamRows: StreamBreakdownRow[];
  config: Pick<ConfigData, "locations" | "upstreams">;
  onTabChange: (tab: string) => void;
}) {
  const statsI18n = useI18n("stats");

  return (
    <Tabs value={activeTab} onValueChange={onTabChange} className="space-y-3">
      <TabsList className="w-full justify-start overflow-x-auto sm:w-fit">
        <TabsTrigger value="hosts" className="cursor-pointer">
          {statsI18n("tabHosts")} ({hostRows.length})
        </TabsTrigger>
        <TabsTrigger value="locations" className="cursor-pointer">
          {statsI18n("tabLocations")} ({locationRows.length})
        </TabsTrigger>
        <TabsTrigger value="upstreams" className="cursor-pointer">
          {statsI18n("tabUpstreams")} ({upstreamRows.length})
        </TabsTrigger>
        <TabsTrigger value="streams" className="cursor-pointer">
          {statsI18n("tabStreams")} ({streamRows.length})
        </TabsTrigger>
      </TabsList>

      <TabsContent value="hosts">
        <Card className="overflow-hidden border-border">
          <CardContent className="p-0">
            {hostRows.length === 0 ? (
              <p className="px-5 py-8 text-center text-sm text-muted-foreground">
                {statsI18n("noDimensionTraffic")}
              </p>
            ) : isMobile ? (
              <div className="divide-y divide-border-subtle">
                {hostRows.map((row) => (
                  <div key={row.name} className="space-y-1 px-4 py-3">
                    <div className="flex items-center justify-between gap-2">
                      {isSpecialHostOrLocation(row.name) ? (
                        <Badge variant="secondary" className="machine">
                          {row.name}
                        </Badge>
                      ) : (
                        <Link
                          to={`${DIAGNOSTICS}?host=${encodeURIComponent(row.name)}`}
                          title={row.name}
                          className="machine min-w-0 flex-1 truncate font-medium text-card-foreground hover:text-primary hover:underline"
                        >
                          {row.name}
                        </Link>
                      )}
                      <span className="figure shrink-0 text-xs font-medium">
                        {row.requests.toLocaleString()} (
                        {formatShare(row.requests, totalRequests)})
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                      <span className="figure">
                        {formatRate(row.rps)}/s · {formatBytes(row.totalBytes)}{" "}
                        · {row.timed ? formatMs(row.avg) : "—"}
                      </span>
                      <Sparkline
                        values={row.trend}
                        width={64}
                        height={18}
                        className="text-chart-1"
                      />
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <Table className="table-fixed">
                  <colgroup>
                    <col className="w-[28%]" />
                    <col className="w-[14%]" />
                    <col className="w-[10%]" />
                    <col className="w-[14%]" />
                    <col className="w-[8%]" />
                    <col className="w-[8%]" />
                    <col className="w-[8%]" />
                    <col className="w-[10%]" />
                  </colgroup>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="pl-5">
                        {statsI18n("colHost")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("colRequests")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("colRps")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("colTraffic")}
                      </TableHead>
                      <TableHead className="text-right">4xx</TableHead>
                      <TableHead className="text-right">5xx</TableHead>
                      <TableHead className="text-right">
                        {statsI18n("colAvgLatency")}
                      </TableHead>
                      <TableHead className="pr-5 text-right">
                        {statsI18n("colTrend")}
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {hostRows.map((row) => (
                      <TableRow key={row.name}>
                        <TableCell className="pl-5">
                          {isSpecialHostOrLocation(row.name) ? (
                            <Badge variant="secondary" className="machine">
                              {row.name}
                            </Badge>
                          ) : (
                            <Link
                              to={`${DIAGNOSTICS}?host=${encodeURIComponent(row.name)}`}
                              title={row.name}
                              className="machine block truncate font-medium text-card-foreground hover:text-primary hover:underline"
                            >
                              {row.name}
                            </Link>
                          )}
                        </TableCell>
                        <TableCell className="figure text-right">
                          {row.requests.toLocaleString()}{" "}
                          <span className="text-xs text-muted-foreground">
                            ({formatShare(row.requests, totalRequests)})
                          </span>
                        </TableCell>
                        <TableCell className="figure text-right text-secondary-foreground">
                          {formatRate(row.rps)}
                        </TableCell>
                        <TableCell
                          className="figure text-right text-secondary-foreground"
                          title={`Tx ${formatBytes(row.tx)} / Rx ${formatBytes(row.rx)}`}
                        >
                          {formatBytes(row.totalBytes)}
                        </TableCell>
                        <TableCell
                          className={cn(
                            "figure text-right text-secondary-foreground",
                            row.s4xx > 0 && "text-warn",
                          )}
                        >
                          {formatShare(row.s4xx, row.requests)}
                        </TableCell>
                        <TableCell
                          className={cn(
                            "figure text-right text-secondary-foreground",
                            row.s5xx > 0 && "font-medium text-down",
                          )}
                        >
                          {formatShare(row.s5xx, row.requests)}
                        </TableCell>
                        <TableCell className="figure text-right text-secondary-foreground">
                          {row.timed ? formatMs(row.avg) : "—"}
                        </TableCell>
                        <TableCell className="pr-5">
                          <Sparkline
                            values={row.trend}
                            className="ml-auto text-chart-1"
                          />
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </CardContent>
        </Card>
      </TabsContent>

      <TabsContent value="locations">
        <Card className="overflow-hidden border-border">
          <CardContent className="p-0">
            {locationRows.length === 0 ? (
              <p className="px-5 py-8 text-center text-sm text-muted-foreground">
                {statsI18n("noDimensionTraffic")}
              </p>
            ) : isMobile ? (
              <div className="divide-y divide-border-subtle">
                {locationRows.map((row) => {
                  const hasConfig = Boolean(config.locations?.[row.name]);
                  return (
                    <div key={row.name} className="space-y-1 px-4 py-3">
                      <div className="flex items-center justify-between gap-2">
                        {isSpecialHostOrLocation(row.name) ? (
                          <Badge variant="secondary" className="machine">
                            {row.name}
                          </Badge>
                        ) : hasConfig ? (
                          <Link
                            to={`${LOCATIONS}?name=${encodeURIComponent(row.name)}`}
                            title={row.name}
                            className="min-w-0 flex-1 truncate font-medium text-card-foreground hover:text-primary hover:underline"
                          >
                            {row.name}
                          </Link>
                        ) : (
                          <span
                            title={row.name}
                            className="machine min-w-0 flex-1 truncate font-medium text-card-foreground"
                          >
                            {row.name}
                          </span>
                        )}
                        <span className="figure shrink-0 text-xs font-medium">
                          {row.requests.toLocaleString()} (
                          {formatShare(row.requests, totalRequests)})
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                        <span className="figure">
                          {formatRate(row.rps)}/s ·{" "}
                          {formatBytes(row.totalBytes)} ·{" "}
                          {row.timed ? formatMs(row.avg) : "—"}
                        </span>
                        <Sparkline
                          values={row.trend}
                          width={64}
                          height={18}
                          className="text-chart-1"
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <Table className="table-fixed">
                  <colgroup>
                    <col className="w-[28%]" />
                    <col className="w-[14%]" />
                    <col className="w-[10%]" />
                    <col className="w-[14%]" />
                    <col className="w-[8%]" />
                    <col className="w-[8%]" />
                    <col className="w-[8%]" />
                    <col className="w-[10%]" />
                  </colgroup>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="pl-5">
                        {statsI18n("colLocation")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("colRequests")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("colRps")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("colTraffic")}
                      </TableHead>
                      <TableHead className="text-right">4xx</TableHead>
                      <TableHead className="text-right">5xx</TableHead>
                      <TableHead className="text-right">
                        {statsI18n("colAvgLatency")}
                      </TableHead>
                      <TableHead className="pr-5 text-right">
                        {statsI18n("colTrend")}
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {locationRows.map((row) => {
                      const hasConfig = Boolean(config.locations?.[row.name]);
                      return (
                        <TableRow key={row.name}>
                          <TableCell className="pl-5">
                            {isSpecialHostOrLocation(row.name) ? (
                              <Badge variant="secondary" className="machine">
                                {row.name}
                              </Badge>
                            ) : hasConfig ? (
                              <Link
                                to={`${LOCATIONS}?name=${encodeURIComponent(row.name)}`}
                                title={row.name}
                                className="block truncate font-medium text-card-foreground hover:text-primary hover:underline"
                              >
                                {row.name}
                              </Link>
                            ) : (
                              <span
                                title={row.name}
                                className="machine block truncate font-medium text-card-foreground"
                              >
                                {row.name}
                              </span>
                            )}
                          </TableCell>
                          <TableCell className="figure text-right">
                            {row.requests.toLocaleString()}{" "}
                            <span className="text-xs text-muted-foreground">
                              ({formatShare(row.requests, totalRequests)})
                            </span>
                          </TableCell>
                          <TableCell className="figure text-right text-secondary-foreground">
                            {formatRate(row.rps)}
                          </TableCell>
                          <TableCell
                            className="figure text-right text-secondary-foreground"
                            title={`Tx ${formatBytes(row.tx)} / Rx ${formatBytes(row.rx)}`}
                          >
                            {formatBytes(row.totalBytes)}
                          </TableCell>
                          <TableCell
                            className={cn(
                              "figure text-right text-secondary-foreground",
                              row.s4xx > 0 && "text-warn",
                            )}
                          >
                            {formatShare(row.s4xx, row.requests)}
                          </TableCell>
                          <TableCell
                            className={cn(
                              "figure text-right text-secondary-foreground",
                              row.s5xx > 0 && "font-medium text-down",
                            )}
                          >
                            {formatShare(row.s5xx, row.requests)}
                          </TableCell>
                          <TableCell className="figure text-right text-secondary-foreground">
                            {row.timed ? formatMs(row.avg) : "—"}
                          </TableCell>
                          <TableCell className="pr-5">
                            <Sparkline
                              values={row.trend}
                              className="ml-auto text-chart-1"
                            />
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

      <TabsContent value="upstreams">
        <Card className="overflow-hidden border-border">
          <CardContent className="p-0">
            {upstreamRows.length === 0 ? (
              <p className="px-5 py-8 text-center text-sm text-muted-foreground">
                {statsI18n("noDimensionTraffic")}
              </p>
            ) : isMobile ? (
              <div className="divide-y divide-border-subtle">
                {upstreamRows.map((row) => {
                  const hasConfig = Boolean(config.upstreams?.[row.name]);
                  return (
                    <div key={row.name} className="space-y-1 px-4 py-3">
                      <div className="flex items-center justify-between gap-2">
                        {hasConfig ? (
                          <Link
                            to={`${UPSTREAMS}?name=${encodeURIComponent(row.name)}`}
                            title={row.name}
                            className="min-w-0 flex-1 truncate font-medium text-card-foreground hover:text-primary hover:underline"
                          >
                            {row.name}
                          </Link>
                        ) : (
                          <span
                            title={row.name}
                            className="machine min-w-0 flex-1 truncate font-medium text-card-foreground"
                          >
                            {row.name}
                          </span>
                        )}
                        <span className="figure shrink-0 text-xs font-medium">
                          {row.requests.toLocaleString()}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                        <span className="figure">
                          {formatRate(row.rps)}/s ·{" "}
                          <span
                            className={cn(
                              row.errors > 0 && "font-medium text-down",
                            )}
                          >
                            {formatShare(row.errors, row.requests)}
                          </span>{" "}
                          · {row.timed ? formatMs(row.avg) : "—"}
                        </span>
                        <Sparkline
                          values={row.trend}
                          width={64}
                          height={18}
                          className="text-chart-1"
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <Table className="table-fixed">
                  <colgroup>
                    <col className="w-[26%]" />
                    <col className="w-[12%]" />
                    <col className="w-[10%]" />
                    <col className="w-[10%]" />
                    <col className="w-[14%]" />
                    <col className="w-[16%]" />
                    {hasLlm && <col className="w-[12%]" />}
                    <col className="w-[12%]" />
                  </colgroup>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="pl-5">
                        {statsI18n("colUpstream")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("colRequests")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("colRps")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("colErrors")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("colTraffic")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("colWait")}
                      </TableHead>
                      {hasLlm && (
                        <TableHead className="text-right">
                          {statsI18n("colTokens")}
                        </TableHead>
                      )}
                      <TableHead className="pr-5 text-right">
                        {statsI18n("colTrend")}
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {upstreamRows.map((row) => {
                      const hasConfig = Boolean(config.upstreams?.[row.name]);
                      return (
                        <TableRow key={row.name}>
                          <TableCell className="pl-5">
                            {hasConfig ? (
                              <Link
                                to={`${UPSTREAMS}?name=${encodeURIComponent(row.name)}`}
                                title={row.name}
                                className="block truncate font-medium text-card-foreground hover:text-primary hover:underline"
                              >
                                {row.name}
                              </Link>
                            ) : (
                              <span
                                title={row.name}
                                className="machine block truncate font-medium text-card-foreground"
                              >
                                {row.name}
                              </span>
                            )}
                          </TableCell>
                          <TableCell className="figure text-right">
                            {row.requests.toLocaleString()}
                          </TableCell>
                          <TableCell className="figure text-right text-secondary-foreground">
                            {formatRate(row.rps)}
                          </TableCell>
                          <TableCell
                            className={cn(
                              "figure text-right text-secondary-foreground",
                              row.errors > 0 && "font-medium text-down",
                            )}
                          >
                            {formatShare(row.errors, row.requests)}
                          </TableCell>
                          <TableCell
                            className="figure text-right text-secondary-foreground"
                            title={`Tx ${formatBytes(row.tx)} / Rx ${formatBytes(row.rx)}`}
                          >
                            {formatBytes(row.totalBytes)}
                          </TableCell>
                          <TableCell className="figure text-right text-secondary-foreground">
                            {row.timed
                              ? `${formatMs(row.avg)} / ${formatMs(row.max)}`
                              : "—"}
                          </TableCell>
                          {hasLlm && (
                            <TableCell className="figure text-right text-secondary-foreground">
                              {row.tokens > 0
                                ? row.tokens.toLocaleString()
                                : "—"}
                            </TableCell>
                          )}
                          <TableCell className="pr-5">
                            <Sparkline
                              values={row.trend}
                              className="ml-auto text-chart-1"
                            />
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

      <TabsContent value="streams">
        <Card className="overflow-hidden border-border">
          <CardContent className="p-0">
            {streamRows.length === 0 ? (
              <p className="px-5 py-8 text-center text-sm text-muted-foreground">
                {statsI18n("noStreams")}
              </p>
            ) : isMobile ? (
              <div className="divide-y divide-border-subtle">
                {streamRows.map((stream) => (
                  <div key={stream.name} className="space-y-1 px-4 py-3">
                    <div className="flex items-center justify-between gap-2">
                      <Link
                        to={`${STREAMS}?name=${encodeURIComponent(stream.name)}`}
                        title={stream.name}
                        className="machine min-w-0 flex-1 truncate font-medium text-card-foreground hover:text-primary hover:underline"
                      >
                        {stream.name}
                      </Link>
                      <span className="figure shrink-0 text-xs font-medium">
                        {stream.active_connections.toLocaleString()}{" "}
                        {statsI18n("streamActive")}
                      </span>
                    </div>
                    <div className="figure flex flex-wrap justify-between gap-2 text-xs text-muted-foreground">
                      <span>
                        {statsI18n("streamTotal")}:{" "}
                        {stream.connections_total.toLocaleString()}
                      </span>
                      <span>
                        Rx {formatBytes(stream.rx_bytes)} · Tx{" "}
                        {formatBytes(stream.tx_bytes)}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <Table className="table-fixed">
                  <colgroup>
                    <col className="w-[36%]" />
                    <col className="w-[16%]" />
                    <col className="w-[16%]" />
                    <col className="w-[16%]" />
                    <col className="w-[16%]" />
                  </colgroup>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="pl-5">
                        {statsI18n("colStream")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("streamActive")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("streamTotal")}
                      </TableHead>
                      <TableHead className="text-right">
                        {statsI18n("seriesRx")}
                      </TableHead>
                      <TableHead className="pr-5 text-right">
                        {statsI18n("seriesTx")}
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {streamRows.map((stream) => (
                      <TableRow key={stream.name}>
                        <TableCell className="pl-5">
                          <Link
                            to={`${STREAMS}?name=${encodeURIComponent(stream.name)}`}
                            title={stream.name}
                            className="machine block truncate font-medium text-card-foreground hover:text-primary hover:underline"
                          >
                            {stream.name}
                          </Link>
                        </TableCell>
                        <TableCell className="figure text-right text-secondary-foreground">
                          {stream.active_connections.toLocaleString()}
                        </TableCell>
                        <TableCell className="figure text-right text-secondary-foreground">
                          {stream.connections_total.toLocaleString()}
                        </TableCell>
                        <TableCell className="figure text-right text-secondary-foreground">
                          {formatBytes(stream.rx_bytes)}
                        </TableCell>
                        <TableCell className="figure pr-5 text-right text-secondary-foreground">
                          {formatBytes(stream.tx_bytes)}
                        </TableCell>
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
  );
}
