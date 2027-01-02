import { Activity, LoaderCircle } from "lucide-react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

export interface BackendStatusDetail {
  addr: string;
  healthy: boolean;
  circuit_state: "closed" | "half_open" | "open";
  failure_rate_percent: number;
  rps: number;
  total_requests: number;
}

export interface UpstreamStatusEntry {
  name: string;
  healthy: number;
  total: number;
  processing: number;
  connected?: number | null;
  backends: BackendStatusDetail[];
}

export interface UpstreamsStatusResponse {
  control_panel?: boolean;
  upstreams: UpstreamStatusEntry[];
}

interface UpstreamLiveBackendsCardProps {
  loading: boolean;
  entry?: UpstreamStatusEntry;
}

export function UpstreamLiveBackendsCard({
  loading,
  entry,
}: UpstreamLiveBackendsCardProps) {
  const upstreamI18n = useI18n("upstream");

  if (!entry) {
    if (!loading) {
      return null;
    }
    return (
      <Card className="mb-4 overflow-hidden border-border">
        <CardHeader className="flex flex-row items-center justify-between gap-2 border-b bg-surface-subtle px-4 py-2.5 sm:px-5">
          <CardTitle className="region-label flex items-center gap-2">
            <Activity className="size-3.5 text-primary" />
            <span>{upstreamI18n("liveBackendsTitle")}</span>
          </CardTitle>
          <LoaderCircle className="size-3.5 animate-spin text-muted-foreground" />
        </CardHeader>
        <CardContent className="space-y-2.5 px-4 py-4 sm:px-5">
          <Skeleton className="h-8 w-full" />
          <Skeleton className="h-8 w-full" />
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="mb-4 overflow-hidden border-border">
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 border-b bg-surface-subtle px-4 py-2.5 sm:px-5">
        <CardTitle className="region-label flex items-center gap-2">
          <Activity className="size-3.5 text-primary" />
          <span>{upstreamI18n("liveBackendsTitle")}</span>
        </CardTitle>
        <div className="figure flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
          <span>
            {upstreamI18n("poolProcessing")}:{" "}
            <span className="font-medium text-foreground">
              {entry.processing.toLocaleString()}
            </span>
          </span>
          {entry.connected != null && (
            <span>
              {upstreamI18n("poolConnected")}:{" "}
              <span className="font-medium text-foreground">
                {entry.connected.toLocaleString()}
              </span>
            </span>
          )}
        </div>
      </CardHeader>
      <CardContent className="p-0">
        {entry.backends.length === 0 ? (
          <p className="px-5 py-6 text-center text-sm text-muted-foreground">
            {upstreamI18n("noBackendsResolved")}
          </p>
        ) : (
          <>
            <div className="divide-y divide-border-subtle sm:hidden">
              {entry.backends.map((backend) => (
                <div key={backend.addr} className="space-y-1.5 px-4 py-3">
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className="machine min-w-0 flex-1 truncate font-medium"
                      title={backend.addr}
                    >
                      {backend.addr}
                    </span>
                    <Badge
                      variant={
                        backend.circuit_state === "open"
                          ? "destructive"
                          : backend.circuit_state === "half_open"
                            ? "secondary"
                            : "outline"
                      }
                      className={cn(
                        "shrink-0 text-[11px]",
                        backend.circuit_state === "half_open" &&
                          "border-warn/40 bg-warn/15 text-warn",
                        backend.circuit_state === "closed" &&
                          backend.healthy &&
                          "border-ok/35 bg-ok/10 text-ok",
                      )}
                    >
                      {backend.healthy
                        ? upstreamI18n("backendHealthy")
                        : upstreamI18n("backendUnhealthy")}
                      {backend.circuit_state !== "closed" &&
                        ` · ${upstreamI18n(
                          backend.circuit_state === "open"
                            ? "circuitOpenShort"
                            : "circuitHalfOpenShort",
                        )}`}
                    </Badge>
                  </div>
                  <div className="figure flex flex-wrap justify-between gap-2 text-xs text-muted-foreground">
                    <span>
                      {backend.rps < 10
                        ? backend.rps.toFixed(1)
                        : Math.round(backend.rps)}{" "}
                      req/s
                    </span>
                    <span>
                      {upstreamI18n("failureRate")}:{" "}
                      {backend.failure_rate_percent.toFixed(1)}%
                    </span>
                    <span>
                      {upstreamI18n("totalRequests")}:{" "}
                      {backend.total_requests.toLocaleString()}
                    </span>
                  </div>
                </div>
              ))}
            </div>
            <div className="hidden overflow-x-auto sm:block">
              <Table className="table-fixed">
                <colgroup>
                  <col className="w-[34%]" />
                  <col className="w-[14%]" />
                  <col className="w-[16%]" />
                  <col className="w-[12%]" />
                  <col className="w-[12%]" />
                  <col className="w-[12%]" />
                </colgroup>
                <TableHeader>
                  <TableRow>
                    <TableHead className="pl-5">
                      {upstreamI18n("backendAddr")}
                    </TableHead>
                    <TableHead>{upstreamI18n("healthyStatus")}</TableHead>
                    <TableHead>{upstreamI18n("circuitState")}</TableHead>
                    <TableHead className="text-right">RPS</TableHead>
                    <TableHead className="text-right">
                      {upstreamI18n("failureRate")}
                    </TableHead>
                    <TableHead className="pr-5 text-right">
                      {upstreamI18n("totalRequests")}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {entry.backends.map((backend) => (
                    <TableRow key={backend.addr}>
                      <TableCell className="pl-5">
                        <span
                          className="machine block truncate font-medium"
                          title={backend.addr}
                        >
                          {backend.addr}
                        </span>
                      </TableCell>
                      <TableCell>
                        <span className="inline-flex items-center gap-1.5 text-xs">
                          <span
                            className={cn(
                              "size-1.5 shrink-0 rounded-full",
                              backend.healthy ? "bg-ok" : "bg-down",
                            )}
                          />
                          <span
                            className={
                              backend.healthy
                                ? "text-foreground"
                                : "font-medium text-down"
                            }
                          >
                            {backend.healthy
                              ? upstreamI18n("backendHealthy")
                              : upstreamI18n("backendUnhealthy")}
                          </span>
                        </span>
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant={
                            backend.circuit_state === "open"
                              ? "destructive"
                              : backend.circuit_state === "half_open"
                                ? "secondary"
                                : "outline"
                          }
                          className={cn(
                            "text-[11px]",
                            backend.circuit_state === "half_open" &&
                              "border-warn/40 bg-warn/15 text-warn",
                            backend.circuit_state === "closed" &&
                              "border-ok/35 bg-ok/10 text-ok",
                          )}
                        >
                          {upstreamI18n(
                            backend.circuit_state === "open"
                              ? "circuitOpen"
                              : backend.circuit_state === "half_open"
                                ? "circuitHalfOpen"
                                : "circuitClosed",
                          )}
                        </Badge>
                      </TableCell>
                      <TableCell className="figure text-right text-secondary-foreground">
                        {backend.rps < 10
                          ? backend.rps.toFixed(1)
                          : Math.round(backend.rps).toLocaleString()}
                      </TableCell>
                      <TableCell
                        className={cn(
                          "figure text-right text-secondary-foreground",
                          backend.failure_rate_percent > 0 &&
                            "font-medium text-warn",
                        )}
                      >
                        {backend.failure_rate_percent.toFixed(1)}%
                      </TableCell>
                      <TableCell className="figure pr-5 text-right text-secondary-foreground">
                        {backend.total_requests.toLocaleString()}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
