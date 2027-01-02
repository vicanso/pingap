import { Database, HardDrive, ShieldAlert, Zap } from "lucide-react";
import { Link } from "react-router-dom";
import { Loading } from "@/components/loading";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type { CacheStatusResponse } from "@/helpers/cache";
import { formatBytes } from "@/helpers/traffic-stats";
import { useI18n } from "@/i18n";
import { LOCATIONS, PLUGINS } from "@/routers";

export function CacheBackendsCard({
  status,
  statusError,
  loadingStatus,
  canPurgeInCurrentMode,
  onRetry,
  onProbeBackend,
  onClearBackend,
}: {
  status: CacheStatusResponse | null;
  statusError: string | null;
  loadingStatus: boolean;
  canPurgeInCurrentMode: boolean;
  onRetry: () => void;
  onProbeBackend: (backendId: string) => void;
  onClearBackend: (backendId: string) => void;
}) {
  const cacheI18n = useI18n("cachePage");
  const i18n = useI18n();

  return (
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
              onClick={onRetry}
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
                            <Badge variant="outline" className="text-[10px]">
                              {isMem
                                ? `${cacheI18n("memoryBackend")}${backend.runtime.mode ? ` · ${backend.runtime.mode}` : ""}`
                                : cacheI18n("fileBackend")}
                            </Badge>
                            {backend.runtime.hot_cache_max_bytes && (
                              <Badge variant="secondary" className="text-[10px]">
                                {cacheI18n("hotLayer", {
                                  size: formatBytes(
                                    backend.runtime.hot_cache_max_bytes,
                                  ),
                                })}
                              </Badge>
                            )}
                            {backend.runtime.size_scan_pending && (
                              <Badge variant="secondary" className="text-[10px]">
                                {cacheI18n("scanPending")}
                              </Badge>
                            )}
                            {backend.runtime.evicting && (
                              <Badge variant="secondary" className="text-[10px]">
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
                                total: backend.runtime.evictions.toLocaleString(),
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
                              stale: backend.phases.stales.toLocaleString(),
                              reval:
                                backend.phases.revalidated.toLocaleString(),
                              bypass: backend.phases.bypasses.toLocaleString(),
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
                              onClick={() => onProbeBackend(backend.id)}
                              className="h-7 cursor-pointer px-2 text-xs"
                            >
                              {cacheI18n("probeBackend")}
                            </Button>
                            {canPurgeInCurrentMode && (
                              <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                onClick={() => onClearBackend(backend.id)}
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
                                ? formatBytes(backend.runtime.max_size_bytes)
                                : cacheI18n("unlimited")
                            }`}
                      </span>
                      <span>
                        {cacheI18n("metaIndex", {
                          total: backend.meta_index_entries.toLocaleString(),
                        })}
                      </span>
                    </div>
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => onProbeBackend(backend.id)}
                        className="h-7 cursor-pointer px-2.5 text-xs"
                      >
                        {cacheI18n("probeBackend")}
                      </Button>
                      {canPurgeInCurrentMode && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => onClearBackend(backend.id)}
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
  );
}
