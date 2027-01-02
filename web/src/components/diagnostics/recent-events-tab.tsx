import { Activity, RefreshCw, ShieldAlert } from "lucide-react";
import { Loading } from "@/components/loading";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type { EventKindFilter, RecentEventItem } from "@/helpers/diagnostics";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

function formatEventTime(ts: number): string {
  if (!ts) {
    return "—";
  }
  return new Date(ts * 1000).toLocaleString();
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

export function RecentEventsTab({
  isMobile,
  kindFilter,
  autoRefresh,
  loadingEvents,
  eventsLoaded,
  events,
  eventsError,
  onKindFilterChange,
  onAutoRefreshChange,
  onRefresh,
}: {
  isMobile: boolean;
  kindFilter: EventKindFilter;
  autoRefresh: boolean;
  loadingEvents: boolean;
  eventsLoaded: boolean;
  events: RecentEventItem[];
  eventsError: string | null;
  onKindFilterChange: (kind: EventKindFilter) => void;
  onAutoRefreshChange: (checked: boolean) => void;
  onRefresh: () => void;
}) {
  const i18n = useI18n();
  const diagI18n = useI18n("diagnostics");

  return (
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
                onClick={() => onKindFilterChange(kind)}
              >
                {kind === "all" ? diagI18n("filterAll") : kind}
              </button>
            ))}
          </div>
          <div className="inline-flex h-8 items-center gap-2 rounded-md border border-border bg-card px-2.5">
            <Switch
              size="sm"
              checked={autoRefresh}
              onCheckedChange={onAutoRefreshChange}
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
            onClick={onRefresh}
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
              onClick={onRefresh}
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
              onClick={onRefresh}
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
                <div key={ev.id} className="space-y-1.5 px-4 py-3 text-xs">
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
                        <span className="min-w-0 break-all">{requestText}</span>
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
                  <TableHead className="pl-5">{diagI18n("colTime")}</TableHead>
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
  );
}
