import {
  ClipboardCopy,
  Eraser,
  Pause,
  Play,
  Radio,
  RefreshCw,
} from "lucide-react";
import { Link } from "react-router-dom";
import { Loading } from "@/components/loading";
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  buildCurlCommand,
  HTTP_METHODS,
  type LiveRequestEntry,
  type SampleRateOption,
} from "@/helpers/diagnostics";
import { formatBytes } from "@/helpers/traffic-stats";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { LOCATIONS, UPSTREAMS } from "@/routers";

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

export function LiveRequestsTab({
  isMobile,
  liveRequests,
  filteredLiveRequests,
  livePaused,
  liveSampleRate,
  liveHost,
  liveStatus,
  livePathPrefix,
  liveLocation,
  liveMethod,
  liveStreamState,
  liveStreamError,
  onSampleRateChange,
  onTogglePaused,
  onClear,
  onReconnect,
  onHostChange,
  onStatusChange,
  onPathPrefixChange,
  onLocationChange,
  onMethodChange,
  onSimulateFromLive,
  onCopyCurl,
}: {
  isMobile: boolean;
  liveRequests: LiveRequestEntry[];
  filteredLiveRequests: LiveRequestEntry[];
  livePaused: boolean;
  liveSampleRate: SampleRateOption;
  liveHost: string;
  liveStatus: string;
  livePathPrefix: string;
  liveLocation: string;
  liveMethod: string;
  liveStreamState: "idle" | "connecting" | "streaming" | "error";
  liveStreamError: string;
  onSampleRateChange: (val: SampleRateOption) => void;
  onTogglePaused: () => void;
  onClear: () => void;
  onReconnect: () => void;
  onHostChange: (val: string) => void;
  onStatusChange: (val: string) => void;
  onPathPrefixChange: (val: string) => void;
  onLocationChange: (val: string) => void;
  onMethodChange: (val: string) => void;
  onSimulateFromLive: (entry: LiveRequestEntry) => void;
  onCopyCurl: (entry: LiveRequestEntry) => void;
}) {
  const diagI18n = useI18n("diagnostics");
  const displayLiveStreamState = livePaused ? "paused" : liveStreamState;

  return (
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
            <Select value={liveSampleRate} onValueChange={onSampleRateChange}>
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
            onClick={onTogglePaused}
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
            onClick={onClear}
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
              onClick={onReconnect}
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
            onChange={(e) => onHostChange(e.target.value)}
            placeholder={diagI18n("liveFilterHost")}
          />
          <Input
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            enterKeyHint="search"
            className="machine h-9 w-[140px] text-base sm:h-8 sm:text-sm"
            value={liveStatus}
            onChange={(e) => onStatusChange(e.target.value)}
            placeholder={diagI18n("liveFilterStatus")}
          />
          <Input
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            enterKeyHint="search"
            className="machine h-9 min-w-[140px] flex-1 text-base sm:h-8 sm:max-w-[220px] sm:text-sm"
            value={livePathPrefix}
            onChange={(e) => onPathPrefixChange(e.target.value)}
            placeholder={diagI18n("liveFilterPath")}
          />
          <Input
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            enterKeyHint="search"
            className="machine h-9 min-w-[130px] flex-1 text-base sm:h-8 sm:max-w-[180px] sm:text-sm"
            value={liveLocation}
            onChange={(e) => onLocationChange(e.target.value)}
            placeholder={diagI18n("liveFilterLocation")}
          />
          <Select value={liveMethod} onValueChange={onMethodChange}>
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
        (liveStreamState === "idle" || liveStreamState === "connecting") &&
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
                    onClick={() => onSimulateFromLive(entry)}
                  >
                    <Play className="size-3" />
                    {diagI18n("liveSimulateRoute")}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-7 cursor-pointer gap-1 px-2 text-[11px]"
                    onClick={() => onCopyCurl(entry)}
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
                  <TableHead className="pl-5">{diagI18n("colTime")}</TableHead>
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
                          entry.upstream_addr || entry.upstream || undefined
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
                            onClick={() => onSimulateFromLive(entry)}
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
                            onClick={() => onCopyCurl(entry)}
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
  );
}
