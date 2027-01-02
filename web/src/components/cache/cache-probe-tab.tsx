import React from "react";
import { ChevronRight, LoaderCircle, Search, Trash2 } from "lucide-react";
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
import { Textarea } from "@/components/ui/textarea";
import {
  ALL_BACKENDS_SENTINEL,
  formatCompactIndices,
  formatDurationSeconds,
  MANUAL_SENTINEL,
  type CacheLookupEntryItem,
  type CacheLookupResponse,
  type CachePluginSummary,
  type LookupMode,
} from "@/helpers/cache";
import { formatBytes } from "@/helpers/traffic-stats";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

function formatUnixSec(ts: number): string {
  if (!ts) {
    return "—";
  }
  return new Date(ts * 1000).toLocaleString();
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

export function CacheProbeTab({
  readOnly,
  controlPanel,
  pluginOptions,
  backendOptions,
  probePlugin,
  probeBackend,
  lookupMode,
  probeMethod,
  probeUrl,
  probeKey,
  probeNamespace,
  probeHeadersOpen,
  probeHeadersText,
  probing,
  purging,
  probeResult,
  probeTimestampSec,
  openHeadersKeys,
  onSelectPlugin,
  onBackendChange,
  onLookupModeChange,
  onMethodChange,
  onUrlChange,
  onKeyChange,
  onNamespaceChange,
  onToggleHeadersOpen,
  onHeadersTextChange,
  onSubmitProbe,
  onToggleEntryHeaders,
  onPurgeSingleHit,
}: {
  readOnly: boolean;
  controlPanel?: boolean;
  pluginOptions: CachePluginSummary[];
  backendOptions: Array<{ id: string; label: string }>;
  probePlugin: string;
  probeBackend: string;
  lookupMode: LookupMode;
  probeMethod: "GET" | "HEAD";
  probeUrl: string;
  probeKey: string;
  probeNamespace: string;
  probeHeadersOpen: boolean;
  probeHeadersText: string;
  probing: boolean;
  purging: boolean;
  probeResult: CacheLookupResponse | null;
  probeTimestampSec: number;
  openHeadersKeys: Record<string, boolean>;
  onSelectPlugin: (val: string) => void;
  onBackendChange: (val: string) => void;
  onLookupModeChange: (val: LookupMode) => void;
  onMethodChange: (val: "GET" | "HEAD") => void;
  onUrlChange: (val: string) => void;
  onKeyChange: (val: string) => void;
  onNamespaceChange: (val: string) => void;
  onToggleHeadersOpen: () => void;
  onHeadersTextChange: (val: string) => void;
  onSubmitProbe: (e: React.FormEvent) => void;
  onToggleEntryHeaders: (entryId: string) => void;
  onPurgeSingleHit: (entry: CacheLookupEntryItem) => void;
}) {
  const cacheI18n = useI18n("cachePage");

  return (
    <div className="space-y-4">
      <Card className="border-border">
        <CardHeader className="border-b px-4 py-2.5 sm:px-5">
          <CardTitle className="region-label flex items-center gap-2">
            <Search className="size-3.5 text-primary" />
            <span>{cacheI18n("probeTitle")}</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="p-4 sm:p-5">
          <form onSubmit={onSubmitProbe} className="space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div className="space-y-2">
                <Label className="text-[13px] font-medium text-muted-foreground">
                  {cacheI18n("pluginContext")}
                </Label>
                <Select value={probePlugin} onValueChange={onSelectPlugin}>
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
                <Select value={probeBackend} onValueChange={onBackendChange}>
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
                  onValueChange={(val) => onLookupModeChange(val as LookupMode)}
                >
                  <SelectTrigger className="w-full cursor-pointer">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="url">{cacheI18n("modeUrl")}</SelectItem>
                    <SelectItem value="key">{cacheI18n("modeKey")}</SelectItem>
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
                  onChange={(e) => onNamespaceChange(e.target.value)}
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
                      onMethodChange(val as "GET" | "HEAD")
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
                    onChange={(e) => onUrlChange(e.target.value)}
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
                  onChange={(e) => onKeyChange(e.target.value)}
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
                  onClick={onToggleHeadersOpen}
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
                      onChange={(e) => onHeadersTextChange(e.target.value)}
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
                  Boolean(controlPanel) ||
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
                    {!readOnly && (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={purging}
                        onClick={() => onPurgeSingleHit(entry)}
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
                      <span className="text-muted-foreground">Cache-Tag:</span>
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
                      onClick={() => onToggleEntryHeaders(entryId)}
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
                              <TableHead>{cacheI18n("headerValue")}</TableHead>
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
    </div>
  );
}
