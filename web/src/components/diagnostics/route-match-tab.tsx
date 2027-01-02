import React from "react";
import { CheckCircle2, LoaderCircle, Play, XCircle } from "lucide-react";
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
import { Textarea } from "@/components/ui/textarea";
import {
  HTTP_METHODS,
  type RouteMatchResponse,
} from "@/helpers/diagnostics";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { LOCATIONS, UPSTREAMS } from "@/routers";

export function RouteMatchTab({
  isMobile,
  serverNames,
  selectedServer,
  method,
  host,
  path,
  query,
  cookie,
  headersText,
  simulating,
  autorunPending,
  simResult,
  onServerChange,
  onMethodChange,
  onHostChange,
  onPathChange,
  onQueryChange,
  onCookieChange,
  onHeadersTextChange,
  onSubmit,
}: {
  isMobile: boolean;
  serverNames: string[];
  selectedServer: string;
  method: string;
  host: string;
  path: string;
  query: string;
  cookie: string;
  headersText: string;
  simulating: boolean;
  autorunPending: boolean;
  simResult: RouteMatchResponse | null;
  onServerChange: (val: string) => void;
  onMethodChange: (val: string) => void;
  onHostChange: (val: string) => void;
  onPathChange: (val: string) => void;
  onQueryChange: (val: string) => void;
  onCookieChange: (val: string) => void;
  onHeadersTextChange: (val: string) => void;
  onSubmit: (e: React.FormEvent) => void;
}) {
  const diagI18n = useI18n("diagnostics");

  return (
    <div className="space-y-4">
      <Card className="border-border">
        <CardHeader className="border-b px-4 py-2.5 sm:px-5">
          <CardTitle className="region-label">
            {diagI18n("simulatorTitle")}
          </CardTitle>
        </CardHeader>
        <CardContent className="p-4 sm:p-5">
          <form onSubmit={onSubmit} className="space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div className="space-y-2">
                <Label className="text-[13px] font-medium text-muted-foreground">
                  {diagI18n("serverLabel")}
                </Label>
                <Select
                  value={selectedServer}
                  onValueChange={onServerChange}
                  disabled={serverNames.length === 0}
                >
                  <SelectTrigger className="w-full cursor-pointer">
                    <SelectValue placeholder={diagI18n("serverPlaceholder")} />
                  </SelectTrigger>
                  <SelectContent>
                    {serverNames.map((name) => (
                      <SelectItem key={name} value={name}>
                        {name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label className="text-[13px] font-medium text-muted-foreground">
                  {diagI18n("methodLabel")}
                </Label>
                <Select value={method} onValueChange={onMethodChange}>
                  <SelectTrigger className="w-full cursor-pointer">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {HTTP_METHODS.map((m) => (
                      <SelectItem key={m} value={m}>
                        {m}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label className="text-[13px] font-medium text-muted-foreground">
                  {diagI18n("hostLabel")}
                </Label>
                <Input
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  className="machine text-base sm:text-sm"
                  value={host}
                  onChange={(e) => onHostChange(e.target.value)}
                  placeholder="api.example.com"
                />
              </div>
              <div className="space-y-2">
                <Label className="text-[13px] font-medium text-muted-foreground">
                  {diagI18n("pathLabel")}
                </Label>
                <Input
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  className="machine text-base sm:text-sm"
                  value={path}
                  onChange={(e) => onPathChange(e.target.value)}
                  placeholder="/v1/chat/completions"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-2">
                <Label className="text-[13px] font-medium text-muted-foreground">
                  {diagI18n("queryLabel")}
                </Label>
                <Input
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  className="machine text-base sm:text-sm"
                  value={query}
                  onChange={(e) => onQueryChange(e.target.value)}
                  placeholder="version=2&debug=1"
                />
              </div>
              <div className="space-y-2">
                <Label className="text-[13px] font-medium text-muted-foreground">
                  {diagI18n("cookieLabel")}
                </Label>
                <Input
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  className="machine text-base sm:text-sm"
                  value={cookie}
                  onChange={(e) => onCookieChange(e.target.value)}
                  placeholder="canary=1; session=abc"
                />
              </div>
            </div>

            <div className="space-y-2">
              <Label className="text-[13px] font-medium text-muted-foreground">
                {diagI18n("headersLabel")}
              </Label>
              <Textarea
                rows={3}
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                className="machine text-base sm:text-xs"
                value={headersText}
                onChange={(e) => onHeadersTextChange(e.target.value)}
                placeholder={"x-canary: yes\nauthorization: Bearer token"}
              />
            </div>

            <div className="flex items-center justify-end border-t border-border-subtle pt-4">
              <Button
                type="submit"
                className="cursor-pointer gap-2"
                disabled={simulating || serverNames.length === 0}
              >
                {simulating ? (
                  <LoaderCircle className="h-4 w-4 animate-spin" />
                ) : (
                  <Play className="h-4 w-4" />
                )}
                {diagI18n("runSimulation")}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      {(simulating || (autorunPending && serverNames.length > 0)) &&
        !simResult && <Loading className="py-2" />}

      {simResult && (
        <div className="space-y-4">
          <Card className="border-border">
            <CardHeader
              className={cn(
                "px-4 py-3 sm:px-5",
                simResult.matched && "border-b",
              )}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <CardTitle className="flex items-center gap-2 text-base">
                  {simResult.matched ? (
                    <CheckCircle2 className="size-4 shrink-0 text-ok" />
                  ) : (
                    <XCircle className="size-4 shrink-0 text-muted-foreground" />
                  )}
                  {simResult.matched ? (
                    <Link
                      to={`${LOCATIONS}?name=${encodeURIComponent(simResult.matched.name)}`}
                      className="text-primary hover:underline"
                    >
                      {diagI18n("matchedLocation", {
                        name: simResult.matched.name,
                      })}
                    </Link>
                  ) : (
                    diagI18n("noRouteMatched")
                  )}
                </CardTitle>
                <Badge
                  variant="outline"
                  title={simResult.normalized_path}
                  className="machine max-w-full truncate text-xs"
                >
                  {diagI18n("normalizedPath")}: {simResult.normalized_path}
                </Badge>
              </div>
            </CardHeader>
            {simResult.matched && (
              <CardContent className="grid grid-cols-1 gap-4 p-4 text-sm sm:grid-cols-2 sm:p-5 lg:grid-cols-4">
                <div>
                  <div className="text-xs text-muted-foreground">
                    {diagI18n("upstreamLabel")}
                  </div>
                  <div className="machine font-medium break-all">
                    {simResult.matched.upstream ? (
                      <Link
                        to={`${UPSTREAMS}?name=${encodeURIComponent(simResult.matched.upstream)}`}
                        className="text-primary hover:underline"
                      >
                        {simResult.matched.upstream}
                      </Link>
                    ) : (
                      "—"
                    )}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground">
                    {diagI18n("fallbackUpstreamLabel")}
                  </div>
                  <div className="machine font-medium break-all">
                    {simResult.matched.fallback_upstream ? (
                      <Link
                        to={`${UPSTREAMS}?name=${encodeURIComponent(simResult.matched.fallback_upstream)}`}
                        className="text-primary hover:underline"
                      >
                        {simResult.matched.fallback_upstream}
                      </Link>
                    ) : (
                      "—"
                    )}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground">
                    {diagI18n("weightLabel")}
                  </div>
                  <div className="figure font-medium">
                    {simResult.matched.weight.toLocaleString()}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground">
                    {diagI18n("rewrittenUriLabel")}
                  </div>
                  <div className="machine font-medium break-all">
                    {simResult.matched.rewritten_uri || "—"}
                  </div>
                </div>
                <div className="sm:col-span-2 lg:col-span-4">
                  <div className="mb-1 text-xs text-muted-foreground">
                    {diagI18n("pluginsChainLabel")}
                  </div>
                  {simResult.matched.plugins.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5">
                      {simResult.matched.plugins.map((p, idx) => (
                        <Badge key={`${p}-${idx}`} variant="secondary">
                          {idx + 1}. {p}
                        </Badge>
                      ))}
                    </div>
                  ) : (
                    <span className="text-xs text-muted-foreground">—</span>
                  )}
                </div>
              </CardContent>
            )}
          </Card>

          <Card className="border-border">
            <CardHeader className="border-b px-4 py-2.5 sm:px-5">
              <CardTitle className="region-label">
                {diagI18n("candidatesTitle")}
              </CardTitle>
            </CardHeader>
            <CardContent className="p-0">
              {simResult.candidates.length === 0 ? (
                <p className="px-4 py-6 text-center text-sm text-muted-foreground">
                  {diagI18n("noCandidates")}
                </p>
              ) : isMobile ? (
                <div className="divide-y divide-border">
                  {simResult.candidates.map((item) => (
                    <div key={item.name} className="space-y-2 px-4 py-3">
                      <div className="flex items-start justify-between gap-2">
                        <Link
                          to={`${LOCATIONS}?name=${encodeURIComponent(item.name)}`}
                          title={item.name}
                          className="machine min-w-0 flex-1 truncate text-xs font-medium text-primary hover:underline"
                        >
                          {item.name}
                        </Link>
                        <Badge
                          variant={item.matched ? "default" : "outline"}
                          className="shrink-0"
                        >
                          {item.reason}
                        </Badge>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                        <span className="figure">
                          {diagI18n("colWeight")}:{" "}
                          <span className="font-medium text-foreground">
                            {item.weight}
                          </span>
                        </span>
                        <span
                          className="min-w-0 truncate"
                          title={item.upstream || undefined}
                        >
                          {diagI18n("colUpstream")}:{" "}
                          {item.upstream ? (
                            <Link
                              to={`${UPSTREAMS}?name=${encodeURIComponent(item.upstream)}`}
                              className="machine text-primary hover:underline"
                              title={item.upstream}
                            >
                              {item.upstream}
                            </Link>
                          ) : (
                            "—"
                          )}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <Badge
                          variant={
                            item.host_path_matched ? "secondary" : "outline"
                          }
                        >
                          {diagI18n("colHostPath")}{" "}
                          {item.host_path_matched ? "✓" : "✕"}
                        </Badge>
                        <Badge
                          variant={
                            item.conditions_matched ? "secondary" : "outline"
                          }
                        >
                          {diagI18n("colConditions")}{" "}
                          {item.conditions_matched ? "✓" : "✕"}
                        </Badge>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="pl-5">
                          {diagI18n("colLocation")}
                        </TableHead>
                        <TableHead className="figure text-right">
                          {diagI18n("colWeight")}
                        </TableHead>
                        <TableHead>{diagI18n("colUpstream")}</TableHead>
                        <TableHead>{diagI18n("colHostPath")}</TableHead>
                        <TableHead>{diagI18n("colConditions")}</TableHead>
                        <TableHead className="pr-5">
                          {diagI18n("colReason")}
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {simResult.candidates.map((item) => (
                        <TableRow key={item.name}>
                          <TableCell
                            className="machine max-w-[220px] truncate pl-5 font-medium"
                            title={item.name}
                          >
                            <Link
                              to={`${LOCATIONS}?name=${encodeURIComponent(item.name)}`}
                              className="text-primary hover:underline"
                            >
                              {item.name}
                            </Link>
                          </TableCell>
                          <TableCell className="figure text-right font-mono">
                            {item.weight}
                          </TableCell>
                          <TableCell
                            className="machine max-w-[220px] truncate text-xs"
                            title={item.upstream || undefined}
                          >
                            {item.upstream ? (
                              <Link
                                to={`${UPSTREAMS}?name=${encodeURIComponent(item.upstream)}`}
                                className="text-primary hover:underline"
                              >
                                {item.upstream}
                              </Link>
                            ) : (
                              "—"
                            )}
                          </TableCell>
                          <TableCell>
                            <Badge
                              variant={
                                item.host_path_matched ? "secondary" : "outline"
                              }
                            >
                              {item.host_path_matched ? "✓" : "✕"}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Badge
                              variant={
                                item.conditions_matched
                                  ? "secondary"
                                  : "outline"
                              }
                            >
                              {item.conditions_matched ? "✓" : "✕"}
                            </Badge>
                          </TableCell>
                          <TableCell className="pr-5">
                            <Badge
                              variant={item.matched ? "default" : "outline"}
                            >
                              {item.reason}
                            </Badge>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
