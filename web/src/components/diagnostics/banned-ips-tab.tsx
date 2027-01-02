import React from "react";
import {
  Ban,
  LoaderCircle,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { Loading } from "@/components/loading";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  DURATION_PRESETS,
  formatRemainingSec,
  type BanEntry,
} from "@/helpers/diagnostics";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

function formatBanTime(ts: number): string {
  if (!ts) {
    return "—";
  }
  return new Date(ts * 1000).toLocaleString();
}

export function BannedIpsTab({
  isMobile,
  readOnly,
  bans,
  loadingBans,
  bansLoaded,
  banIp,
  banDurationSecs,
  banReason,
  banning,
  unbanningIp,
  nowSec,
  onBanIpChange,
  onBanDurationChange,
  onBanReasonChange,
  onManualBan,
  onRefreshBans,
  onUnban,
}: {
  isMobile: boolean;
  readOnly: boolean;
  bans: BanEntry[];
  loadingBans: boolean;
  bansLoaded: boolean;
  banIp: string;
  banDurationSecs: string;
  banReason: string;
  banning: boolean;
  unbanningIp: string | null;
  nowSec: number;
  onBanIpChange: (val: string) => void;
  onBanDurationChange: (val: string) => void;
  onBanReasonChange: (val: string) => void;
  onManualBan: (e: React.FormEvent) => void;
  onRefreshBans: () => void;
  onUnban: (ip: string) => void;
}) {
  const diagI18n = useI18n("diagnostics");

  return (
    <div className="space-y-4">
      {!readOnly && (
        <Card className="border-border">
          <CardHeader className="border-b px-4 py-2.5 sm:px-5">
            <CardTitle className="region-label flex items-center gap-2">
              <ShieldAlert className="size-3.5 text-warn" />
              <span>{diagI18n("banFormTitle")}</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="p-4 sm:p-5">
            <form onSubmit={onManualBan} className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="space-y-1.5">
                  <Label
                    htmlFor="ban-ip-input"
                    className="text-xs font-medium text-muted-foreground"
                  >
                    {diagI18n("banIpLabel")}
                  </Label>
                  <Input
                    id="ban-ip-input"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    className="machine text-base sm:text-sm"
                    value={banIp}
                    onChange={(e) => onBanIpChange(e.target.value)}
                    placeholder="203.0.113.10"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label
                    htmlFor="ban-duration-input"
                    className="text-xs font-medium text-muted-foreground"
                  >
                    {diagI18n("banDurationLabel")}
                  </Label>
                  <Input
                    id="ban-duration-input"
                    type="number"
                    min={1}
                    className="figure text-base sm:text-sm"
                    value={banDurationSecs}
                    onChange={(e) => onBanDurationChange(e.target.value)}
                    placeholder="900"
                  />
                  <div className="flex flex-wrap items-center gap-1">
                    {DURATION_PRESETS.map((preset) => (
                      <button
                        key={preset.secs}
                        type="button"
                        onClick={() => onBanDurationChange(preset.secs)}
                        className={cn(
                          "machine cursor-pointer rounded border px-1.5 py-0.5 text-[11px] transition-colors",
                          banDurationSecs === preset.secs
                            ? "border-primary/50 bg-primary/10 text-foreground"
                            : "border-border bg-surface-subtle text-muted-foreground hover:text-foreground",
                        )}
                      >
                        {preset.label}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="space-y-1.5">
                  <Label
                    htmlFor="ban-reason-input"
                    className="text-xs font-medium text-muted-foreground"
                  >
                    {diagI18n("banReasonLabel")}
                  </Label>
                  <Input
                    id="ban-reason-input"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    className="text-base sm:text-sm"
                    value={banReason}
                    onChange={(e) => onBanReasonChange(e.target.value)}
                    placeholder={diagI18n("banReasonPlaceholder")}
                  />
                </div>
              </div>
              <div className="flex justify-end">
                <Button
                  type="submit"
                  size="sm"
                  disabled={banning || !banIp.trim()}
                  className="cursor-pointer gap-1.5"
                >
                  {banning ? (
                    <LoaderCircle className="size-3.5 animate-spin" />
                  ) : (
                    <Ban className="size-3.5" />
                  )}
                  {diagI18n("banSubmit")}
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      )}

      <Card className="border-border">
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5 sm:px-5">
          <div className="flex items-center gap-2">
            <Ban className="size-3.5 text-down" />
            <CardTitle className="region-label">
              {diagI18n("bansTitle")} ({bans.length.toLocaleString()})
            </CardTitle>
          </div>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-8 cursor-pointer gap-1.5 text-xs"
            disabled={loadingBans}
            onClick={onRefreshBans}
          >
            <RefreshCw
              className={cn("size-3.5", loadingBans && "animate-spin")}
            />
            {diagI18n("refresh")}
          </Button>
        </CardHeader>
        <CardContent className="p-0">
          {!bansLoaded || (loadingBans && bans.length === 0) ? (
            <Loading className="p-5" />
          ) : bans.length === 0 ? (
            <p className="px-4 py-8 text-center text-sm text-muted-foreground">
              {diagI18n("bansEmpty")}
            </p>
          ) : isMobile ? (
            <div className="divide-y divide-border">
              {bans.map((entry) => (
                <div key={entry.ip} className="space-y-2 px-4 py-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span
                      title={entry.ip}
                      className="machine min-w-0 flex-1 truncate font-medium text-foreground"
                    >
                      {entry.ip}
                    </span>
                    <Badge variant="outline" className="shrink-0">
                      {entry.source || "—"}
                    </Badge>
                  </div>
                  <p
                    title={entry.reason || undefined}
                    className="min-w-0 break-words text-secondary-foreground"
                  >
                    {entry.reason || "—"}
                  </p>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                    <span className="figure">
                      {diagI18n("banExpiresIn")}:{" "}
                      {formatRemainingSec(entry.expires_at, nowSec)} ·{" "}
                      {diagI18n("banHits")}: {entry.hits.toLocaleString()}
                    </span>
                    {!readOnly && (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={Boolean(unbanningIp)}
                        className="h-7 cursor-pointer gap-1 px-2 text-[11px]"
                        onClick={() => onUnban(entry.ip)}
                      >
                        {unbanningIp === entry.ip ? (
                          <LoaderCircle className="size-3 animate-spin" />
                        ) : (
                          <ShieldCheck className="size-3" />
                        )}
                        {diagI18n("unban")}
                      </Button>
                    )}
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
                      {diagI18n("colClientIp")}
                    </TableHead>
                    <TableHead>{diagI18n("banSource")}</TableHead>
                    <TableHead>{diagI18n("banReasonLabel")}</TableHead>
                    <TableHead className="figure text-right">
                      {diagI18n("banHits")}
                    </TableHead>
                    <TableHead>{diagI18n("banBannedAt")}</TableHead>
                    <TableHead>{diagI18n("banExpiresAt")}</TableHead>
                    {!readOnly && (
                      <TableHead className="pr-5 text-right">
                        {diagI18n("colActions")}
                      </TableHead>
                    )}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {bans.map((entry) => (
                    <TableRow key={entry.ip}>
                      <TableCell
                        className="machine max-w-[180px] truncate pl-5 font-medium"
                        title={entry.ip}
                      >
                        {entry.ip}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline">{entry.source || "—"}</Badge>
                      </TableCell>
                      <TableCell
                        className="max-w-[260px] truncate text-xs"
                        title={entry.reason || undefined}
                      >
                        {entry.reason || "—"}
                      </TableCell>
                      <TableCell className="figure text-right font-mono text-xs">
                        {entry.hits.toLocaleString()}
                      </TableCell>
                      <TableCell className="figure font-mono text-xs whitespace-nowrap text-muted-foreground">
                        {formatBanTime(entry.banned_at)}
                      </TableCell>
                      <TableCell
                        className="figure font-mono text-xs whitespace-nowrap"
                        title={formatBanTime(entry.expires_at)}
                      >
                        {formatRemainingSec(entry.expires_at, nowSec)}
                      </TableCell>
                      {!readOnly && (
                        <TableCell className="pr-5 text-right whitespace-nowrap">
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={Boolean(unbanningIp)}
                            className="h-7 cursor-pointer gap-1 px-2.5 text-xs"
                            onClick={() => onUnban(entry.ip)}
                          >
                            {unbanningIp === entry.ip ? (
                              <LoaderCircle className="size-3 animate-spin" />
                            ) : (
                              <ShieldCheck className="size-3" />
                            )}
                            {diagI18n("unban")}
                          </Button>
                        </TableCell>
                      )}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
