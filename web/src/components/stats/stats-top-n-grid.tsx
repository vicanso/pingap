import React from "react";
import { Ban, Bot, Globe, Link2, LoaderCircle, Route, Users } from "lucide-react";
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
import { formatBytes, isBannableTopKey } from "@/helpers/traffic-stats";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import type { TopTrafficItem } from "@/states/traffic";

function TopNCard({
  title,
  icon,
  items,
  headerExtra,
  monoKey,
  allowBan,
  fullSpan,
  isMobile,
  readOnly,
  banningIp,
  onBanIp,
}: {
  title: string;
  icon: React.ReactNode;
  items: TopTrafficItem[];
  headerExtra?: React.ReactNode;
  monoKey?: boolean;
  allowBan?: boolean;
  fullSpan?: boolean;
  isMobile: boolean;
  readOnly: boolean;
  banningIp: string | null;
  onBanIp: (ip: string) => void;
}) {
  const statsI18n = useI18n("stats");
  const canBan = Boolean(allowBan && !readOnly);

  return (
    <Card
      className={cn(
        "overflow-hidden border-border",
        fullSpan && "lg:col-span-2",
      )}
    >
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 border-b bg-surface-subtle px-4 py-2.5 sm:px-5">
        <CardTitle className="region-label flex items-center gap-2">
          {icon}
          <span>{title}</span>
        </CardTitle>
        {headerExtra}
      </CardHeader>
      <CardContent className="p-0">
        {items.length === 0 ? (
          <p className="px-5 py-6 text-center text-xs text-muted-foreground">
            {statsI18n("noDimensionTraffic")}
          </p>
        ) : isMobile ? (
          <div className="divide-y divide-border-subtle">
            {items.map((item) => {
              const bannable = canBan && isBannableTopKey(item.key);
              return (
                <div
                  key={item.key}
                  className="flex items-center justify-between gap-2 px-4 py-2.5"
                >
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div
                      title={item.key}
                      className={cn(
                        "min-w-0 truncate text-xs font-medium text-foreground",
                        monoKey && "machine",
                      )}
                    >
                      {item.key}
                    </div>
                    <div className="figure text-[11px] text-muted-foreground">
                      {item.requests.toLocaleString()} req ·{" "}
                      <span className={cn(item.errors > 0 && "text-down")}>
                        {item.errors.toLocaleString()} err
                      </span>{" "}
                      · {formatBytes(item.bytes)}
                    </div>
                  </div>
                  {bannable && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={Boolean(banningIp)}
                      className="h-7 shrink-0 cursor-pointer gap-1 px-2 text-[11px]"
                      onClick={() => onBanIp(item.key)}
                    >
                      {banningIp === item.key ? (
                        <LoaderCircle className="size-3 animate-spin" />
                      ) : (
                        <Ban className="size-3" />
                      )}
                      {statsI18n("banIp")}
                    </Button>
                  )}
                </div>
              );
            })}
          </div>
        ) : (
          <Table className="table-fixed">
            <colgroup>
              <col className={canBan ? "w-[40%]" : "w-[50%]"} />
              <col className={canBan ? "w-[16%]" : "w-[18%]"} />
              <col className={canBan ? "w-[14%]" : "w-[16%]"} />
              <col className={canBan ? "w-[14%]" : "w-[16%]"} />
              {canBan && <col className="w-[16%]" />}
            </colgroup>
            <TableHeader>
              <TableRow>
                <TableHead className="pl-5">{statsI18n("colTopKey")}</TableHead>
                <TableHead className="text-right">
                  {statsI18n("colRequests")}
                </TableHead>
                <TableHead className="text-right">
                  {statsI18n("colErrors")}
                </TableHead>
                <TableHead className={cn("text-right", !canBan && "pr-5")}>
                  {statsI18n("colTraffic")}
                </TableHead>
                {canBan && (
                  <TableHead className="pr-5 text-right">
                    {statsI18n("colAction")}
                  </TableHead>
                )}
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((item) => {
                const bannable = canBan && isBannableTopKey(item.key);
                return (
                  <TableRow key={item.key}>
                    <TableCell
                      title={item.key}
                      className={cn(
                        "truncate pl-5 text-xs font-medium",
                        monoKey && "machine",
                      )}
                    >
                      {item.key}
                    </TableCell>
                    <TableCell className="figure text-right text-xs">
                      {item.requests.toLocaleString()}
                    </TableCell>
                    <TableCell
                      className={cn(
                        "figure text-right text-xs",
                        item.errors > 0
                          ? "font-medium text-down"
                          : "text-secondary-foreground",
                      )}
                    >
                      {item.errors.toLocaleString()}
                    </TableCell>
                    <TableCell
                      className={cn(
                        "figure text-right text-xs text-secondary-foreground",
                        !canBan && "pr-5",
                      )}
                    >
                      {formatBytes(item.bytes)}
                    </TableCell>
                    {canBan && (
                      <TableCell className="pr-5 text-right">
                        {bannable ? (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={Boolean(banningIp)}
                            className="h-7 cursor-pointer gap-1 px-2 text-[11px]"
                            onClick={() => onBanIp(item.key)}
                          >
                            {banningIp === item.key ? (
                              <LoaderCircle className="size-3 animate-spin" />
                            ) : (
                              <Ban className="size-3" />
                            )}
                            {statsI18n("banIp")}
                          </Button>
                        ) : (
                          "—"
                        )}
                      </TableCell>
                    )}
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

export function StatsTopNGrid({
  isMobile,
  readOnly,
  banningIp,
  topClientIps,
  topPaths,
  topUaCategories,
  topReferrers,
  topCountries,
  botRequests,
  botRatio,
  onBanIp,
}: {
  isMobile: boolean;
  readOnly: boolean;
  banningIp: string | null;
  topClientIps: TopTrafficItem[];
  topPaths: TopTrafficItem[];
  topUaCategories: TopTrafficItem[];
  topReferrers: TopTrafficItem[];
  topCountries: TopTrafficItem[];
  botRequests: number;
  botRatio: number;
  onBanIp: (ip: string) => void;
}) {
  const statsI18n = useI18n("stats");

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <TopNCard
        title={statsI18n("topClientIps")}
        icon={<Users className="size-3.5 text-primary" />}
        items={topClientIps}
        monoKey
        allowBan
        isMobile={isMobile}
        readOnly={readOnly}
        banningIp={banningIp}
        onBanIp={onBanIp}
      />
      <TopNCard
        title={statsI18n("topPaths")}
        icon={<Route className="size-3.5 text-primary" />}
        items={topPaths}
        monoKey
        isMobile={isMobile}
        readOnly={readOnly}
        banningIp={banningIp}
        onBanIp={onBanIp}
      />
      <TopNCard
        title={statsI18n("topUaCategories")}
        icon={<Bot className="size-3.5 text-primary" />}
        items={topUaCategories}
        headerExtra={
          <Badge variant="secondary" className="figure text-[11px]">
            {statsI18n("botRatioBadge", {
              ratio: (botRatio * 100).toFixed(1),
              total: botRequests.toLocaleString(),
            })}
          </Badge>
        }
        isMobile={isMobile}
        readOnly={readOnly}
        banningIp={banningIp}
        onBanIp={onBanIp}
      />
      <TopNCard
        title={statsI18n("topReferrers")}
        icon={<Link2 className="size-3.5 text-primary" />}
        items={topReferrers}
        monoKey
        isMobile={isMobile}
        readOnly={readOnly}
        banningIp={banningIp}
        onBanIp={onBanIp}
      />
      {topCountries.length > 0 && (
        <TopNCard
          title={statsI18n("topCountries")}
          icon={<Globe className="size-3.5 text-primary" />}
          items={topCountries}
          fullSpan
          isMobile={isMobile}
          readOnly={readOnly}
          banningIp={banningIp}
          onBanIp={onBanIp}
        />
      )}
    </div>
  );
}
