import { ArrowRight, Network } from "lucide-react";
import { Link } from "react-router-dom";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { SERVERS, STREAMS } from "@/routers";
import type { Server } from "@/states/config";

interface LocationListenersStripProps {
  serverNames: string[];
  streamNames: string[];
  servers?: Record<string, Server>;
  allLocationsCount: number;
  activeServerFilter: string | null;
  showAllListeners: boolean;
  onSelectServerFilter: (serverFilter: string | null) => void;
  onToggleShowAll: () => void;
}

export function LocationListenersStrip({
  serverNames,
  streamNames,
  servers,
  allLocationsCount,
  activeServerFilter,
  showAllListeners,
  onSelectServerFilter,
  onToggleShowAll,
}: LocationListenersStripProps) {
  const locationI18n = useI18n("location");

  if (serverNames.length === 0 && streamNames.length === 0) {
    return null;
  }

  const maxCollapsedServers = 6;
  const baseVisibleServers =
    showAllListeners || serverNames.length <= maxCollapsedServers
      ? serverNames
      : serverNames.slice(0, maxCollapsedServers);
  const visibleServers =
    activeServerFilter && !baseVisibleServers.includes(activeServerFilter)
      ? [...baseVisibleServers, activeServerFilter]
      : baseVisibleServers;
  const hiddenServerCount = Math.max(
    0,
    serverNames.length - visibleServers.length,
  );

  return (
    <section className="mb-4 rounded-lg border border-border bg-card px-3.5 py-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <span className="region-label">
            {locationI18n("associatedListeners")}
          </span>
          {activeServerFilter && (
            <span
              className="machine truncate text-xs text-muted-foreground"
              title={activeServerFilter}
            >
              {locationI18n("filterByServer", { server: activeServerFilter })}
            </span>
          )}
        </div>
        {streamNames.length > 0 && (
          <Link
            to={STREAMS}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-border bg-surface-subtle px-2 py-1 text-xs font-medium text-muted-foreground transition-colors hover:border-foreground/25 hover:text-foreground"
          >
            <Network className="size-3.5 shrink-0" />
            <span className="figure">
              {locationI18n("l4StreamsSummary", { count: streamNames.length })}
            </span>
            <ArrowRight className="size-3 shrink-0" />
          </Link>
        )}
      </div>
      {serverNames.length > 0 && (
        <div className="mt-2 flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            aria-pressed={!activeServerFilter}
            onClick={() => onSelectServerFilter(null)}
            className={cn(
              "inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs transition-colors",
              !activeServerFilter
                ? "border-signal bg-signal/[0.08] font-medium text-foreground"
                : "border-border bg-surface-subtle text-muted-foreground hover:border-foreground/25 hover:text-foreground",
            )}
          >
            <span>{locationI18n("allListeners")}</span>
            <span className="figure machine rounded border border-border bg-card px-1 py-0.5 text-[10px] leading-none text-muted-foreground">
              {allLocationsCount}
            </span>
          </button>
          {visibleServers.map((srvName) => {
            const srv = servers?.[srvName];
            const routeCount = (srv?.locations || []).length;
            const isSelected = activeServerFilter === srvName;
            const srvTitle = srv?.addr
              ? `${srvName} (${srv.addr})`
              : srvName;
            return (
              <div
                key={srvName}
                className={cn(
                  "inline-flex min-w-0 max-w-full items-stretch overflow-hidden rounded-md border transition-colors",
                  isSelected
                    ? "border-signal bg-signal/[0.08]"
                    : "border-border bg-card hover:border-foreground/25",
                )}
              >
                <button
                  type="button"
                  aria-pressed={isSelected}
                  title={srvTitle}
                  onClick={() =>
                    onSelectServerFilter(isSelected ? null : srvName)
                  }
                  className="flex min-w-0 cursor-pointer items-center gap-1.5 px-2.5 py-1 text-left text-xs transition-colors hover:bg-accent/35"
                >
                  <span
                    className={cn(
                      "size-1.5 shrink-0 rounded-full",
                      isSelected
                        ? "bg-signal"
                        : routeCount > 0
                          ? "bg-ok"
                          : "bg-muted-foreground/50",
                    )}
                  />
                  <span className="machine max-w-[160px] truncate font-medium text-foreground">
                    {srvName}
                  </span>
                  <span
                    className="figure machine shrink-0 rounded border border-border bg-surface-subtle px-1 py-0.5 text-[10px] leading-none text-muted-foreground"
                    title={locationI18n("mountedRoutesCount", {
                      count: routeCount,
                    })}
                  >
                    {routeCount}
                  </span>
                </button>
                <Link
                  to={`${SERVERS}?name=${encodeURIComponent(srvName)}`}
                  title={locationI18n("openServer", { server: srvName })}
                  aria-label={locationI18n("openServer", { server: srvName })}
                  className="flex shrink-0 items-center border-l border-border/70 px-1.5 text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
                >
                  <ArrowRight className="size-3" />
                </Link>
              </div>
            );
          })}
          {serverNames.length > maxCollapsedServers && (
            <button
              type="button"
              onClick={onToggleShowAll}
              className="inline-flex cursor-pointer items-center rounded-md border border-dashed border-border bg-surface-subtle/60 px-2.5 py-1 text-xs font-medium text-muted-foreground transition-colors hover:border-foreground/25 hover:text-foreground"
            >
              {showAllListeners
                ? locationI18n("showLessListeners")
                : locationI18n("showMoreListeners", {
                    count: hiddenServerCount,
                  })}
            </button>
          )}
        </div>
      )}
    </section>
  );
}
