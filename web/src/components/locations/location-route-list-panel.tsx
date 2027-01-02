import { Plus, Search, X } from "lucide-react";
import { Link } from "react-router-dom";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { LOCATIONS } from "@/routers";
import { getLocationWeight } from "@/states/config";
import { getLocationMountedServers } from "@/helpers/config-relations";
import type { ConfigData } from "@/helpers/sites";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

interface LocationRouteListPanelProps {
  isCompact: boolean;
  isCreating: boolean;
  readOnly: boolean;
  activeLocation: string;
  allLocationsCount: number;
  filteredLocations: string[];
  config: ConfigData;
  searchQuery: string;
  activeServerFilter: string | null;
  onSearchQueryChange: (nextQuery: string) => void;
  onClearServerFilter: () => void;
  onSelectNewLocation: () => void;
}

export function LocationRouteListPanel({
  isCompact,
  isCreating,
  readOnly,
  activeLocation,
  allLocationsCount,
  filteredLocations,
  config,
  searchQuery,
  activeServerFilter,
  onSearchQueryChange,
  onClearServerFilter,
  onSelectNewLocation,
}: LocationRouteListPanelProps) {
  const locationI18n = useI18n("location");
  const i18n = useI18n();
  const trimmedQuery = searchQuery.trim().toLowerCase();

  return (
    <div className="overflow-hidden rounded-lg border border-border bg-card">
      <div className="flex items-center justify-between gap-2 border-b border-border bg-surface-subtle/75 px-3.5 py-2.5 dark:bg-surface-subtle/40">
        <span className="truncate text-xs font-semibold tracking-tight text-foreground">
          {locationI18n("routeListTitle")}
        </span>
        <span className="figure machine shrink-0 rounded border border-border bg-card px-1.5 py-0.5 text-[11px] text-muted-foreground">
          {filteredLocations.length.toLocaleString()}
        </span>
      </div>
      <div className="border-b border-border px-3 py-2">
        <div className="relative flex items-center">
          <Search className="pointer-events-none absolute left-2.5 size-3.5 text-muted-foreground" />
          <Input
            value={searchQuery}
            onChange={(e) => onSearchQueryChange(e.target.value)}
            placeholder={locationI18n("searchPlaceholder")}
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            enterKeyHint="search"
            className="machine h-8 pl-8 pr-7 text-base md:text-xs"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => onSearchQueryChange("")}
              aria-label={i18n("clearSearch")}
              className="absolute right-2 cursor-pointer text-muted-foreground hover:text-foreground"
            >
              <X className="size-3.5" />
            </button>
          )}
        </div>
      </div>
      <div
        className={cn(
          "divide-y divide-border",
          !isCompact &&
            "max-h-[calc(100dvh-20rem)] overflow-y-auto overscroll-contain",
        )}
      >
        {filteredLocations.length === 0 ? (
          <div className="px-4 py-8 text-center">
            <p className="text-xs text-muted-foreground">
              {allLocationsCount === 0
                ? locationI18n("empty")
                : locationI18n("emptyFiltered")}
            </p>
            <div className="mt-3 flex flex-wrap justify-center gap-2">
              {activeServerFilter && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={onClearServerFilter}
                >
                  {locationI18n("clearServerFilter")}
                </Button>
              )}
              {trimmedQuery && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => onSearchQueryChange("")}
                >
                  {i18n("clearSearch")}
                </Button>
              )}
              {allLocationsCount === 0 && !readOnly && (
                <Button type="button" size="sm" onClick={onSelectNewLocation}>
                  <Plus className="size-3.5" />
                  {locationI18n("add")}
                </Button>
              )}
            </div>
          </div>
        ) : (
          filteredLocations.map((locName) => {
            const loc = config.locations?.[locName];
            const mounted = getLocationMountedServers(config, locName);
            const weight = loc ? getLocationWeight(loc) : 0;
            const pluginCount = (loc?.plugins || []).length;
            const isSelected =
              !isCompact && !isCreating && activeLocation === locName;
            const matchPattern = loc?.host
              ? `${loc.host}${loc.path || "/"}`
              : loc?.path || "/";
            const targetText = loc?.upstream
              ? `→ ${loc.upstream}`
              : locationI18n("directResponse");
            return (
              <Link
                key={locName}
                to={`${LOCATIONS}?name=${encodeURIComponent(locName)}`}
                aria-current={isSelected ? "page" : undefined}
                onClick={(e) => {
                  if (isSelected) {
                    e.preventDefault();
                  }
                }}
                className={cn(
                  "relative block min-w-0 px-3.5 py-2.5 transition-colors hover:bg-accent/45",
                  isSelected &&
                    "bg-accent/70 before:absolute before:inset-y-0 before:left-0 before:w-[3px] before:bg-signal",
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="flex min-w-0 items-center gap-2">
                    <span
                      className={cn(
                        "size-1.5 shrink-0 rounded-full",
                        mounted.length > 0 ? "bg-ok" : "bg-warn",
                      )}
                    />
                    <span
                      className="machine truncate text-[13px] font-semibold text-foreground"
                      title={locName}
                    >
                      {locName}
                    </span>
                  </span>
                  <span className="figure machine shrink-0 rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[10px] text-muted-foreground">
                    {locationI18n("weightBadge", { weight })}
                  </span>
                </div>
                <div className="mt-1 flex min-w-0 items-center justify-between gap-2 text-xs">
                  <span
                    className="machine min-w-0 truncate text-muted-foreground"
                    title={matchPattern}
                  >
                    {matchPattern}
                  </span>
                  <span
                    className="machine max-w-[45%] shrink-0 truncate text-foreground/85"
                    title={targetText}
                  >
                    {targetText}
                  </span>
                </div>
                <div className="mt-1.5 flex min-w-0 flex-wrap items-center justify-between gap-1.5 text-[11px]">
                  {mounted.length > 0 ? (
                    <span
                      className="machine min-w-0 truncate text-muted-foreground"
                      title={mounted.join(", ")}
                    >
                      {locationI18n("mountedOn", {
                        servers: mounted.join(", "),
                      })}
                    </span>
                  ) : (
                    <span className="font-medium text-warn">
                      {locationI18n("unmountedBadge")}
                    </span>
                  )}
                  {pluginCount > 0 && (
                    <span className="figure machine shrink-0 rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[10px] text-muted-foreground">
                      {locationI18n("pluginsCount", { count: pluginCount })}
                    </span>
                  )}
                </div>
              </Link>
            );
          })
        )}
      </div>
    </div>
  );
}
