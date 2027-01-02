import React from "react";
import {
  ArrowRight,
  Check,
  LoaderCircle,
  Play,
  PlugZap,
  Plus,
  ShieldCheck,
} from "lucide-react";
import { Link } from "react-router-dom";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { PLUGINS } from "@/routers";
import { getLocationWeight, type Location } from "@/states/config";
import History from "@/pages/History";
import { EntityBadge } from "@/components/config-entity-badge";
import { Button } from "@/components/ui/button";

interface LocationInspectorHeaderProps {
  activeLocation: string;
  isCreating: boolean;
  readOnly: boolean;
  locationConfig: Location;
  testRouteUrl: string;
  serverNames: string[];
  mountedServers: string[];
  attachingServer: string | null;
  resolvePluginMeta: (pluginName: string) => {
    category: string;
    step: string;
  };
  onOpenPresets: () => void;
  onRestoreHistory: (data: Record<string, unknown>) => Promise<void>;
  onToggleServerMount: (srvName: string) => void;
}

export function LocationInspectorHeader({
  activeLocation,
  isCreating,
  readOnly,
  locationConfig,
  testRouteUrl,
  serverNames,
  mountedServers,
  attachingServer,
  resolvePluginMeta,
  onOpenPresets,
  onRestoreHistory,
  onToggleServerMount,
}: LocationInspectorHeaderProps) {
  const locationI18n = useI18n("location");
  const presetI18n = useI18n("pluginPreset");

  return (
    <div className="mb-4 overflow-hidden rounded-lg border border-border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-border bg-surface-subtle/75 px-4 py-3 dark:bg-surface-subtle/40">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <h2
            className="min-w-0 truncate text-sm font-semibold text-foreground"
            title={
              isCreating
                ? locationI18n("add")
                : locationI18n("editRouteTitle", { name: activeLocation })
            }
          >
            {isCreating
              ? locationI18n("add")
              : locationI18n("editRouteTitle", { name: activeLocation })}
          </h2>
          <EntityBadge name={activeLocation} isNew={isCreating} />
          {!isCreating && (
            <span className="figure machine rounded border border-border bg-card px-1.5 py-0.5 text-[11px] text-muted-foreground">
              {locationI18n("weightBadge", {
                weight: getLocationWeight(locationConfig),
              })}
            </span>
          )}
        </div>
        {!isCreating && (
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" size="sm" asChild>
              <Link to={testRouteUrl}>
                <Play className="size-3.5" />
                {locationI18n("testRoute")}
              </Link>
            </Button>
            {!readOnly && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="cursor-pointer"
                onClick={onOpenPresets}
              >
                <ShieldCheck className="size-4" />
                {presetI18n("trigger")}
              </Button>
            )}
            <History
              category="location"
              name={activeLocation}
              onRestore={onRestoreHistory}
            />
          </div>
        )}
      </div>
      {!isCreating && serverNames.length > 0 && (
        <div className="border-b border-border px-4 py-3">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <span className="region-label">
              {locationI18n("mountedServersToggleTitle")}
            </span>
            {mountedServers.length === 0 && (
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-warn">
                <span className="size-1.5 rounded-full bg-warn" />
                {locationI18n("unmountedBadge")}
              </span>
            )}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {serverNames.map((srvName) => {
              const isMounted = mountedServers.includes(srvName);
              return (
                <button
                  key={srvName}
                  type="button"
                  aria-pressed={isMounted}
                  disabled={readOnly || attachingServer !== null}
                  onClick={() => onToggleServerMount(srvName)}
                  className={cn(
                    "machine inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs transition-colors disabled:cursor-not-allowed disabled:opacity-60",
                    isMounted
                      ? "border-primary/50 bg-primary/10 font-medium text-primary hover:bg-primary/15"
                      : "border-border bg-surface-subtle text-muted-foreground hover:border-foreground/25 hover:text-foreground",
                  )}
                >
                  {attachingServer === srvName ? (
                    <LoaderCircle className="size-3 animate-spin" />
                  ) : isMounted ? (
                    <Check className="size-3" />
                  ) : (
                    <Plus className="size-3" />
                  )}
                  <span>{srvName}</span>
                </button>
              );
            })}
          </div>
        </div>
      )}
      {!isCreating && (locationConfig.plugins || []).length > 0 && (
        <div className="px-4 py-3">
          <div className="mb-2 flex items-center gap-1.5">
            <PlugZap className="size-3.5 text-signal" />
            <span className="region-label">
              {locationI18n("pluginChainTitle")}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {(locationConfig.plugins || []).map((pluginName, idx) => {
              const meta = resolvePluginMeta(pluginName);
              return (
                <React.Fragment key={`${pluginName}-${idx}`}>
                  {idx > 0 && (
                    <ArrowRight className="size-3.5 shrink-0 text-muted-foreground" />
                  )}
                  <Link
                    to={`${PLUGINS}?name=${encodeURIComponent(pluginName)}`}
                    title={
                      meta.category
                        ? `${pluginName} (${meta.category}${meta.step ? ` · ${meta.step}` : ""})`
                        : pluginName
                    }
                    className="inline-flex min-w-0 items-center gap-1.5 rounded border border-border bg-surface-subtle px-2 py-1 text-xs transition-colors hover:border-primary/50 hover:bg-accent"
                  >
                    {meta.step && (
                      <span className="machine shrink-0 rounded bg-card px-1 py-0.5 text-[10px] text-muted-foreground">
                        {meta.step}
                      </span>
                    )}
                    <span className="machine truncate font-medium text-foreground">
                      {pluginName}
                    </span>
                  </Link>
                </React.Fragment>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
