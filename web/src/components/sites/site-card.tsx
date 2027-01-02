import React from "react";
import {
  AlertTriangle,
  FolderOpen,
  Globe,
  Layers,
  Lock,
  Pencil,
  Play,
  PlugZap,
  Server as ServerIcon,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import {
  suggestSiteTestRouteParams,
  type ConfigData,
  type DerivedSite,
  type SiteHealthTone,
} from "@/helpers/sites";
import { daysUntil } from "@/helpers/util";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import {
  CERTIFICATES,
  DIAGNOSTICS,
  LOCATIONS,
  PLUGINS,
  SERVERS,
  UPSTREAMS,
} from "@/routers";

function formatDate(tsSeconds: number): string {
  const date = new Date(tsSeconds * 1000);
  const pad = (n: number) => n.toString().padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

function healthDotStyle(tone: SiteHealthTone): string {
  switch (tone) {
    case "healthy":
      return "bg-ok";
    case "degraded":
      return "bg-warn";
    case "down":
      return "bg-down";
    case "static":
      return "bg-muted-foreground/60";
  }
}

export function SiteCard({
  site,
  config,
  readOnly,
  isEditing = false,
  compactGrid = false,
  onEdit,
  onPresets,
  onDelete,
}: {
  site: DerivedSite;
  config: ConfigData;
  readOnly: boolean;
  isEditing?: boolean;
  compactGrid?: boolean;
  onEdit: (site: DerivedSite) => void;
  onPresets: (site: DerivedSite) => void;
  onDelete: (site: DerivedSite) => void;
}) {
  const sitesI18n = useI18n("sites");
  const [showAllServers, setShowAllServers] = React.useState(false);
  const [showAllRoutes, setShowAllRoutes] = React.useState(false);

  const hasTls = site.servers.some((s) => s.tls);
  const hasHttp = site.servers.some((s) => !s.tls);
  const protocolLabel =
    hasTls && hasHttp
      ? sitesI18n("protocolHttpHttps")
      : hasTls
        ? sitesI18n("protocolHttps")
        : sitesI18n("protocolHttp");

  const healthLabelKey =
    site.healthTone === "healthy"
      ? "healthHealthy"
      : site.healthTone === "degraded"
        ? "healthDegraded"
        : site.healthTone === "down"
          ? "healthDown"
          : "healthStatic";

  const upstreamMap = React.useMemo(
    () => Object.fromEntries(site.upstreams.map((u) => [u.name, u])),
    [site.upstreams],
  );

  const uniquePlugins = React.useMemo(() => {
    const seen = new Set<string>();
    const list: string[] = [];
    for (const loc of site.locations) {
      for (const p of loc.plugins) {
        if (!seen.has(p)) {
          seen.add(p);
          list.push(p);
        }
      }
    }
    return list;
  }, [site.locations]);

  const testRouteParams = suggestSiteTestRouteParams(site);
  const testRouteUrl = `${DIAGNOSTICS}?tab=route-match&server=${encodeURIComponent(testRouteParams.server)}&host=${encodeURIComponent(testRouteParams.host)}&path=${encodeURIComponent(testRouteParams.path)}&autorun=1`;

  const cert = site.certificate;
  const certDays =
    cert && typeof cert.notAfter === "number"
      ? daysUntil(cert.notAfter)
      : undefined;
  const certExpiryTone =
    cert && !cert.valid
      ? "down"
      : certDays !== undefined
        ? certDays <= 7
          ? "down"
          : certDays <= 30
            ? "warn"
            : "ok"
        : "ok";

  const certModeLabel = cert
    ? cert.mode === "acme"
      ? sitesI18n("certModeAcme")
      : cert.mode === "local_ca"
        ? sitesI18n("certModeLocalCa")
        : sitesI18n("certModeCustom")
    : "";

  const certExpiryText =
    cert && typeof cert.notAfter === "number" && certDays !== undefined
      ? certDays < 0
        ? sitesI18n("certExpired", { days: Math.abs(certDays) })
        : certDays === 0
          ? sitesI18n("certExpiresToday")
          : certDays <= 30
            ? sitesI18n("certExpiring", {
                days: certDays,
                date: formatDate(cert.notAfter),
              })
            : sitesI18n("certValid", {
                days: certDays,
                date: formatDate(cert.notAfter),
              })
      : sitesI18n("certConfigured");

  const hasInlineServerTls = site.servers.some((s) =>
    Boolean(config.servers?.[s.name]?.tls_cert?.trim()),
  );

  const showPluginsCol =
    !compactGrid && uniquePlugins.length > 0 && uniquePlugins.length <= 4;
  const maxCollapsedItems = 4;
  const visibleServers =
    showAllServers || site.servers.length <= maxCollapsedItems
      ? site.servers
      : site.servers.slice(0, maxCollapsedItems);
  const hiddenServersCount = site.servers.length - visibleServers.length;
  const visibleLocations =
    showAllRoutes || site.locations.length <= maxCollapsedItems
      ? site.locations
      : site.locations.slice(0, maxCollapsedItems);
  const hiddenRoutesCount = site.locations.length - visibleLocations.length;

  return (
    <Card
      className={cn(
        "gap-0 transition-colors",
        isEditing
          ? "border-signal ring-1 ring-signal/25"
          : "hover:border-foreground/25",
      )}
    >
      <CardHeader className="border-b border-border/70 px-4 py-3.5 sm:px-5">
        <div className="flex flex-wrap items-start justify-between gap-2.5">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              {site.isCatchAll ? (
                <h2 className="machine min-w-0 break-words text-base font-semibold text-foreground">
                  {site.id}
                </h2>
              ) : (
                <h2
                  className="machine min-w-0 break-words text-base font-semibold text-foreground"
                  title={site.domains.join(", ")}
                >
                  {site.domains.join(", ")}
                </h2>
              )}

              <span
                className={cn(
                  "inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium",
                  hasTls
                    ? "border-ok/30 bg-ok/10 text-ok dark:border-border dark:bg-input-surface dark:text-foreground"
                    : "border-border bg-surface-subtle text-muted-foreground dark:bg-input-surface",
                )}
              >
                {hasTls ? (
                  <Lock className="size-3" />
                ) : (
                  <Globe className="size-3" />
                )}
                <span>{protocolLabel}</span>
              </span>

              {site.isCatchAll && (
                <span className="rounded border border-border bg-surface-subtle px-2 py-0.5 text-[11px] text-muted-foreground dark:bg-input-surface">
                  {sitesI18n("catchAllBadge")}
                </span>
              )}

              <span className="inline-flex items-center gap-1.5 text-xs text-foreground">
                <span
                  className={cn(
                    "size-1.5 shrink-0 rounded-full",
                    healthDotStyle(site.healthTone),
                  )}
                />
                <span>{sitesI18n(healthLabelKey)}</span>
              </span>

              {isEditing && (
                <span className="text-[11.5px] font-medium text-signal">
                  {sitesI18n("editingBadge")}
                </span>
              )}
            </div>
          </div>

          <div className="flex min-w-0 max-w-full flex-wrap items-center gap-1.5">
            {!readOnly && (
              <>
                <Button
                  type="button"
                  variant={isEditing ? "default" : "outline"}
                  size="xs"
                  className="h-7 cursor-pointer gap-1 px-2.5 text-xs"
                  onClick={() => onEdit(site)}
                >
                  <Pencil className="size-3" />
                  <span>{sitesI18n("actionEdit")}</span>
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  className="h-7 cursor-pointer gap-1 px-2.5 text-xs"
                  onClick={() => onPresets(site)}
                >
                  <Layers className="size-3" />
                  <span>{sitesI18n("actionPresets")}</span>
                </Button>
              </>
            )}
            <Button
              type="button"
              variant="outline"
              size="xs"
              className="h-7 cursor-pointer gap-1 px-2.5 text-xs"
              asChild
            >
              <Link to={testRouteUrl}>
                <Play className="size-3" />
                <span>{sitesI18n("actionTestRoute")}</span>
              </Link>
            </Button>
            {!readOnly && (
              <Button
                type="button"
                variant="ghost"
                size="xs"
                className="h-7 cursor-pointer gap-1 px-2 text-xs text-destructive hover:bg-destructive/10 hover:text-destructive"
                onClick={() => onDelete(site)}
              >
                <Trash2 className="size-3" />
                <span>{sitesI18n("actionDelete")}</span>
              </Button>
            )}
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-3.5 px-4 py-3.5 sm:px-5">
        <div
          className={cn(
            "grid grid-cols-1 gap-4 md:grid-cols-3",
            showPluginsCol && "xl:grid-cols-4",
          )}
        >
          <div className="min-w-0 space-y-1.5">
            <p className="text-[11px] font-medium text-muted-foreground">
              {sitesI18n("serversLabel")}
            </p>
            <div className="space-y-1">
              {visibleServers.map((srv) => (
                <Link
                  key={srv.name}
                  to={`${SERVERS}?name=${encodeURIComponent(srv.name)}`}
                  title={`${srv.name}${srv.addr ? ` (${srv.addr})` : ""}`}
                  className="flex min-w-0 items-center gap-1.5 text-xs text-foreground hover:text-signal"
                >
                  <ServerIcon className="size-3 shrink-0 text-muted-foreground" />
                  <span className="machine min-w-0 truncate font-medium">
                    {srv.name}
                  </span>
                  {srv.addr && (
                    <span
                      title={srv.addr}
                      className="machine max-w-[55%] shrink-0 truncate rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-muted-foreground dark:bg-input-surface"
                    >
                      {srv.addr}
                    </span>
                  )}
                  {srv.tls && <Lock className="size-3 shrink-0 text-ok" />}
                </Link>
              ))}
              {site.servers.length > maxCollapsedItems && (
                <button
                  type="button"
                  onClick={() => setShowAllServers((prev) => !prev)}
                  className="inline-flex cursor-pointer items-center text-[11.5px] font-medium text-primary hover:underline"
                >
                  {showAllServers
                    ? sitesI18n("showLessItems")
                    : sitesI18n("showMoreItems", {
                        count: hiddenServersCount,
                      })}
                </button>
              )}
              <p className="text-[11.5px] text-muted-foreground">
                {protocolLabel}
              </p>
            </div>
          </div>

          <div className="min-w-0 space-y-1.5">
            <p className="text-[11px] font-medium text-muted-foreground">
              {sitesI18n("routesLabel")}
            </p>
            <div className="space-y-1.5">
              {visibleLocations.map((loc) => {
                const upstream = loc.upstream
                  ? upstreamMap[loc.upstream]
                  : undefined;
                const upHealthy = upstream?.healthy;
                const upTotal = upstream?.total;
                const upDotTone: SiteHealthTone = !loc.upstream
                  ? "static"
                  : typeof upTotal === "number" && upTotal > 0
                    ? upHealthy === 0
                      ? "down"
                      : (upHealthy ?? 0) < upTotal
                        ? "degraded"
                        : "healthy"
                    : "healthy";

                const staticDirPlugin = loc.plugins
                  .map((p) => config.plugins?.[p])
                  .find((p) => p?.category === "directory");
                const staticDirPath =
                  typeof staticDirPlugin?.path === "string"
                    ? staticDirPlugin.path
                    : "";

                return (
                  <div key={loc.name} className="min-w-0 space-y-0.5 text-xs">
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                      <Link
                        to={`${LOCATIONS}?name=${encodeURIComponent(loc.name)}`}
                        className="machine inline-flex max-w-full items-center gap-1 font-medium text-foreground hover:text-signal hover:underline"
                        title={`${loc.path} (${loc.name})`}
                      >
                        <span className="truncate">{loc.path}</span>
                      </Link>
                      <span className="text-muted-foreground">→</span>
                      {loc.upstream ? (
                        <Link
                          to={`${UPSTREAMS}?name=${encodeURIComponent(loc.upstream)}`}
                          className="machine inline-flex max-w-full items-center gap-1 font-medium text-signal hover:underline"
                          title={loc.upstream}
                        >
                          <span
                            className={cn(
                              "size-1.5 shrink-0 rounded-full",
                              healthDotStyle(upDotTone),
                            )}
                          />
                          <span className="truncate">{loc.upstream}</span>
                        </Link>
                      ) : (
                        <span className="inline-flex min-w-0 items-center gap-1 text-muted-foreground">
                          <FolderOpen className="size-3 shrink-0" />
                          <span
                            className="truncate"
                            title={staticDirPath || sitesI18n("staticTarget")}
                          >
                            {staticDirPath || sitesI18n("staticTarget")}
                          </span>
                        </span>
                      )}
                      {typeof upHealthy === "number" &&
                        typeof upTotal === "number" && (
                          <span className="figure text-[11px] text-muted-foreground">
                            {upHealthy}/{upTotal}
                          </span>
                        )}
                    </div>
                    {upstream && upstream.addrs.length > 0 && (
                      <p
                        className="machine truncate text-[11.5px] text-muted-foreground"
                        title={upstream.addrs.join(", ")}
                      >
                        {upstream.addrs
                          .map((a) => a.split(" ")[0])
                          .slice(0, 3)
                          .join(", ")}
                        {upstream.addrs.length > 3
                          ? ` +${upstream.addrs.length - 3}`
                          : ""}
                      </p>
                    )}
                  </div>
                );
              })}
              {site.locations.length > maxCollapsedItems && (
                <button
                  type="button"
                  onClick={() => setShowAllRoutes((prev) => !prev)}
                  className="inline-flex cursor-pointer items-center text-[11.5px] font-medium text-primary hover:underline"
                >
                  {showAllRoutes
                    ? sitesI18n("showLessItems")
                    : sitesI18n("showMoreItems", { count: hiddenRoutesCount })}
                </button>
              )}
            </div>
          </div>

          <div className="min-w-0 space-y-1.5">
            <p className="text-[11px] font-medium text-muted-foreground">
              {sitesI18n("tlsLabel")}
            </p>
            {cert ? (
              <div className="space-y-1 text-xs">
                <Link
                  to={`${CERTIFICATES}?name=${encodeURIComponent(cert.name)}`}
                  className="inline-flex max-w-full items-center gap-1 font-medium text-foreground hover:text-signal hover:underline"
                  title={`${cert.name} · ${certModeLabel}`}
                >
                  <ShieldCheck className="size-3.5 shrink-0 text-signal" />
                  <span className="truncate">{certModeLabel}</span>
                  <span className="machine truncate text-muted-foreground">
                    ({cert.name})
                  </span>
                </Link>
                <div className="flex items-center gap-1.5 text-[11.5px]">
                  <span
                    className={cn(
                      "size-1.5 shrink-0 rounded-full",
                      certExpiryTone === "down"
                        ? "bg-down"
                        : certExpiryTone === "warn"
                          ? "bg-warn"
                          : "bg-ok",
                    )}
                  />
                  <span
                    title={certExpiryText}
                    className={cn(
                      "figure truncate",
                      certExpiryTone === "down"
                        ? "text-down"
                        : certExpiryTone === "warn"
                          ? "text-warn"
                          : "text-muted-foreground",
                    )}
                  >
                    {certExpiryText}
                  </span>
                </div>
                {!hasTls && (
                  <p className="inline-flex items-center gap-1 text-[11px] text-warn">
                    <AlertTriangle className="size-3 shrink-0" />
                    <span>{sitesI18n("certUnusedListenerHint")}</span>
                  </p>
                )}
              </div>
            ) : hasTls ? (
              hasInlineServerTls ? (
                <div className="inline-flex items-center gap-1.5 text-xs text-foreground">
                  <ShieldCheck className="size-3.5 shrink-0 text-ok" />
                  <span>{sitesI18n("certInlineTls")}</span>
                </div>
              ) : (
                <div className="inline-flex items-center gap-1.5 text-xs text-warn">
                  <ShieldAlert className="size-3.5 shrink-0" />
                  <span>{sitesI18n("certMissingWarning")}</span>
                </div>
              )
            ) : (
              <p className="text-xs text-muted-foreground">
                {sitesI18n("httpOnly")}
              </p>
            )}
          </div>

          {showPluginsCol && (
            <div className="min-w-0 space-y-1.5">
              <p className="text-[11px] font-medium text-muted-foreground">
                {sitesI18n("pluginsLabel")}
              </p>
              <div className="flex flex-wrap gap-1.5">
                {uniquePlugins.map((pluginName) => {
                  const pluginConf = config.plugins?.[pluginName];
                  const cat =
                    pluginConf && typeof pluginConf.category === "string"
                      ? pluginConf.category
                      : undefined;
                  if (pluginConf) {
                    return (
                      <Link
                        key={pluginName}
                        to={`${PLUGINS}?name=${encodeURIComponent(pluginName)}`}
                        title={cat ? `${pluginName} (${cat})` : pluginName}
                        className="machine inline-flex items-center gap-1 rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-foreground transition-colors hover:border-signal/60 hover:text-signal dark:bg-input-surface"
                      >
                        <PlugZap className="size-2.5 shrink-0 text-muted-foreground" />
                        <span>{pluginName}</span>
                      </Link>
                    );
                  }
                  return (
                    <span
                      key={pluginName}
                      className="machine rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-muted-foreground dark:bg-input-surface"
                    >
                      {pluginName}
                    </span>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        {!showPluginsCol && uniquePlugins.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 border-t border-border-subtle pt-3 text-xs">
            <span className="mr-1 text-[11px] font-medium text-muted-foreground">
              {sitesI18n("pluginsLabel")}
            </span>
            {uniquePlugins.map((pluginName) => {
              const pluginConf = config.plugins?.[pluginName];
              const cat =
                pluginConf && typeof pluginConf.category === "string"
                  ? pluginConf.category
                  : undefined;
              if (pluginConf) {
                return (
                  <Link
                    key={pluginName}
                    to={`${PLUGINS}?name=${encodeURIComponent(pluginName)}`}
                    title={cat ? `${pluginName} (${cat})` : pluginName}
                    className="machine inline-flex items-center gap-1 rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-foreground transition-colors hover:border-signal/60 hover:text-signal dark:bg-input-surface"
                  >
                    <PlugZap className="size-2.5 shrink-0 text-muted-foreground" />
                    <span>{pluginName}</span>
                  </Link>
                );
              }
              return (
                <span
                  key={pluginName}
                  className="machine rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-muted-foreground dark:bg-input-surface"
                >
                  {pluginName}
                </span>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
