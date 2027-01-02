import { ExternalLink, Globe, LayoutGrid } from "lucide-react";
import { Link } from "react-router-dom";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { LOCATIONS } from "@/routers";
import { isSafePortalUrl } from "@/helpers/locations-upstreams";

export interface PortalSite {
  name: string;
  location?: string;
  portal_name?: string;
  description?: string;
  portal_description?: string;
  icon?: string;
  portal_icon?: string;
  url?: string;
  portal_url?: string;
  health?: "healthy" | "degraded" | "down" | "static" | string;
  status?: "healthy" | "degraded" | "down" | "static" | string;
  healthy?: number;
  total?: number;
  healthy_backends?: number;
  total_backends?: number;
  availability?: number | null;
  availability_1h?: number | null;
  availability_percent?: number | null;
}

function portalDotClass(health: string): string {
  switch (health) {
    case "healthy":
      return "bg-ok";
    case "degraded":
      return "bg-warn";
    case "down":
      return "bg-down";
    default:
      return "bg-muted-foreground/60";
  }
}

interface PortalSitesSectionProps {
  portalSites: PortalSite[];
}

export function PortalSitesSection({ portalSites }: PortalSitesSectionProps) {
  const homeI18n = useI18n("home");

  if (portalSites.length === 0) {
    return null;
  }

  return (
    <section className="mt-4 overflow-hidden rounded-lg border border-border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-subtle px-4 py-2.5 sm:px-5">
        <div className="flex items-center gap-2">
          <LayoutGrid className="size-3.5 text-signal" />
          <h2 className="region-label">{homeI18n("portalTitle")}</h2>
        </div>
        <span className="figure text-xs text-muted-foreground">
          {portalSites.length.toLocaleString()}
        </span>
      </div>
      <div className="grid grid-cols-1 gap-3 p-4 sm:grid-cols-2 sm:p-5 lg:grid-cols-3">
        {portalSites.map((site, idx) => {
          const displayName = site.portal_name || site.name;
          const desc = site.description ?? site.portal_description ?? "";
          const rawIcon = (site.icon ?? site.portal_icon ?? "").trim();
          const rawUrl = (site.url ?? site.portal_url ?? "").trim();
          const safeUrl = isSafePortalUrl(rawUrl) ? rawUrl : "";
          const healthState = (
            site.health ??
            site.status ??
            "static"
          ).toLowerCase();
          const healthyCount = site.healthy ?? site.healthy_backends;
          const totalCount = site.total ?? site.total_backends;
          const availRaw =
            site.availability_1h ??
            site.availability ??
            site.availability_percent;
          const healthLabelKey =
            healthState === "healthy"
              ? "portalHealthy"
              : healthState === "degraded"
                ? "portalDegraded"
                : healthState === "down"
                  ? "portalDown"
                  : "portalStatic";
          const isIconUrl =
            rawIcon.startsWith("https://") ||
            rawIcon.startsWith("http://") ||
            (rawIcon.startsWith("/") && !rawIcon.startsWith("//"));
          const locName = site.location || site.name;

          return (
            <div
              key={`${locName}-${idx}`}
              className="flex min-w-0 flex-col justify-between gap-2.5 rounded-lg border border-border bg-surface-subtle/40 p-3.5 transition-colors hover:border-signal/50 dark:bg-input-surface/50"
            >
              <div className="flex min-w-0 items-start justify-between gap-2">
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  {rawIcon ? (
                    isIconUrl ? (
                      <img
                        src={rawIcon}
                        alt=""
                        className="size-6 shrink-0 rounded object-contain"
                      />
                    ) : (
                      <span
                        className="flex size-6 shrink-0 items-center justify-center rounded border border-border bg-card text-sm leading-none"
                        aria-hidden="true"
                      >
                        {rawIcon}
                      </span>
                    )
                  ) : (
                    <span className="flex size-6 shrink-0 items-center justify-center rounded border border-border bg-card text-muted-foreground">
                      <Globe className="size-3.5" />
                    </span>
                  )}
                  <Link
                    to={`${LOCATIONS}?name=${encodeURIComponent(locName)}`}
                    title={displayName}
                    className="machine min-w-0 flex-1 truncate text-sm font-medium text-foreground hover:text-signal hover:underline"
                  >
                    {displayName}
                  </Link>
                </div>
                <span className="inline-flex shrink-0 items-center gap-1.5 rounded border border-border bg-card px-2 py-0.5 text-[11px] font-medium text-foreground dark:bg-input-surface">
                  <span
                    className={cn(
                      "size-1.5 shrink-0 rounded-full",
                      portalDotClass(healthState),
                    )}
                  />
                  <span>{homeI18n(healthLabelKey)}</span>
                </span>
              </div>

              {desc && (
                <p
                  title={desc}
                  className="line-clamp-2 min-w-0 break-words text-xs leading-relaxed text-muted-foreground"
                >
                  {desc}
                </p>
              )}

              <div className="flex min-w-0 flex-wrap items-center justify-between gap-x-3 gap-y-1 text-xs text-muted-foreground">
                {totalCount !== undefined &&
                totalCount > 0 &&
                healthState !== "static" ? (
                  <span className="figure">
                    {homeI18n("portalBackends")}:{" "}
                    <span className="font-medium text-foreground">
                      {healthyCount ?? 0}/{totalCount}
                    </span>
                  </span>
                ) : (
                  <span>{homeI18n("portalStaticMode")}</span>
                )}
                {typeof availRaw === "number" &&
                  Number.isFinite(availRaw) && (
                    <span className="figure">
                      {homeI18n("portalAvailability")}:{" "}
                      <span className="font-medium text-foreground">
                        {availRaw.toFixed(1)}%
                      </span>
                    </span>
                  )}
              </div>

              {safeUrl && (
                <a
                  href={safeUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  title={safeUrl}
                  className="machine inline-flex min-w-0 items-center gap-1.5 text-xs text-signal hover:underline"
                >
                  <span className="min-w-0 truncate">{safeUrl}</span>
                  <ExternalLink className="size-3 shrink-0" />
                </a>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
