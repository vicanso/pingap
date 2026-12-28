import { Fragment } from "react";
import { Link } from "react-router-dom";
import {
  ArrowRight,
  Database,
  GitFork,
  Server,
  TrendingUpDown,
} from "lucide-react";
import { cn } from "@/lib/utils";

export interface PathStage {
  key: string;
  /** Stage name in the machine's vocabulary: LISTEN, ROUTE, POOL, ORIGIN. */
  label: string;
  value: string;
  unit: string;
  /** One line of evidence under the number — an address, a host, a count. */
  detail: string;
  detailTone?: "muted" | "ok" | "warn" | "down";
  to: string;
}

export interface PathHealth {
  up: number;
  total: number;
  /** One entry per backend, true when the health check passes. */
  ticks: boolean[];
}

/** Past this many backends the ticks stop being countable; show a ratio bar. */
const MAX_TICKS = 28;

const toneClass = {
  muted: "text-muted-foreground",
  ok: "text-ok dark:text-foreground",
  warn: "text-warn",
  down: "text-down",
} as const;

const dotClass = {
  ok: "bg-ok",
  warn: "bg-warn",
  down: "bg-down",
} as const;

function StageIcon({ stageKey }: { stageKey: string }) {
  const iconClass = "size-4 shrink-0 text-primary dark:text-muted-foreground";
  switch (stageKey) {
    case "listen":
      return <Server className={iconClass} strokeWidth={1.8} />;
    case "route":
      return <GitFork className={iconClass} strokeWidth={1.8} />;
    case "pool":
      return <TrendingUpDown className={iconClass} strokeWidth={1.8} />;
    case "origin":
      return <Database className={iconClass} strokeWidth={1.8} />;
    default:
      return <Server className={iconClass} strokeWidth={1.8} />;
  }
}

function HealthStrip({ health }: { health: PathHealth }) {
  if (health.total === 0) {
    return null;
  }
  const pct = (health.up / health.total) * 100;
  const label = `${health.up}/${health.total}`;
  const renderTicks = (extraClassName?: string) => (
    <span
      title={label}
      aria-hidden="true"
      className={cn("flex h-2.5 shrink-0 items-end gap-[3px]", extraClassName)}
    >
      {health.ticks.map((up, index) => (
        <span
          key={index}
          className={cn(
            "w-[5px] rounded-[1px]",
            up ? "h-2.5 bg-ok" : "h-1.5 border border-down bg-transparent",
          )}
        />
      ))}
    </span>
  );

  return (
    <span className="inline-flex shrink-0 items-center">
      <span className="sr-only">{label}</span>
      {health.total > MAX_TICKS ? (
        <span
          title={label}
          aria-hidden="true"
          className="block h-2.5 w-16 shrink-0 overflow-hidden rounded-[2px] border border-down/50 bg-transparent"
        >
          <span className="block h-full bg-ok" style={{ width: `${pct}%` }} />
        </span>
      ) : health.total > 12 ? (
        // >12 ticks (>96px) crowds a 2-column phone cell at 320px; collapse to the
        // ratio bar below `sm` and restore per-backend ticks on wider viewports.
        <>
          <span
            title={label}
            aria-hidden="true"
            className="block h-2.5 w-14 shrink-0 overflow-hidden rounded-[2px] border border-down/50 bg-transparent sm:hidden"
          >
            <span className="block h-full bg-ok" style={{ width: `${pct}%` }} />
          </span>
          {renderTicks("hidden sm:flex")}
        </>
      ) : (
        renderTicks()
      )}
    </span>
  );
}

function StageCard({
  stage,
  health,
}: {
  stage: PathStage;
  health?: PathHealth;
}) {
  return (
    <Link
      to={stage.to}
      className="group flex h-full min-w-0 flex-col justify-between gap-2.5 rounded-lg border border-border bg-card p-3.5 outline-none transition-colors hover:border-signal/60 focus-visible:ring-2 focus-visible:ring-ring"
    >
      <div className="flex min-w-0 items-center justify-between gap-2">
        <span className="truncate text-xs font-medium text-muted-foreground group-hover:text-foreground">
          {stage.label}
        </span>
        <StageIcon stageKey={stage.key} />
      </div>

      <div className="flex min-w-0 flex-wrap items-baseline gap-x-1.5 gap-y-0.5">
        <span className="figure text-xl leading-tight font-semibold text-foreground">
          {stage.value}
        </span>
        <span
          className="min-w-0 truncate text-xs text-muted-foreground"
          title={stage.unit}
        >
          {stage.unit}
        </span>
      </div>

      <div className="flex min-w-0 flex-wrap items-center gap-2">
        {health && <HealthStrip health={health} />}
        {stage.detailTone && stage.detailTone !== "muted" && (
          <span
            className={cn(
              "size-1.5 shrink-0 rounded-full",
              dotClass[stage.detailTone],
            )}
          />
        )}
        <span
          className={cn(
            "machine inline-block min-w-0 max-w-full truncate rounded border border-border-subtle bg-surface-subtle px-2 py-0.5 text-[11.5px] dark:bg-input-surface",
            toneClass[stage.detailTone ?? "muted"],
          )}
          title={stage.detail}
        >
          {stage.detail}
        </span>
      </div>
    </Link>
  );
}

/**
 * The dashboard's thesis: pingap is a path, and this is that path with live
 * numbers on it. A request meets a server, matches a location, picks an
 * upstream and lands on a backend — the same four stages the config file and
 * the proxy's own request lifecycle are built from. Each stage links to the
 * section that configures it, so the diagram is also the navigation.
 */
export function TrafficPath({
  title,
  meta,
  stages,
  health,
  meters,
}: {
  title: string;
  meta: string;
  stages: PathStage[];
  /** Attached to the last stage. */
  health: PathHealth;
  meters: { label: string; value: string; muted?: boolean; title?: string }[];
}) {
  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h2 className="region-label">{title}</h2>
        {meta && (
          <span className="machine text-xs text-muted-foreground">{meta}</span>
        )}
      </div>

      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:flex lg:items-stretch lg:gap-2">
        {stages.map((stage, index) => (
          <Fragment key={stage.key}>
            {index > 0 && (
              <div
                className="hidden shrink-0 items-center justify-center lg:flex"
                aria-hidden="true"
              >
                <ArrowRight className="size-4 text-muted-foreground/75" />
              </div>
            )}
            <div className="min-w-0 lg:flex-1">
              <StageCard
                stage={stage}
                health={index === stages.length - 1 ? health : undefined}
              />
            </div>
          </Fragment>
        ))}
      </div>

      <div className="grid grid-cols-2 gap-2.5 lg:grid-cols-4">
        {meters.map((meter) => (
          <div
            key={meter.label}
            className="flex min-w-0 items-center justify-between gap-2 rounded-lg border border-border bg-surface-subtle/75 px-3.5 py-2.5 dark:bg-card"
            title={meter.title || meter.value}
          >
            <span className="min-w-0 shrink-0 text-xs text-muted-foreground">
              {meter.label}
            </span>
            <span
              className={cn(
                "machine min-w-0 flex-1 truncate text-right text-sm font-medium text-foreground",
                meter.muted && "text-muted-foreground",
              )}
              title={meter.value}
            >
              {meter.value}
            </span>
          </div>
        ))}
      </div>
    </section>
  );
}
