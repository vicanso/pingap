import React from "react";
import { cn } from "@/lib/utils";

export interface ChartSeries {
  key: string;
  label: string;
  values: number[];
  /** A text colour class: the line is drawn in currentColor. */
  className: string;
  /** Filled under the line, faintly. */
  area?: boolean;
  /** Dashed stroke for secondary/percentile overlays. */
  dashed?: boolean;
}

interface TimeChartProps {
  title: string;
  /** Hide the top title row when the surrounding card supplies its own header. */
  hideTitle?: boolean;
  /** The start of each point, in seconds since the epoch. */
  times: number[];
  series: ChartSeries[];
  format: (value: number) => string;
  height?: number;
  /** Values displayed in the legend when not hovering (e.g. 1m summary). */
  defaultValues?: number[];
  /** Timestamp / window label shown when not hovering. */
  defaultTimeLabel?: string;
}

const WIDTH = 600;

/**
 * Rounds up `rawMax * 1.1` to a clean human-readable axis ceiling so peak
 * strokes sit comfortably below the top border instead of clipping flat.
 */
function niceMax(rawMax: number): number {
  if (!Number.isFinite(rawMax) || rawMax <= 0) {
    return 1;
  }
  const target = rawMax * 1.1;
  const exp = Math.floor(Math.log10(target));
  const magnitude = Math.pow(10, exp);
  const normalized = target / magnitude;
  const steps =
    exp >= 1
      ? [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]
      : [1, 2, 3, 4, 5, 6, 8, 10];
  const nice = steps.find((step) => step >= normalized - 1e-9) ?? 10;
  return Number((nice * magnitude).toPrecision(10));
}

function spansMultipleDays(times: number[]): boolean {
  if (times.length < 2) {
    return false;
  }
  const first = times[0];
  const last = times[times.length - 1];
  if (last - first >= 86_400) {
    return true;
  }
  const d1 = new Date(first * 1000);
  const d2 = new Date(last * 1000);
  return (
    d1.getFullYear() !== d2.getFullYear() ||
    d1.getMonth() !== d2.getMonth() ||
    d1.getDate() !== d2.getDate()
  );
}

function formatPointTime(
  epochSec: number,
  multiDay: boolean,
  withSeconds = false,
): string {
  const date = new Date(epochSec * 1000);
  const pad = (n: number) => n.toString().padStart(2, "0");
  const hm = `${pad(date.getHours())}:${pad(date.getMinutes())}`;
  const clock = withSeconds ? `${hm}:${pad(date.getSeconds())}` : hm;
  if (!multiDay) {
    return clock;
  }
  return `${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${clock}`;
}

/**
 * A line for each series over the same times, drawn in SVG: no chart
 * library for two charts. The legend shows the values of the point under
 * the pointer (or keyboard scrubber), and the 1m summary (or last point) otherwise.
 */
export function TimeChart({
  title,
  hideTitle = false,
  times,
  series,
  format,
  height = 120,
  defaultValues,
  defaultTimeLabel,
}: TimeChartProps) {
  const [hovered, setHovered] = React.useState<number | null>(null);
  const [keyboardScrubbing, setKeyboardScrubbing] = React.useState(false);
  const plotRef = React.useRef<HTMLDivElement>(null);
  const count = times.length;
  const lastIndex = Math.max(0, count - 1);
  // Not held to a floor of 1: a tenth of a request a second is a line,
  // not a flat one at the bottom.
  let rawMax = 0;
  for (const item of series) {
    for (const v of item.values) {
      if (v > rawMax) {
        rawMax = v;
      }
    }
  }
  const scaleMax = niceMax(rawMax);
  const topPad = 6;
  const bottomPad = 2;
  const plotHeight = Math.max(1, height - topPad - bottomPad);
  const x = (i: number) =>
    count > 1 ? (i / (count - 1)) * WIDTH : WIDTH / 2;
  const y = (value: number) =>
    height - bottomPad - (value / scaleMax) * plotHeight;
  const points = (values: number[]) =>
    values.map((value, i) => `${x(i)},${y(value)}`).join(" ");

  // Pointer events: a finger on a phone moves or taps the reading as a mouse does.
  const onMove = (event: React.PointerEvent<HTMLDivElement>) => {
    const rect = event.currentTarget.getBoundingClientRect();
    if (count === 0 || rect.width === 0) {
      return;
    }
    setKeyboardScrubbing(false);
    if (count === 1) {
      setHovered(0);
      return;
    }
    const ratio = (event.clientX - rect.left) / rect.width;
    setHovered(
      Math.min(count - 1, Math.max(0, Math.round(ratio * (count - 1)))),
    );
  };

  const clearScrub = () => {
    setHovered(null);
    setKeyboardScrubbing(false);
  };

  React.useEffect(() => {
    if (hovered === null) {
      return;
    }
    const handlePointerDownOutside = (event: PointerEvent) => {
      if (
        plotRef.current &&
        event.target instanceof Node &&
        !plotRef.current.contains(event.target)
      ) {
        clearScrub();
      }
    };
    document.addEventListener("pointerdown", handlePointerDownOutside);
    return () => {
      document.removeEventListener("pointerdown", handlePointerDownOutside);
    };
  }, [hovered]);

  const onKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (count === 0) {
      return;
    }
    if (event.key === "ArrowLeft") {
      event.preventDefault();
      setKeyboardScrubbing(true);
      setHovered((prev) => (prev === null ? lastIndex : Math.max(0, prev - 1)));
    } else if (event.key === "ArrowRight") {
      event.preventDefault();
      setKeyboardScrubbing(true);
      setHovered((prev) => (prev === null ? 0 : Math.min(lastIndex, prev + 1)));
    } else if (event.key === "Home") {
      event.preventDefault();
      setKeyboardScrubbing(true);
      setHovered(0);
    } else if (event.key === "End") {
      event.preventDefault();
      setKeyboardScrubbing(true);
      setHovered(lastIndex);
    } else if (event.key === "Escape" && hovered !== null) {
      event.preventDefault();
      clearScrub();
    }
  };

  const multiDay = spansMultipleDays(times);
  const time =
    hovered !== null
      ? times[hovered]
        ? formatPointTime(times[hovered], multiDay, true)
        : ""
      : (defaultTimeLabel ??
        (times[lastIndex]
          ? formatPointTime(times[lastIndex], multiDay, true)
          : ""));

  const seriesSummaries = series.map((item) => {
    if (item.values.length === 0) {
      return item.label;
    }
    let minVal = item.values[0];
    let maxVal = item.values[0];
    for (let i = 1; i < item.values.length; i++) {
      const val = item.values[i];
      if (val < minVal) minVal = val;
      if (val > maxVal) maxVal = val;
    }
    const latestVal = item.values[item.values.length - 1];
    return `${item.label} min ${format(minVal)}, max ${format(maxVal)}, latest ${format(latestVal)}`;
  });
  const ariaSummary =
    seriesSummaries.length > 0
      ? `${title} — ${seriesSummaries.join("; ")}`
      : title;
  const activePointSummary =
    keyboardScrubbing && hovered !== null && times[hovered]
      ? `${formatPointTime(times[hovered], multiDay, true)}: ${series
          .map((item) => `${item.label} ${format(item.values[hovered] ?? 0)}`)
          .join(", ")}`
      : "";

  const midLineY = y(scaleMax / 2);

  return (
    <div className="flex flex-col gap-2">
      {!hideTitle && (
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <h3 className="region-label">{title}</h3>
          <span className="figure text-[12px] text-muted-foreground">{time}</span>
        </div>
      )}
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 text-[12px]">
        <div className="flex flex-wrap gap-x-4 gap-y-1">
          {series.map((item, idx) => {
            const displayValue =
              hovered !== null
                ? (item.values[hovered] ?? 0)
                : (defaultValues?.[idx] ?? item.values[lastIndex] ?? 0);
            return (
              <span key={item.key} className="flex items-center gap-1.5">
                <span
                  className={cn("size-2 rounded-full bg-current", item.className)}
                />
                <span className="text-muted-foreground">{item.label}</span>
                <span className="figure font-medium">
                  {format(displayValue)}
                </span>
              </span>
            );
          })}
        </div>
        {hideTitle && time && (
          <span className="figure text-[11.5px] text-muted-foreground">
            {time}
          </span>
        )}
      </div>
      <div>
        {/* The top of the scale in a lane of its own: laid over the plot,
            it sat on the line whenever the line was high at the left. */}
        <span className="figure mb-1 block text-[11px] leading-4 text-muted-foreground">
          {format(scaleMax)}
        </span>
        <div
          ref={plotRef}
          tabIndex={0}
          role="img"
          aria-label={ariaSummary}
          style={{ touchAction: "pan-y" }}
          className="relative touch-pan-y rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
          onPointerDown={onMove}
          onPointerMove={onMove}
          onPointerLeave={(event) => {
            if (event.pointerType === "mouse") {
              clearScrub();
            }
          }}
          onPointerCancel={clearScrub}
          onBlur={clearScrub}
          onKeyDown={onKeyDown}
        >
          <span className="sr-only" aria-live="polite">
            {activePointSummary}
          </span>
          <svg
            viewBox={`0 0 ${WIDTH} ${height}`}
            preserveAspectRatio="none"
            className="block w-full"
            style={{ height }}
            aria-hidden="true"
          >
            <line
              x1={0}
              x2={WIDTH}
              y1={height - 0.5}
              y2={height - 0.5}
              className="stroke-border"
              vectorEffect="non-scaling-stroke"
            />
            <line
              x1={0}
              x2={WIDTH}
              y1={midLineY}
              y2={midLineY}
              className="stroke-border/60"
              strokeDasharray="3 4"
              vectorEffect="non-scaling-stroke"
            />
            {series.map((item) => {
              if (count === 1 && item.values.length === 1) {
                const py = y(item.values[0]);
                return (
                  <g key={item.key} className={item.className}>
                    {item.area && (
                      <rect
                        x={0}
                        y={py}
                        width={WIDTH}
                        height={Math.max(0, height - py)}
                        fill="currentColor"
                        fillOpacity={0.08}
                      />
                    )}
                    <line
                      x1={0}
                      x2={WIDTH}
                      y1={py}
                      y2={py}
                      stroke="currentColor"
                      strokeWidth={1.25}
                      strokeDasharray={item.dashed ? "4 3" : "2 4"}
                      strokeOpacity={0.55}
                      vectorEffect="non-scaling-stroke"
                    />
                    <line
                      x1={WIDTH / 2}
                      x2={WIDTH / 2}
                      y1={py}
                      y2={py}
                      stroke="currentColor"
                      strokeWidth={6}
                      strokeLinecap="round"
                      vectorEffect="non-scaling-stroke"
                    />
                  </g>
                );
              }
              return (
                <g key={item.key} className={item.className}>
                  {item.area && (
                    <polygon
                      points={`0,${height} ${points(item.values)} ${x(lastIndex)},${height}`}
                      fill="currentColor"
                      fillOpacity={0.08}
                    />
                  )}
                  <polyline
                    points={points(item.values)}
                    fill="none"
                    stroke="currentColor"
                    strokeWidth={1.5}
                    strokeDasharray={item.dashed ? "4 3" : undefined}
                    strokeLinejoin="round"
                    vectorEffect="non-scaling-stroke"
                  />
                </g>
              );
            })}
            {hovered !== null && (
              <line
                x1={x(hovered)}
                x2={x(hovered)}
                y1={0}
                y2={height}
                className="stroke-foreground/30"
                vectorEffect="non-scaling-stroke"
              />
            )}
          </svg>
        </div>
        {count === 1 && times[0] && (
          <div className="figure mt-1 flex items-center justify-center text-[11px] leading-4 text-muted-foreground">
            <span>{formatPointTime(times[0], multiDay)}</span>
          </div>
        )}
        {count >= 2 && (
          <div className="figure mt-1 flex items-center justify-between text-[11px] leading-4 text-muted-foreground">
            <span>{formatPointTime(times[0], multiDay)}</span>
            {count >= 3 && (
              <span>
                {formatPointTime(times[Math.floor((count - 1) / 2)], multiDay)}
              </span>
            )}
            <span>{formatPointTime(times[lastIndex], multiDay)}</span>
          </div>
        )}
      </div>
    </div>
  );
}

/** A line without axes or legend, for a row of a table. */
export function Sparkline({
  values,
  className,
  width = 96,
  height = 22,
}: {
  values: number[];
  className?: string;
  width?: number;
  height?: number;
}) {
  const max = Math.max(0, ...values) || 1;
  const step = values.length > 1 ? width / (values.length - 1) : 0;
  const singleY =
    values.length === 1 ? height - (values[0] / max) * (height - 2) - 1 : 0;
  const points = values
    .map(
      (value, i) => `${i * step},${height - (value / max) * (height - 2) - 1}`,
    )
    .join(" ");
  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      preserveAspectRatio="none"
      className={cn("block shrink-0", className)}
      style={{ width, maxWidth: "100%", height }}
      aria-hidden="true"
    >
      {values.length === 1 ? (
        <>
          <line
            x1={0}
            x2={width}
            y1={singleY}
            y2={singleY}
            stroke="currentColor"
            strokeWidth={1}
            strokeOpacity={0.45}
            vectorEffect="non-scaling-stroke"
          />
          <line
            x1={width / 2}
            x2={width / 2}
            y1={singleY}
            y2={singleY}
            stroke="currentColor"
            strokeWidth={4}
            strokeLinecap="round"
            vectorEffect="non-scaling-stroke"
          />
        </>
      ) : (
        <polyline
          points={points}
          fill="none"
          stroke="currentColor"
          strokeWidth={1.25}
          strokeLinejoin="round"
          vectorEffect="non-scaling-stroke"
        />
      )}
    </svg>
  );
}
