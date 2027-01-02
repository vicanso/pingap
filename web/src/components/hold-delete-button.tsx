import * as React from "react";
import { LoaderCircle, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/lib/utils";

interface HoldDeleteButtonProps {
  label: string;
  holdingLabel?: string;
  holdMs?: number;
  disabled?: boolean;
  loading?: boolean;
  onConfirm: () => void | Promise<void>;
  className?: string;
}

/**
 * Asymmetric hold-to-confirm button: holding fills slowly (`linear` so progress
 * stays honest), while releasing early snaps back fast (`200ms var(--ease-out)`).
 * Also supports double-press on Enter/Space or double AT activation so keyboard
 * and switch-access users can confirm without holding for 1.2s.
 */
export function HoldDeleteButton({
  label,
  holdingLabel,
  holdMs = 1200,
  disabled = false,
  loading = false,
  onConfirm,
  className,
}: HoldDeleteButtonProps) {
  const { t } = useTranslation();
  const tipsId = React.useId();
  const [holding, setHolding] = React.useState(false);
  const [reducedMotion, setReducedMotion] = React.useState(false);
  const timerRef = React.useRef<number | null>(null);
  const triggeredRef = React.useRef(false);
  const lastKeyTapRef = React.useRef<number>(0);
  const lastAtClickRef = React.useRef<number>(0);

  React.useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const update = () => setReducedMotion(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);

  const cancelHold = React.useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    setHolding(false);
  }, []);

  React.useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  React.useEffect(() => {
    if (!holding) {
      return;
    }
    const onWindowKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        lastKeyTapRef.current = 0;
        cancelHold();
      }
    };
    window.addEventListener("keydown", onWindowKeyDown, true);
    return () => window.removeEventListener("keydown", onWindowKeyDown, true);
  }, [holding, cancelHold]);

  const confirmNow = React.useCallback(() => {
    if (disabled || loading) {
      return;
    }
    cancelHold();
    triggeredRef.current = true;
    lastKeyTapRef.current = 0;
    lastAtClickRef.current = 0;
    void onConfirm();
  }, [disabled, loading, cancelHold, onConfirm]);

  const startHold = React.useCallback(() => {
    if (disabled || loading || timerRef.current !== null) {
      return;
    }
    triggeredRef.current = false;
    setHolding(true);
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      triggeredRef.current = true;
      setHolding(false);
      void onConfirm();
    }, holdMs);
  }, [disabled, loading, holdMs, onConfirm]);

  const activeText = holdingLabel || label;

  const overlayStyle: React.CSSProperties = reducedMotion
    ? {
        opacity: holding ? 1 : 0,
        transition: holding
          ? `opacity ${holdMs}ms linear`
          : "opacity 200ms var(--ease-out)",
      }
    : {
        clipPath: holding ? "inset(0 0% 0 0)" : "inset(0 100% 0 0)",
        transition: holding
          ? `clip-path ${holdMs}ms linear`
          : "clip-path 200ms var(--ease-out)",
      };

  return (
    <button
      type="button"
      disabled={disabled || loading}
      aria-describedby={tipsId}
      aria-description={t("holdToRemoveTips")}
      onContextMenu={(e) => e.preventDefault()}
      onPointerDown={(e) => {
        if (e.button !== 0 || disabled || loading) {
          return;
        }
        try {
          e.currentTarget.setPointerCapture(e.pointerId);
        } catch {
          // Ignore pointer capture failures on synthetic events.
        }
        startHold();
      }}
      onPointerMove={(e) => {
        if (timerRef.current === null) {
          return;
        }
        const rect = e.currentTarget.getBoundingClientRect();
        const tolerance = 8;
        if (
          e.clientX < rect.left - tolerance ||
          e.clientX > rect.right + tolerance ||
          e.clientY < rect.top - tolerance ||
          e.clientY > rect.bottom + tolerance
        ) {
          cancelHold();
        }
      }}
      onPointerUp={() => cancelHold()}
      onPointerCancel={() => cancelHold()}
      onLostPointerCapture={() => cancelHold()}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          if (timerRef.current !== null || holding) {
            e.preventDefault();
            e.stopPropagation();
            lastKeyTapRef.current = 0;
            cancelHold();
          }
          return;
        }
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          if (e.repeat) {
            return;
          }
          const now = Date.now();
          if (now - lastKeyTapRef.current <= 650) {
            confirmNow();
            return;
          }
          startHold();
        }
      }}
      onKeyUp={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          if (!triggeredRef.current && timerRef.current !== null) {
            lastKeyTapRef.current = Date.now();
          }
          cancelHold();
        }
      }}
      onClick={(e) => {
        if (e.detail !== 0 || disabled || loading || triggeredRef.current) {
          return;
        }
        const now = Date.now();
        if (now - lastAtClickRef.current <= 800) {
          confirmNow();
        } else {
          lastAtClickRef.current = now;
        }
      }}
      onBlur={() => {
        lastKeyTapRef.current = 0;
        lastAtClickRef.current = 0;
        cancelHold();
      }}
      className={cn(
        "relative inline-flex h-9 w-full cursor-pointer items-center justify-center gap-1.5 overflow-hidden rounded-md border border-destructive/40 bg-card px-3 text-xs font-medium text-destructive select-none [-webkit-touch-callout:none]",
        "transition-[transform,border-color,background-color] duration-150 ease-out hover:border-destructive/60 hover:bg-destructive/5 active:scale-[0.98]",
        "focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none disabled:pointer-events-none disabled:opacity-50",
        className,
      )}
    >
      <span id={tipsId} className="sr-only">
        {t("holdToRemoveTips")}
      </span>
      <span className="relative z-0 flex items-center justify-center gap-1.5">
        {loading ? (
          <LoaderCircle className="size-3.5 animate-spin" />
        ) : (
          <Trash2 className="size-3.5" />
        )}
        <span>{label}</span>
      </span>
      <span
        aria-hidden="true"
        style={overlayStyle}
        className="pointer-events-none absolute inset-0 z-10 flex items-center justify-center gap-1.5 rounded-[inherit] bg-red-700 px-3 font-medium text-white"
      >
        {loading ? (
          <LoaderCircle className="size-3.5 animate-spin" />
        ) : (
          <Trash2 className="size-3.5" />
        )}
        <span>{activeText}</span>
      </span>
    </button>
  );
}
