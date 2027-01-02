import {
  CheckCircle2,
  ChevronRight,
  Circle,
  ListChecks,
  ShieldCheck,
  X,
} from "lucide-react";
import { Link } from "react-router-dom";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { HOME, SITES } from "@/routers";
import type {
  OnboardingChecklistResult,
  OnboardingStepId,
} from "@/helpers/onboarding";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

interface OnboardingChecklistCardProps {
  onboarding: OnboardingChecklistResult;
  stepMeta: Record<
    OnboardingStepId,
    { title: string; desc: string; cta: string }
  >;
  progressPercent: number;
  readOnly: boolean;
  onDismiss: () => void;
  onOpenQuickSite: () => void;
}

export function OnboardingChecklistCard({
  onboarding,
  stepMeta,
  progressPercent,
  readOnly,
  onDismiss,
  onOpenQuickSite,
}: OnboardingChecklistCardProps) {
  const homeI18n = useI18n("home");

  return (
    <section className="mt-4 overflow-hidden rounded-lg border border-border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-surface-subtle px-4 py-3 sm:px-5">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <ListChecks className="size-4 shrink-0 text-signal" />
            <h2 className="region-label">{homeI18n("onboardingTitle")}</h2>
            <Badge
              variant="outline"
              className={cn(
                "figure text-[11px] font-medium",
                onboarding.allDone
                  ? "border-ok/35 bg-ok/10 text-ok dark:border-border dark:bg-input-surface dark:text-foreground"
                  : "border-border bg-card text-foreground",
              )}
            >
              {onboarding.allDone
                ? homeI18n("onboardingAllDone")
                : homeI18n("onboardingProgress", {
                    done: onboarding.completedCount,
                    total: onboarding.totalCount,
                  })}
            </Badge>
          </div>
          <p className="mt-0.5 text-xs text-muted-foreground">
            {homeI18n("onboardingDesc")}
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div
            className="hidden h-1.5 w-24 overflow-hidden rounded-full bg-muted sm:block"
            aria-hidden="true"
          >
            <div
              className={cn(
                "h-full w-full origin-left transition-transform duration-300",
                onboarding.allDone ? "bg-ok" : "bg-signal",
              )}
              style={{
                transform: `scaleX(${Math.max(0, Math.min(1, progressPercent / 100))})`,
              }}
            />
          </div>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-7 cursor-pointer gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
            aria-label={homeI18n("onboardingDismiss")}
            onClick={onDismiss}
          >
            <X className="size-3.5" />
            <span className="hidden sm:inline">
              {homeI18n("onboardingDismiss")}
            </span>
          </Button>
        </div>
      </div>

      <ul className="divide-y divide-border-subtle">
        {onboarding.steps.map((step) => {
          const meta = stepMeta[step.id];
          return (
            <li
              key={step.id}
              className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-5"
            >
              <div className="flex min-w-0 flex-1 items-start gap-2.5">
                {step.done ? (
                  <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-ok" />
                ) : (
                  <Circle className="mt-0.5 size-4 shrink-0 text-muted-foreground/60" />
                )}
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={cn(
                        "text-sm font-medium",
                        step.done
                          ? "text-foreground"
                          : "text-card-foreground",
                      )}
                    >
                      {meta.title}
                    </span>
                    <span className="inline-flex items-center gap-1.5 rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-foreground dark:bg-input-surface">
                      <span
                        className={cn(
                          "size-1.5 shrink-0 rounded-full",
                          step.done ? "bg-ok" : "bg-muted-foreground/60",
                        )}
                      />
                      <span>
                        {step.done
                          ? homeI18n("onboardingStepDone")
                          : homeI18n("onboardingStepPending")}
                      </span>
                    </span>
                    {step.id === "admin_auth" && step.totpActive && (
                      <span className="inline-flex items-center gap-1 rounded border border-ok/35 bg-surface-subtle px-1.5 py-0.5 text-[11px] font-medium text-ok dark:border-border dark:bg-input-surface dark:text-foreground">
                        <ShieldCheck className="size-3 text-ok" />
                        {homeI18n("onboardingTotpBadge")}
                      </span>
                    )}
                  </div>
                  <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">
                    {meta.desc}
                  </p>
                </div>
              </div>

              <div className="shrink-0">
                {step.ctaAction === "open_quick_site" && !readOnly ? (
                  <Button
                    type="button"
                    size="sm"
                    variant={step.done ? "ghost" : "outline"}
                    className="cursor-pointer gap-1"
                    onClick={onOpenQuickSite}
                  >
                    <span>{meta.cta}</span>
                    <ChevronRight className="size-3.5" />
                  </Button>
                ) : (
                  <Button
                    type="button"
                    size="sm"
                    variant={step.done ? "ghost" : "outline"}
                    className="cursor-pointer gap-1"
                    asChild
                  >
                    <Link
                      to={
                        step.ctaAction === "open_quick_site"
                          ? SITES
                          : step.ctaTo || HOME
                      }
                    >
                      <span>{meta.cta}</span>
                      <ChevronRight className="size-3.5" />
                    </Link>
                  </Button>
                )}
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
