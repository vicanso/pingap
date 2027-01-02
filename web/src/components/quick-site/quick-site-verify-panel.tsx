import {
  AlertTriangle,
  CheckCircle2,
  LoaderCircle,
  Play,
  PowerOff,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { useI18n } from "@/i18n";
import { LocalCaTrustCard } from "@/components/local-ca-trust-card";
import { buildLocalDevPreviewUrl } from "@/helpers/local-ca";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DialogFooter } from "@/components/ui/dialog";
import type { QuickSiteTlsMode } from "@/helpers/quick-site";

export interface QuickSiteMatchedRouteDetail {
  name: string;
  weight: number;
  upstream: string;
  fallback_upstream: string;
  plugins: string[];
  rewritten_uri?: string | null;
}

export interface QuickSiteRouteMatchResponse {
  server: string;
  normalized_path: string;
  matched: QuickSiteMatchedRouteDetail | null;
}

export interface SavedVerificationState {
  server: string;
  location: string;
  upstream: string;
  host: string;
  path: string;
  tlsMode: QuickSiteTlsMode;
  listenAddr: string;
  isStatic?: boolean;
  restartRequired: boolean;
  restartItems: string[];
}

export function QuickSiteVerifyPanel({
  savedInfo,
  restartedNow,
  restartingNow,
  readOnly,
  restartUnsupported,
  noRestartReason,
  verifyingRoute,
  routeVerifyResult,
  routeVerifyError,
  onRestartNow,
  onRetryVerify,
  onOpenDiagnostics,
  onCreateAnother,
  onDone,
}: {
  savedInfo: SavedVerificationState;
  restartedNow: boolean;
  restartingNow: boolean;
  readOnly: boolean;
  restartUnsupported: string;
  noRestartReason: string;
  verifyingRoute: boolean;
  routeVerifyResult: QuickSiteRouteMatchResponse | null;
  routeVerifyError: string;
  onRestartNow: () => void;
  onRetryVerify: () => void;
  onOpenDiagnostics: () => void;
  onCreateAnother: () => void;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const wizardI18n = useI18n("quickSite");

  const routeVerifiedExact =
    routeVerifyResult?.matched?.name === savedInfo.location;
  const routeVerifiedAny = Boolean(routeVerifyResult?.matched);

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain px-5 py-5 sm:px-6">
        <div className="flex items-start gap-3 rounded-lg border border-ok/35 bg-ok/10 p-4">
          <CheckCircle2 className="mt-0.5 size-5 shrink-0 text-ok" />
          <div className="min-w-0 flex-1 space-y-1">
            <p className="text-sm font-semibold text-foreground">
              {wizardI18n("createSuccessTitle")}
            </p>
            <p className="text-xs leading-relaxed break-words text-secondary-foreground">
              {savedInfo.isStatic
                ? wizardI18n("createStaticSuccessDescription", {
                    server: savedInfo.server,
                    location: savedInfo.location,
                    plugin: savedInfo.upstream,
                  })
                : wizardI18n("createSuccessDescription", {
                    server: savedInfo.server,
                    location: savedInfo.location,
                    upstream: savedInfo.upstream,
                  })}
            </p>
          </div>
        </div>

        {restartedNow ? (
          <div className="flex items-center gap-2.5 rounded-lg border border-ok/35 bg-ok/10 px-4 py-3 text-xs text-foreground">
            <CheckCircle2 className="size-4 shrink-0 text-ok" />
            <span className="font-medium">{t("restartSuccess")}</span>
          </div>
        ) : (
          savedInfo.restartRequired && (
            <div className="flex items-start gap-3 rounded-lg border border-warn/40 bg-warn/10 p-4">
              <AlertTriangle className="mt-0.5 size-5 shrink-0 text-warn" />
              <div className="min-w-0 flex-1 space-y-2.5">
                <div className="space-y-1">
                  <p className="text-sm font-semibold text-foreground">
                    {wizardI18n("restartRequiredTitle")}
                  </p>
                  <p className="text-xs leading-relaxed break-words text-secondary-foreground">
                    {wizardI18n("restartRequiredDesc", {
                      server: savedInfo.server,
                      addr: savedInfo.listenAddr || "-",
                    })}
                  </p>
                </div>
                {savedInfo.restartItems.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {savedInfo.restartItems.map((item) => (
                      <Badge
                        key={item}
                        variant="outline"
                        className="machine border-warn/40 bg-card/70 text-[11px] font-normal text-foreground"
                      >
                        {item}
                      </Badge>
                    ))}
                  </div>
                )}
                {!readOnly && !restartUnsupported ? (
                  <Button
                    type="button"
                    size="sm"
                    disabled={restartingNow}
                    className="cursor-pointer gap-1.5"
                    onClick={onRestartNow}
                  >
                    {restartingNow ? (
                      <LoaderCircle className="size-3.5 animate-spin" />
                    ) : (
                      <PowerOff className="size-3.5" />
                    )}
                    {restartingNow
                      ? t("restartPending")
                      : wizardI18n("restartNowButton")}
                  </Button>
                ) : (
                  <p className="text-xs leading-relaxed text-secondary-foreground">
                    {noRestartReason || t("readOnlyTips")}
                  </p>
                )}
              </div>
            </div>
          )
        )}

        <div className="space-y-3 rounded-lg border border-border bg-card p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="region-label">{wizardI18n("verifyTitle")}</span>
            {verifyingRoute ? (
              <Badge variant="outline" className="gap-1.5 text-xs">
                <LoaderCircle className="size-3 animate-spin" />
                {wizardI18n("verifyRunning")}
              </Badge>
            ) : routeVerifiedExact ? (
              <Badge
                variant="secondary"
                className="gap-1 border border-ok/35 bg-ok/15 text-ok hover:bg-ok/20"
              >
                <CheckCircle2 className="size-3" />
                {wizardI18n("verifyMatched")}
              </Badge>
            ) : routeVerifiedAny ? (
              <Badge
                variant="secondary"
                className="gap-1 border border-warn/35 bg-warn/15 text-warn"
              >
                <AlertTriangle className="size-3" />
                {wizardI18n("verifyDifferentRoute")}
              </Badge>
            ) : (
              <Badge
                variant="secondary"
                className="gap-1 border border-warn/35 bg-warn/15 text-warn"
              >
                <AlertTriangle className="size-3" />
                {wizardI18n("verifyPending")}
              </Badge>
            )}
          </div>

          {routeVerifyError ? (
            <p className="min-w-0 break-words text-xs text-down">
              {routeVerifyError}
            </p>
          ) : routeVerifyResult ? (
            <div className="space-y-2 text-xs">
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                <span className="text-muted-foreground">
                  {wizardI18n("verifyServer")}:{" "}
                  <span className="machine font-medium text-foreground">
                    {routeVerifyResult.server}
                  </span>
                </span>
                <span className="text-muted-foreground">
                  {wizardI18n("verifyPath")}:{" "}
                  <span className="machine font-medium text-foreground">
                    {routeVerifyResult.normalized_path}
                  </span>
                </span>
              </div>
              {routeVerifyResult.matched ? (
                <div className="space-y-1.5 rounded border border-border bg-surface-subtle/50 p-2.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-muted-foreground">
                      {wizardI18n("verifyLocation")}:
                    </span>
                    <span className="machine font-medium text-foreground">
                      {routeVerifyResult.matched.name}
                    </span>
                    {routeVerifyResult.matched.upstream && (
                      <>
                        <span className="text-muted-foreground">→</span>
                        <span className="machine font-medium text-primary">
                          {routeVerifyResult.matched.upstream}
                        </span>
                      </>
                    )}
                  </div>
                  {routeVerifyResult.matched.plugins.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {routeVerifyResult.matched.plugins.map((p, idx) => (
                        <Badge
                          key={`${p}-${idx}`}
                          variant="secondary"
                          className="machine text-[11px] font-normal"
                        >
                          {idx + 1}. {p}
                        </Badge>
                      ))}
                    </div>
                  )}
                </div>
              ) : (
                <p className="text-muted-foreground">
                  {wizardI18n("verifyNoMatchHint")}
                </p>
              )}
            </div>
          ) : null}

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 cursor-pointer gap-1.5 text-xs"
              disabled={verifyingRoute}
              onClick={onRetryVerify}
            >
              <Play className="size-3" />
              {wizardI18n("verifyRetry")}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="ghost"
              className="h-7 cursor-pointer gap-1.5 text-xs"
              onClick={onOpenDiagnostics}
            >
              {wizardI18n("testRoute")}
            </Button>
          </div>
        </div>

        {savedInfo.tlsMode === "local_ca" && (
          <LocalCaTrustCard
            previewUrl={buildLocalDevPreviewUrl(
              savedInfo.host,
              savedInfo.listenAddr,
              savedInfo.path,
            )}
          />
        )}
      </div>

      <DialogFooter className="shrink-0 border-t border-border bg-surface-subtle px-5 py-3.5 sm:px-6">
        <Button type="button" variant="outline" onClick={onCreateAnother}>
          {wizardI18n("createAnother")}
        </Button>
        <Button type="button" onClick={onDone}>
          {wizardI18n("done")}
        </Button>
      </DialogFooter>
    </div>
  );
}
