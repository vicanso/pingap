import React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  LoaderCircle,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import type {
  CertPreflightResponse,
  PreflightStatus,
} from "@/helpers/cert-preflight";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

function renderStatusIcon(status: PreflightStatus) {
  switch (status) {
    case "ok":
      return <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-ok" />;
    case "warn":
      return <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />;
    case "fail":
      return <XCircle className="mt-0.5 size-4 shrink-0 text-down" />;
  }
}

export function CertPreflightPanel({
  result,
  error,
  loading = false,
  onRunCheck,
  recommendLocalCaActions,
  recommendLocalCaDetail,
  compact = false,
}: {
  result: CertPreflightResponse | null;
  error?: string;
  loading?: boolean;
  onRunCheck: () => void;
  recommendLocalCaActions?: React.ReactNode;
  recommendLocalCaDetail?: string;
  compact?: boolean;
}) {
  const certificateI18n = useI18n("certificate");

  const statusBadgeText = (status: PreflightStatus) => {
    switch (status) {
      case "ok":
        return certificateI18n("preflightStatusOk");
      case "warn":
        return certificateI18n("preflightStatusWarn");
      case "fail":
        return certificateI18n("preflightStatusFail");
    }
  };

  const checkTitle = (id: string) => {
    switch (id) {
      case "acme_enabled":
        return certificateI18n("preflightCheckAcmeEnabled");
      case "domain_eligibility":
        return certificateI18n("preflightCheckDomainEligibility");
      case "listener_readiness":
        return certificateI18n("preflightCheckListenerReadiness");
      case "dns_provider_credentials":
        return certificateI18n("preflightCheckDnsCredentials");
      case "dns_resolution":
        return certificateI18n("preflightCheckDnsResolution");
      default:
        return id;
    }
  };

  const hasResults = Boolean(
    error || result?.recommend_local_ca || (result && result.checks.length > 0),
  );

  return (
    <div
      className={cn(
        "rounded-lg border border-border bg-card",
        compact ? "p-3" : "p-4 sm:p-5",
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="flex items-center gap-1.5 text-sm font-medium text-foreground">
              <ShieldCheck className="size-4 text-primary" />
              <span>{certificateI18n("preflightTitle")}</span>
            </span>
            {result && (
              <Badge
                variant="outline"
                className={cn(
                  "text-[11px] font-medium",
                  result.ok
                    ? "border-ok/30 bg-ok/10 text-ok"
                    : "border-down/30 bg-down/10 text-down",
                )}
              >
                {result.ok
                  ? certificateI18n("preflightPassed")
                  : certificateI18n("preflightFailed")}
              </Badge>
            )}
          </div>
          {!compact && (
            <p className="text-xs leading-relaxed text-muted-foreground">
              {certificateI18n("preflightDesc")}
            </p>
          )}
        </div>

        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={loading}
          className="cursor-pointer gap-1.5"
          onClick={onRunCheck}
        >
          {loading ? (
            <LoaderCircle className="size-3.5 animate-spin" />
          ) : (
            <ShieldCheck className="size-3.5" />
          )}
          <span>
            {loading
              ? certificateI18n("preflightRunning")
              : certificateI18n("preflightButton")}
          </span>
        </Button>
      </div>

      <div
        aria-live="polite"
        className={cn(
          hasResults && (compact ? "mt-2.5 space-y-2.5" : "mt-3 space-y-3"),
        )}
      >
        {error && (
          <div className="flex items-start gap-2 rounded-md border border-down/35 bg-down/8 px-3 py-2 text-xs text-down">
            <XCircle className="mt-0.5 size-4 shrink-0" />
            <span className="min-w-0 break-words">{error}</span>
          </div>
        )}

        {result?.recommend_local_ca && (
          <div className="space-y-2 rounded-md border border-warn/40 bg-warn/10 p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Badge
                variant="outline"
                className="border-warn/40 bg-warn/15 text-[11px] font-medium text-foreground"
              >
                {certificateI18n("preflightLocalCaRecommended")}
              </Badge>
              {recommendLocalCaActions}
            </div>
            <p className="leading-relaxed text-muted-foreground">
              {recommendLocalCaDetail ||
                certificateI18n("preflightLocalCaDetail")}
            </p>
          </div>
        )}

        {result && result.checks.length > 0 && (
          <ul className="divide-y divide-border-subtle rounded-md border border-border bg-surface-subtle/35">
            {result.checks.map((check) => (
              <li
                key={check.id}
                className="flex items-start gap-2.5 px-3 py-2.5"
              >
                {renderStatusIcon(check.status)}
                <div className="min-w-0 flex-1 space-y-1 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-foreground">
                      {checkTitle(check.id)}
                    </span>
                    <Badge
                      variant="outline"
                      className={cn(
                        "text-[10.5px] font-medium",
                        check.status === "ok" &&
                          "border-ok/30 bg-ok/10 text-ok",
                        check.status === "warn" &&
                          "border-warn/40 bg-warn/15 text-warn",
                        check.status === "fail" &&
                          "border-down/30 bg-down/10 text-down",
                      )}
                    >
                      {statusBadgeText(check.status)}
                    </Badge>
                    <span className="machine text-[11px] text-muted-foreground">
                      {check.code}
                    </span>
                  </div>
                  <p className="break-words text-secondary-foreground">
                    {check.detail}
                  </p>
                  {check.hint && (
                    <p className="break-words text-muted-foreground">
                      {check.hint}
                    </p>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
