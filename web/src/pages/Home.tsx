import React from "react";
import {
  ChevronRight,
  FileCode2,
  FileUp,
  FolderOpen,
  Globe,
  ListChecks,
  Sparkles,
} from "lucide-react";
import { useAsync } from "react-async-hook";
import { Link } from "react-router-dom";
import { useShallow } from "zustand/react/shallow";
import { CoreEntitiesCard } from "@/components/home/core-entities-card";
import { OnboardingChecklistCard } from "@/components/home/onboarding-checklist-card";
import {
  PortalSitesSection,
  type PortalSite,
} from "@/components/home/portal-sites-section";
import {
  RuntimeMetadataCard,
  type RuntimeMetadataRow,
} from "@/components/home/runtime-metadata-card";
import { LoadingPage } from "@/components/loading";
import { PageShell } from "@/components/page-shell";
import { QuickSiteWizard } from "@/components/quick-site-wizard";
import { TrafficPanel } from "@/components/traffic-panel";
import { TrafficPath } from "@/components/traffic-path";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { deriveHomeDashboardStagesAndAlerts } from "@/helpers/locations-upstreams";
import {
  evaluateOnboardingChecklist,
  readOnboardingDismissed,
  readStoredLastBackupAt,
  writeOnboardingDismissed,
  type OnboardingStepId,
} from "@/helpers/onboarding";
import request from "@/helpers/request";
import { formatUptime } from "@/helpers/util";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { CONFIG, goToLogin } from "@/routers";
import useBasicState, { getBuiltinProxyPlugins } from "@/states/basic";
import useConfigState from "@/states/config";
import { getLoginToken } from "@/states/token";
import useUiModeState, { resolveEffectiveUiMode } from "@/states/ui-mode";

export default function Home() {
  const homeI18n = useI18n("home");
  const [wizardOpen, setWizardOpen] = React.useState(false);
  const [wizardScenario, setWizardScenario] = React.useState<
    "proxy" | "static"
  >("proxy");
  const [showAllEntities, setShowAllEntities] = React.useState(false);
  const [config, initialized, certificateInfos, getCertificateInfos] =
    useConfigState(
      useShallow((state) => [
        state.data,
        state.initialized,
        state.certificateInfos,
        state.getCertificateInfos,
      ]),
    );
  const [basicInfo, basicInitialized, fetchBasicInfo] = useBasicState(
    useShallow((state) => [state.data, state.initialized, state.fetch]),
  );
  const explicitUiMode = useUiModeState((state) => state.explicitMode);
  const uiMode = resolveEffectiveUiMode(explicitUiMode, config);
  const [portalSites, setPortalSites] = React.useState<PortalSite[]>([]);
  const [onboardingDismissed, setOnboardingDismissed] = React.useState(() =>
    readOnboardingDismissed(),
  );
  const [lastBackupAt, setLastBackupAt] = React.useState<number | null>(() =>
    readStoredLastBackupAt(),
  );
  const [serverLastBackupAt, setServerLastBackupAt] = React.useState<
    number | null
  >(null);

  React.useEffect(() => {
    const syncBackup = () => setLastBackupAt(readStoredLastBackupAt());
    window.addEventListener("focus", syncBackup);
    window.addEventListener("storage", syncBackup);
    return () => {
      window.removeEventListener("focus", syncBackup);
      window.removeEventListener("storage", syncBackup);
    };
  }, []);

  React.useEffect(() => {
    if (
      !initialized ||
      ((basicInfo.admin_auth_enabled ?? true) && !getLoginToken())
    ) {
      return;
    }
    let active = true;
    request
      .get<{ last_backup_at?: number | null }>("/backup/auto")
      .then(({ data }) => {
        if (
          active &&
          typeof data?.last_backup_at === "number" &&
          data.last_backup_at > 0
        ) {
          setServerLastBackupAt(data.last_backup_at * 1000);
        }
      })
      .catch(() => {
        // Auto-backup status is best-effort for onboarding completion.
      });
    return () => {
      active = false;
    };
  }, [initialized, basicInfo.admin_auth_enabled]);

  React.useEffect(() => {
    let active = true;
    const loadPortal = () => {
      if (!active || document.hidden) {
        return;
      }
      request
        .get<{ sites?: PortalSite[] }>("/portal")
        .then(({ data }) => {
          if (active && Array.isArray(data?.sites)) {
            setPortalSites(data.sites);
          }
        })
        .catch(() => {
          // Portal is optional; leave silent if unavailable.
        });
    };
    loadPortal();
    const timer = setInterval(loadPortal, 15_000);
    const onVisibility = () => {
      if (!document.hidden) {
        loadPortal();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      active = false;
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, []);

  // /basic was only fetched once when the app mounted, so every counter on this
  // page froze the moment it opened. Refresh while the dashboard is on screen —
  // scoped to this component, so no other page pays for it — and skip ticks for
  // a hidden tab, where nobody is reading the numbers.
  // Allow polling when admin auth is disabled or when a login token exists.
  React.useEffect(() => {
    let stopped = false;
    let inFlight = false;
    const canPoll =
      !(basicInfo.admin_auth_enabled ?? true) || Boolean(getLoginToken());
    const refresh = () => {
      if (
        !basicInitialized ||
        stopped ||
        inFlight ||
        document.hidden ||
        !canPoll
      ) {
        return;
      }
      inFlight = true;
      fetchBasicInfo()
        .catch((err: { status?: number }) => {
          if (err?.status === 401) {
            stopped = true;
            goToLogin();
          }
        })
        .finally(() => {
          inFlight = false;
        });
    };
    const timer = setInterval(refresh, 5000);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      stopped = true;
      clearInterval(timer);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [basicInitialized, fetchBasicInfo, basicInfo.admin_auth_enabled]);

  useAsync(async () => {
    try {
      await getCertificateInfos();
    } catch {
      // Validity dates are supporting detail: without them the certificate
      // card simply omits the range and no expiry warning is raised. Not worth
      // a toast on every visit to the dashboard.
    }
  }, []);

  if (!initialized) {
    return <LoadingPage />;
  }

  const {
    stages,
    health,
    alerts,
    hasMonitoredEntities,
    onlyAbnormalExit,
    coreEntities,
    listenerBadges,
  } = deriveHomeDashboardStagesAndAlerts({
    config,
    basicInfo,
    certificateInfos,
    uiMode,
    labels: {
      stageListen: homeI18n("stageListen"),
      stageListenUnit: homeI18n("stageListenUnit"),
      stageListenWithStreams: (servers, streams) =>
        homeI18n("stageListenWithStreams", { servers, streams }),
      stageRoute: homeI18n("stageRoute"),
      stageRouteUnit: homeI18n("stageRouteUnit"),
      stagePool: homeI18n("stagePool"),
      stagePoolUnit: homeI18n("stagePoolUnit"),
      stageOrigin: homeI18n("stageOrigin"),
      stageOriginUnit: homeI18n("stageOriginUnit"),
      stageOriginUnitPlain: homeI18n("stageOriginUnitPlain"),
      stageOriginAllUp: homeI18n("stageOriginAllUp"),
      stageEmpty: homeI18n("stageEmpty"),
      poolsDegraded: (count) => homeI18n("poolsDegraded", { count }),
      poolsHealthy: homeI18n("poolsHealthy"),
      noHealthChecks: homeI18n("noHealthChecks"),
      backendsDown: (count) => homeI18n("backendsDown", { count }),
      expiresOn: (date) => homeI18n("expiresOn", { date }),
      certExpired: (days) => homeI18n("certExpired", { days }),
      certExpiresToday: homeI18n("certExpiresToday"),
      certExpiring: (days) => homeI18n("certExpiring", { days }),
      upstreamAllDown: (total) => homeI18n("upstreamAllDown", { total }),
      upstreamDegraded: (healthy, total) =>
        homeI18n("upstreamDegraded", { healthy, total }),
      abnormalExitUnknown: homeI18n("abnormalExitUnknown"),
      abnormalExitPanic: (pid, started, panic) =>
        homeI18n("abnormalExitPanic", { pid, started, panic }),
      abnormalExit: (pid, started) =>
        homeI18n("abnormalExit", { pid, started }),
      entityStatusListening: homeI18n("entityStatusListening"),
      entityStatusEnabled: homeI18n("entityStatusEnabled"),
      entityStatusUnmounted: homeI18n("entityStatusUnmounted"),
      entityStatusHealthy: (healthy, total) =>
        homeI18n("entityStatusHealthy", { healthy, total }),
      entityStatusValid: homeI18n("entityStatusValid"),
      entityStatusReady: homeI18n("entityStatusReady"),
    },
  });

  const hostResourceValue = [
    basicInfo.cpus > 0
      ? homeI18n("coresUnit", { count: basicInfo.cpus })
      : "",
    basicInfo.arch || "",
    basicInfo.used_memory && basicInfo.total_memory
      ? `${basicInfo.used_memory}/${basicInfo.total_memory}`
      : "",
  ]
    .filter(Boolean)
    .join(" · ");

  const meters = [
    {
      label: homeI18n("processing"),
      value: basicInfo.processing.toLocaleString(),
    },
    {
      label: homeI18n("accepted"),
      value: basicInfo.accepted.toLocaleString(),
    },
    {
      label: homeI18n("memory"),
      value: basicInfo.memory || "—",
      muted: !basicInfo.memory,
    },
    hostResourceValue
      ? {
          label: homeI18n("hostResources"),
          value: hostResourceValue,
        }
      : {
          label: homeI18n("threads"),
          value:
            basicInfo.threads == null || basicInfo.threads < 0
              ? "—"
              : basicInfo.threads.toLocaleString(),
          muted: basicInfo.threads == null || basicInfo.threads < 0,
          title:
            basicInfo.threads == null || basicInfo.threads < 0
              ? homeI18n("threadsUnavailable")
              : undefined,
        },
  ];

  const shortGitHash =
    basicInfo.git_hash && basicInfo.git_hash.length > 7
      ? basicInfo.git_hash.slice(0, 7)
      : basicInfo.git_hash || "";

  const dash = (v: string | number | undefined | null) =>
    v === undefined || v === null || v === "" ? "—" : String(v);

  const runtimeRows: RuntimeMetadataRow[] = [
    {
      key: "pid",
      label: homeI18n("pid"),
      value: dash(basicInfo.pid),
      codeTag: true,
    },
    {
      key: "configHash",
      label: homeI18n("configHash"),
      value: dash(basicInfo.config_hash),
      codeTag: true,
    },
    {
      key: "uptime",
      label: homeI18n("uptime"),
      value: formatUptime(basicInfo.start_time) || "—",
    },
    {
      key: "archKernel",
      label: `${homeI18n("arch")} / ${homeI18n("kernel")}`,
      value: [basicInfo.arch, basicInfo.kernel].filter(Boolean).join(" · ") || "—",
    },
    {
      key: "rustc",
      label: homeI18n("rustc"),
      value: dash(basicInfo.rustc_version),
    },
    {
      key: "git",
      label: homeI18n("git"),
      value: shortGitHash || "—",
      codeTag: true,
    },
    { key: "user", label: homeI18n("user"), value: dash(basicInfo.user) },
    { key: "group", label: homeI18n("group"), value: dash(basicInfo.group) },
    {
      key: "tcpCount",
      label: homeI18n("tcpCount"),
      value: basicInfo.tcp_count.toLocaleString(),
    },
    {
      key: "tcp6Count",
      label: homeI18n("tcp6Count"),
      value: basicInfo.tcp6_count.toLocaleString(),
    },
    {
      key: "fdCount",
      label: homeI18n("fdCount"),
      value: basicInfo.fd_count.toLocaleString(),
    },
  ].filter((item) => {
    if (item.value === "—") {
      return false;
    }
    if (
      ["tcpCount", "tcp6Count", "fdCount"].includes(item.key) &&
      item.value === "0"
    ) {
      return false;
    }
    return true;
  });

  const builtinPlugins = getBuiltinProxyPlugins(basicInfo);
  const pathMeta = [
    basicInfo.version && `v${basicInfo.version}`,
    basicInfo.pid && `pid ${basicInfo.pid}`,
  ]
    .filter(Boolean)
    .join("  ·  ");

  const effectiveLastBackupAt =
    Math.max(lastBackupAt ?? 0, serverLastBackupAt ?? 0) || null;
  const onboarding = evaluateOnboardingChecklist({
    config,
    basicInfo,
    lastBackupAt: effectiveLastBackupAt,
  });

  const stepMeta: Record<
    OnboardingStepId,
    { title: string; desc: string; cta: string }
  > = {
    admin_auth: {
      title: homeI18n("onboardingAdminAuthTitle"),
      desc: homeI18n("onboardingAdminAuthDesc"),
      cta: homeI18n("onboardingAdminAuthCta"),
    },
    first_site: {
      title: homeI18n("onboardingFirstSiteTitle"),
      desc: homeI18n("onboardingFirstSiteDesc"),
      cta: basicInfo.read_only
        ? homeI18n("onboardingFirstSiteViewCta")
        : homeI18n("onboardingFirstSiteCta"),
    },
    https: {
      title: homeI18n("onboardingHttpsTitle"),
      desc: homeI18n("onboardingHttpsDesc"),
      cta: homeI18n("onboardingHttpsCta"),
    },
    notifications: {
      title: homeI18n("onboardingNotificationsTitle"),
      desc: homeI18n("onboardingNotificationsDesc"),
      cta: homeI18n("onboardingNotificationsCta"),
    },
    first_backup: {
      title: homeI18n("onboardingFirstBackupTitle"),
      desc: homeI18n("onboardingFirstBackupDesc"),
      cta: homeI18n("onboardingFirstBackupCta"),
    },
  };

  const progressPercent =
    onboarding.totalCount > 0
      ? Math.round((onboarding.completedCount / onboarding.totalCount) * 100)
      : 0;

  return (
    <PageShell
      title={homeI18n("dashboard")}
      description={config.basic?.name || undefined}
      badge={
        listenerBadges.length > 0 ? (
          <div className="flex min-w-0 flex-wrap items-center gap-1.5">
            {listenerBadges.map((addr) => (
              <span
                key={addr}
                title={addr}
                className="machine max-w-[220px] truncate rounded border border-border bg-surface-subtle px-2 py-0.5 text-[11px] font-medium text-muted-foreground dark:bg-input-surface"
              >
                {addr}
              </span>
            ))}
          </div>
        ) : undefined
      }
      actions={
        <div className="flex flex-wrap items-center gap-2">
          {onboardingDismissed && !basicInfo.read_only && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="cursor-pointer gap-1.5"
              onClick={() => {
                setOnboardingDismissed(false);
                writeOnboardingDismissed(false);
              }}
            >
              <ListChecks className="size-3.5 text-signal" />
              <span className="figure">
                {homeI18n("onboardingReopen", {
                  done: onboarding.completedCount,
                  total: onboarding.totalCount,
                })}
              </span>
            </Button>
          )}
          <Button variant="outline" size="sm" asChild>
            <Link to={CONFIG}>
              <FileCode2 className="size-3.5" />
              {homeI18n("openTomlConfig")}
            </Link>
          </Button>
          {!basicInfo.read_only && <QuickSiteWizard />}
        </div>
      }
    >
      {/* Compact System Status Bar */}
      <section className="mb-4 overflow-hidden rounded-lg border border-border bg-surface-subtle/75 dark:bg-card">
        {alerts.length === 0 ? (
          <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2 text-xs">
            <div className="flex min-w-0 items-center gap-2">
              <span
                aria-hidden="true"
                className={cn(
                  "size-1.5 shrink-0 rounded-full",
                  hasMonitoredEntities ? "bg-ok" : "bg-muted-foreground/50",
                )}
              />
              <span className="min-w-0 break-words text-foreground">
                {hasMonitoredEntities
                  ? homeI18n("allClear")
                  : homeI18n("allClearEmpty")}
              </span>
            </div>
          </div>
        ) : (
          <ul className="divide-y divide-border-subtle">
            {alerts.map((alert, idx) => (
              <li key={alert.key}>
                <Link
                  to={alert.to}
                  className={cn(
                    "flex items-center gap-2.5 px-3.5 py-2 text-xs transition-colors hover:bg-accent/60",
                    alert.tone === "down" && "bg-down/[0.05]",
                  )}
                >
                  <span
                    className={cn(
                      "size-1.5 shrink-0 rounded-full",
                      alert.tone === "down" ? "bg-down" : "bg-warn",
                    )}
                  />
                  <span
                    className="machine max-w-[35%] shrink-0 truncate font-medium text-foreground sm:max-w-[220px]"
                    title={alert.name}
                  >
                    {alert.name}
                  </span>
                  <span
                    className={cn(
                      "min-w-0 flex-1 text-secondary-foreground",
                      alert.key === "abnormal-exit"
                        ? "break-words"
                        : "truncate",
                    )}
                    title={alert.title || alert.message}
                  >
                    {alert.message}
                  </span>
                  {onlyAbnormalExit && idx === 0 && (
                    <span className="hidden shrink-0 items-center gap-1.5 rounded-full border border-ok/25 bg-ok/10 px-2.5 py-0.5 text-[11px] text-ok dark:border-border dark:bg-surface-subtle dark:text-foreground lg:inline-flex">
                      <span className="size-1.5 shrink-0 rounded-full bg-ok" />
                      <span>{homeI18n("allClear")}</span>
                    </span>
                  )}
                  <ChevronRight className="ml-auto size-3.5 shrink-0 text-muted-foreground/75" />
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>

      <QuickSiteWizard
        hideTrigger
        open={wizardOpen}
        onOpenChange={setWizardOpen}
        defaultScenario={wizardScenario}
      />

      <TrafficPath
        title={homeI18n("pathPipelineTitle")}
        meta={pathMeta}
        stages={stages}
        health={health}
        meters={meters}
      />

      <TrafficPanel />

      {!onboardingDismissed && !basicInfo.read_only && (
        <OnboardingChecklistCard
          onboarding={onboarding}
          stepMeta={stepMeta}
          progressPercent={progressPercent}
          readOnly={Boolean(basicInfo.read_only)}
          onDismiss={() => {
            setOnboardingDismissed(true);
            writeOnboardingDismissed(true);
          }}
          onOpenQuickSite={() => {
            setWizardScenario("proxy");
            setWizardOpen(true);
          }}
        />
      )}

      <PortalSitesSection portalSites={portalSites} />

      {/* Bottom 12-Column Asymmetric Split (8 Left / 4 Right) */}
      <section className="mt-4 grid grid-cols-1 items-start gap-4 xl:grid-cols-12">
        {/* Left Column (8 cols): Quick Start + Configured Core Entities */}
        <div className="min-w-0 space-y-4 xl:col-span-8">
          {!basicInfo.read_only && (
            <Card className="border-border">
              <CardHeader className="flex flex-row items-center justify-between border-b bg-surface-subtle px-4 py-3 sm:px-5">
                <div className="min-w-0">
                  <h2 className="region-label">
                    {homeI18n("quickStartTitle")}
                  </h2>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    {homeI18n("quickStartDesc")}
                  </p>
                </div>
                <Sparkles className="size-4 shrink-0 text-signal" />
              </CardHeader>
              <CardContent className="grid grid-cols-1 gap-3 p-4 sm:p-5 md:grid-cols-3">
                <div className="flex min-w-0 flex-col justify-between gap-3 rounded-lg border border-border bg-surface-subtle/60 p-3.5 dark:bg-input-surface/70">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                      <Globe className="size-4 shrink-0 text-signal" />
                      <span className="truncate">
                        {homeI18n("quickStartProxyTitle")}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      {homeI18n("quickStartProxyDesc")}
                    </p>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="w-full cursor-pointer"
                    onClick={() => {
                      setWizardScenario("proxy");
                      setWizardOpen(true);
                    }}
                  >
                    {homeI18n("quickStartProxyCta")}
                  </Button>
                </div>

                <div className="flex min-w-0 flex-col justify-between gap-3 rounded-lg border border-border bg-surface-subtle/60 p-3.5 dark:bg-input-surface/70">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                      <FolderOpen className="size-4 shrink-0 text-signal" />
                      <span className="truncate">
                        {homeI18n("quickStartStaticTitle")}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      {homeI18n("quickStartStaticDesc")}
                    </p>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="w-full cursor-pointer"
                    onClick={() => {
                      setWizardScenario("static");
                      setWizardOpen(true);
                    }}
                  >
                    {homeI18n("quickStartStaticCta")}
                  </Button>
                </div>

                <div className="flex min-w-0 flex-col justify-between gap-3 rounded-lg border border-border bg-surface-subtle/60 p-3.5 dark:bg-input-surface/70">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                      <FileUp className="size-4 shrink-0 text-signal" />
                      <span className="truncate">
                        {homeI18n("quickStartImportTitle")}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      {homeI18n("quickStartImportDesc")}
                    </p>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="w-full cursor-pointer"
                    asChild
                  >
                    <Link to={`${CONFIG}?tab=import&format=nginx`}>
                      {homeI18n("quickStartImportCta")}
                    </Link>
                  </Button>
                </div>
              </CardContent>
            </Card>
          )}

          <CoreEntitiesCard
            coreEntities={coreEntities}
            showAllEntities={showAllEntities}
            onToggleShowAll={() => setShowAllEntities((prev) => !prev)}
          />
        </div>

        <RuntimeMetadataCard
          runtimeRows={runtimeRows}
          features={basicInfo.features}
          builtinPlugins={builtinPlugins}
        />
      </section>
    </PageShell>
  );
}
