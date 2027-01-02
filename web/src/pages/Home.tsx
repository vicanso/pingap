import useConfigState, { compareLocationsByPriority } from "@/states/config";
import {
  CheckCircle2,
  ChevronRight,
  Circle,
  Cpu,
  ExternalLink,
  FileCode2,
  FileUp,
  FolderOpen,
  Globe,
  LayoutGrid,
  ListChecks,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { Link } from "react-router-dom";
import { cn } from "@/lib/utils";
import request from "@/helpers/request";
import {
  CERTIFICATES,
  CONFIG,
  HOME,
  LOCATIONS,
  PLUGINS,
  SERVERS,
  SITES,
  STORAGES,
  STREAMS,
  UPSTREAMS,
  goToLogin,
} from "@/routers";
import { LoadingPage } from "@/components/loading";
import useBasicState, { getBuiltinProxyPlugins } from "@/states/basic";
import { useI18n } from "@/i18n";
import { listify } from "radash";
import { useAsync } from "react-async-hook";
import React from "react";
import { useShallow } from "zustand/react/shallow";
import { PageShell } from "@/components/page-shell";
import { getLoginToken } from "@/states/token";
import useUiModeState, { resolveEffectiveUiMode } from "@/states/ui-mode";
import { daysUntil, formatUptime } from "@/helpers/util";
import { getLocationMountedServers } from "@/helpers/config-relations";
import {
  TrafficPath,
  type PathHealth,
  type PathStage,
} from "@/components/traffic-path";
import { TrafficPanel } from "@/components/traffic-panel";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { QuickSiteWizard } from "@/components/quick-site-wizard";
import {
  evaluateOnboardingChecklist,
  readOnboardingDismissed,
  readStoredLastBackupAt,
  writeOnboardingDismissed,
  type OnboardingStepId,
} from "@/helpers/onboarding";

interface Summary {
  name: string;
  value: string;
  link: string;
  nameClass?: string;
  valueTone?: "warn" | "down";
  valueTitle?: string;
}

interface Alert {
  key: string;
  tone: "warn" | "down";
  name: string;
  message: string;
  to: string;
  /** The whole of a message that may be longer than the line shows. */
  title?: string;
}

interface PortalSite {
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

type EntityStatusTone = "ok" | "warn" | "down" | "neutral";

interface CoreEntityRow {
  key: string;
  name: string;
  type: string;
  summary: string;
  statusText: string;
  statusTone: EntityStatusTone;
  link: string;
}

function isSafePortalUrl(raw: string): boolean {
  const trimmed = raw.trim();
  return (
    trimmed.startsWith("https://") ||
    trimmed.startsWith("http://") ||
    (trimmed.startsWith("/") && !trimmed.startsWith("//"))
  );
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

function statusDotClass(tone: EntityStatusTone): string {
  switch (tone) {
    case "ok":
      return "bg-ok";
    case "warn":
      return "bg-warn";
    case "down":
      return "bg-down";
    default:
      return "bg-muted-foreground/60";
  }
}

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

  const formatDate = (value: number) => {
    const date = new Date(value * 1000);
    const pad = (n: number) => n.toString().padStart(2, "0");
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
  };

  const serverSummary: Summary[] = [];
  if (config.servers) {
    listify(config.servers, (name, value) => {
      serverSummary.push({
        name,
        link: `${SERVERS}?name=${encodeURIComponent(name)}`,
        value: value.addr,
      });
    });
  }
  serverSummary.sort((a, b) => a.name.localeCompare(b.name));

  const streamSummary: Summary[] = [];
  if (config.streams) {
    listify(config.streams, (name, value) => {
      streamSummary.push({
        name,
        link: `${STREAMS}?name=${encodeURIComponent(name)}`,
        value: value?.addr || "—",
      });
    });
  }
  streamSummary.sort((a, b) => a.name.localeCompare(b.name));

  const locationSummary: Summary[] = [];
  if (config.locations) {
    const locationsMap = config.locations;
    listify(locationsMap, (name, value) => {
      const match = [value.host, value.path || "/"].filter(Boolean).join(" ");
      locationSummary.push({
        name,
        link: `${LOCATIONS}?name=${encodeURIComponent(name)}`,
        value: match,
      });
    });
    locationSummary.sort((a, b) =>
      compareLocationsByPriority(locationsMap[a.name], locationsMap[b.name]),
    );
  }

  const upstreamSummary: Summary[] = [];
  if (config.upstreams) {
    listify(config.upstreams, (name, value) => {
      const status = basicInfo.upstream_healthy_status[name];
      let nameClass = "";
      if (status) {
        if (status.healthy === 0) {
          nameClass = "text-down";
        } else if (status.healthy < status.total) {
          nameClass = "text-warn";
        }
      }
      upstreamSummary.push({
        name,
        nameClass,
        link: `${UPSTREAMS}?name=${encodeURIComponent(name)}`,
        value: value.addrs.map((addr) => addr.split(" ")[0]).join(", "),
      });
    });
  }
  upstreamSummary.sort((a, b) => a.name.localeCompare(b.name));

  const pluginSummary: Summary[] = [];
  if (config.plugins) {
    listify(config.plugins, (name, value) => {
      pluginSummary.push({
        name,
        link: `${PLUGINS}?name=${encodeURIComponent(name)}`,
        value: value.category as string,
      });
    });
  }
  pluginSummary.sort((a, b) => a.name.localeCompare(b.name));

  // Single source of truth for what a certificate's remaining validity means,
  // so the alert list and the entity card can never disagree about it.
  const certificateState = (notAfter: number) => {
    const days = daysUntil(notAfter);
    if (days > 30) {
      return undefined;
    }
    return {
      tone: (days <= 7 ? "down" : "warn") as "down" | "warn",
      message:
        days < 0
          ? homeI18n("certExpired", { days: Math.abs(days) })
          : days === 0
            ? homeI18n("certExpiresToday")
            : homeI18n("certExpiring", { days }),
    };
  };

  const certificateSummary: Summary[] = [];
  if (config.certificates) {
    listify(config.certificates, (name, value) => {
      const info = certificateInfos[name];
      const hasExpiry = Boolean(info?.not_after);
      const state = hasExpiry ? certificateState(info.not_after) : undefined;
      certificateSummary.push({
        name,
        link: `${CERTIFICATES}?name=${encodeURIComponent(name)}`,
        value: hasExpiry
          ? homeI18n("expiresOn", { date: formatDate(info.not_after) })
          : value.domains || info?.domains?.join(", ") || "",
        valueTone: state?.tone,
        valueTitle: state?.message,
      });
    });
  }
  certificateSummary.sort((a, b) => a.name.localeCompare(b.name));

  const storageSummary: Summary[] = [];
  if (config.storages) {
    listify(config.storages, (name, value) => {
      storageSummary.push({
        name,
        link: `${STORAGES}?name=${encodeURIComponent(name)}`,
        value: value.category,
      });
    });
  }
  storageSummary.sort((a, b) => a.name.localeCompare(b.name));

  const statuses = Object.entries(basicInfo.upstream_healthy_status || {}).sort(
    ([a], [b]) => a.localeCompare(b),
  );
  const health: PathHealth = { up: 0, total: 0, ticks: [] };
  let degradedPools = 0;
  statuses.forEach(([, status]) => {
    health.up += status.healthy;
    health.total += status.total;
    for (let i = 0; i < status.total; i++) {
      health.ticks.push(i < status.healthy);
    }
    if (status.healthy < status.total) {
      degradedPools += 1;
    }
  });
  const hasHealthChecks = statuses.length > 0;
  const backendsDown = health.total - health.up;
  const configuredBackends = upstreamSummary.length
    ? Object.values(config.upstreams || {}).reduce(
        (total, upstream) => total + upstream.addrs.length,
        0,
      )
    : 0;

  const ports = Array.from(
    new Set(
      [...serverSummary, ...streamSummary].flatMap((listener) =>
        listener.value
          .split(",")
          .map((addr) => addr.trim())
          .filter((addr) => addr && addr !== "—")
          .map((addr) =>
            addr.startsWith("unix:")
              ? "unix"
              : `:${addr.slice(addr.lastIndexOf(":") + 1)}`,
          ),
      ),
    ),
  );

  const hosts = Array.from(
    new Set(
      Object.values(config.locations || {}).flatMap((location) =>
        (location.host || "")
          .split(",")
          .map((host) => host.trim())
          .filter(Boolean),
      ),
    ),
  );
  const routeDetail = hosts.length
    ? hosts.slice(0, 2).join("  ") +
      (hosts.length > 2 ? `  +${hosts.length - 2}` : "")
    : locationSummary[0]?.value || homeI18n("stageEmpty");

  const stages: PathStage[] = [
    {
      key: "listen",
      label: homeI18n("stageListen"),
      value: (serverSummary.length + streamSummary.length).toString(),
      unit:
        streamSummary.length > 0
          ? homeI18n("stageListenWithStreams", {
              servers: serverSummary.length,
              streams: streamSummary.length,
            })
          : homeI18n("stageListenUnit"),
      detail: ports.length ? ports.join(" ") : homeI18n("stageEmpty"),
      to:
        serverSummary.length === 0 && streamSummary.length > 0
          ? STREAMS
          : SERVERS,
    },
    {
      key: "route",
      label: homeI18n("stageRoute"),
      value: locationSummary.length.toString(),
      unit: homeI18n("stageRouteUnit"),
      detail: routeDetail,
      to: LOCATIONS,
    },
    {
      key: "pool",
      label: homeI18n("stagePool"),
      value: upstreamSummary.length.toString(),
      unit: homeI18n("stagePoolUnit"),
      detail: !upstreamSummary.length
        ? homeI18n("stageEmpty")
        : degradedPools > 0
          ? homeI18n("poolsDegraded", { count: degradedPools })
          : hasHealthChecks
            ? homeI18n("poolsHealthy")
            : homeI18n("noHealthChecks"),
      detailTone:
        degradedPools > 0
          ? "warn"
          : upstreamSummary.length > 0 && hasHealthChecks
            ? "ok"
            : "muted",
      to: UPSTREAMS,
    },
    {
      key: "origin",
      label: homeI18n("stageOrigin"),
      value: hasHealthChecks
        ? `${health.up}/${health.total}`
        : configuredBackends.toString(),
      unit: hasHealthChecks
        ? homeI18n("stageOriginUnit")
        : homeI18n("stageOriginUnitPlain"),
      detail: !hasHealthChecks
        ? homeI18n("noHealthChecks")
        : backendsDown > 0
          ? homeI18n("backendsDown", { count: backendsDown })
          : homeI18n("stageOriginAllUp"),
      detailTone:
        backendsDown > 0 ? "down" : hasHealthChecks ? "ok" : "muted",
      to: UPSTREAMS,
    },
  ];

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

  const alerts: Alert[] = [];
  statuses.forEach(([name, status]) => {
    if (status.healthy >= status.total) {
      return;
    }
    alerts.push({
      key: `upstream-${name}`,
      tone: status.healthy === 0 ? "down" : "warn",
      name,
      message:
        status.healthy === 0
          ? homeI18n("upstreamAllDown", { total: status.total })
          : homeI18n("upstreamDegraded", {
              healthy: status.healthy,
              total: status.total,
            }),
      to: `${UPSTREAMS}?name=${encodeURIComponent(name)}`,
    });
  });
  Object.keys(certificateInfos).forEach((name) => {
    const notAfter = certificateInfos[name]?.not_after;
    if (!notAfter) {
      return;
    }
    const state = certificateState(notAfter);
    if (!state) {
      return;
    }
    alerts.push({
      key: `certificate-${name}`,
      tone: state.tone,
      name,
      message: state.message,
      to: `${CERTIFICATES}?name=${encodeURIComponent(name)}`,
    });
  });

  const abnormalExit = basicInfo.abnormal_exit;
  if (abnormalExit) {
    const started = new Date(abnormalExit.started * 1000).toLocaleString();
    const message = !abnormalExit.pid
      ? homeI18n("abnormalExitUnknown")
      : abnormalExit.panic
        ? homeI18n("abnormalExitPanic", {
            pid: abnormalExit.pid,
            started,
            panic: abnormalExit.panic,
          })
        : homeI18n("abnormalExit", { pid: abnormalExit.pid, started });
    alerts.push({
      key: "abnormal-exit",
      tone: "down",
      name: "pingap",
      message,
      title: message,
      to: HOME,
    });
  }
  alerts.sort((a, b) => (a.tone === b.tone ? 0 : a.tone === "down" ? -1 : 1));
  const hasMonitoredEntities =
    upstreamSummary.length > 0 || certificateSummary.length > 0;
  const onlyAbnormalExit =
    alerts.length === 1 &&
    alerts[0].key === "abnormal-exit" &&
    hasMonitoredEntities;

  const coreEntities: CoreEntityRow[] = [
    ...serverSummary.map((entry) => ({
      key: `server:${entry.name}`,
      name: entry.name,
      type: "Server",
      summary: entry.value || "—",
      statusText: homeI18n("entityStatusListening"),
      statusTone: "ok" as EntityStatusTone,
      link: entry.link,
    })),
    ...(uiMode === "pro" || streamSummary.length > 0
      ? streamSummary.map((entry) => ({
          key: `stream:${entry.name}`,
          name: entry.name,
          type: "Stream",
          summary: entry.value || "—",
          statusText: homeI18n("entityStatusListening"),
          statusTone: "ok" as EntityStatusTone,
          link: entry.link,
        }))
      : []),
    ...locationSummary.map((entry) => {
      const mounted = getLocationMountedServers(config, entry.name);
      return {
        key: `location:${entry.name}`,
        name: entry.name,
        type: "Location",
        summary: entry.value || "/",
        statusText:
          mounted.length > 0
            ? homeI18n("entityStatusEnabled")
            : homeI18n("entityStatusUnmounted"),
        statusTone: (mounted.length > 0 ? "ok" : "warn") as EntityStatusTone,
        link: entry.link,
      };
    }),
    ...upstreamSummary.map((entry) => {
      const st = basicInfo.upstream_healthy_status?.[entry.name];
      const statusText = st
        ? homeI18n("entityStatusHealthy", {
            healthy: st.healthy,
            total: st.total,
          })
        : homeI18n("entityStatusEnabled");
      const statusTone: EntityStatusTone = !st
        ? "neutral"
        : st.healthy === 0
          ? "down"
          : st.healthy < st.total
            ? "warn"
            : "ok";
      return {
        key: `upstream:${entry.name}`,
        name: entry.name,
        type: "Upstream",
        summary: entry.value || "—",
        statusText,
        statusTone,
        link: entry.link,
      };
    }),
    ...pluginSummary.map((entry) => ({
      key: `plugin:${entry.name}`,
      name: entry.name,
      type: "Plugin",
      summary: entry.value || "—",
      statusText: homeI18n("entityStatusEnabled"),
      statusTone: "neutral" as EntityStatusTone,
      link: entry.link,
    })),
    ...certificateSummary.map((entry) => ({
      key: `certificate:${entry.name}`,
      name: entry.name,
      type: "Certificate",
      summary: entry.value || "—",
      statusText: entry.valueTitle || homeI18n("entityStatusValid"),
      statusTone: (entry.valueTone ?? "ok") as EntityStatusTone,
      link: entry.link,
    })),
    ...(uiMode === "pro" || storageSummary.length > 0
      ? storageSummary.map((entry) => ({
          key: `storage:${entry.name}`,
          name: entry.name,
          type: "Storage",
          summary: entry.value || "—",
          statusText: homeI18n("entityStatusReady"),
          statusTone: "neutral" as EntityStatusTone,
          link: entry.link,
        }))
      : []),
  ];

  const visibleCoreEntities = showAllEntities
    ? coreEntities
    : coreEntities.slice(0, 10);

  const shortGitHash =
    basicInfo.git_hash && basicInfo.git_hash.length > 7
      ? basicInfo.git_hash.slice(0, 7)
      : basicInfo.git_hash || "";

  const dash = (v: string | number | undefined | null) =>
    v === undefined || v === null || v === "" ? "—" : String(v);

  const runtimeRows: {
    key: string;
    label: string;
    value: string;
    codeTag?: boolean;
  }[] = [
    { key: "pid", label: homeI18n("pid"), value: dash(basicInfo.pid), codeTag: true },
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

  const listenerBadges = [...serverSummary, ...streamSummary]
    .map((item) => item.value)
    .filter((v) => v && v !== "—")
    .slice(0, 2);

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
                onClick={() => {
                  setOnboardingDismissed(true);
                  writeOnboardingDismissed(true);
                }}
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
                              step.done
                                ? "bg-ok"
                                : "bg-muted-foreground/60",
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
                    {step.ctaAction === "open_quick_site" &&
                    !basicInfo.read_only ? (
                      <Button
                        type="button"
                        size="sm"
                        variant={step.done ? "ghost" : "outline"}
                        className="cursor-pointer gap-1"
                        onClick={() => {
                          setWizardScenario("proxy");
                          setWizardOpen(true);
                        }}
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
      )}

      {portalSites.length > 0 && (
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
      )}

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

          {/* Configured Core Entities Table Card */}
          <Card className="overflow-hidden border-border">
            <CardHeader className="flex flex-row items-center justify-between gap-2 border-b bg-surface-subtle px-4 py-3 sm:px-5">
              <h2 className="region-label">{homeI18n("coreEntitiesTitle")}</h2>
              <div className="flex items-center gap-2.5">
                <span className="machine text-xs text-muted-foreground">
                  {homeI18n("coreEntitiesLoaded", {
                    count: coreEntities.length,
                  })}
                </span>
                {coreEntities.length > 10 && (
                  <button
                    type="button"
                    onClick={() => setShowAllEntities((prev) => !prev)}
                    className="cursor-pointer text-xs font-medium text-signal hover:underline"
                  >
                    {showAllEntities
                      ? homeI18n("entityShowLess")
                      : homeI18n("entityShowAll", {
                          count: coreEntities.length,
                        })}
                  </button>
                )}
              </div>
            </CardHeader>
            <CardContent className="p-0">
              {coreEntities.length === 0 ? (
                <div className="px-4 py-6 text-sm text-muted-foreground sm:px-5">
                  <Link
                    to={SERVERS}
                    className="underline-offset-2 hover:text-signal hover:underline"
                  >
                    {homeI18n("configureHint")}
                  </Link>
                </div>
              ) : (
                <>
                  <div className="divide-y divide-border-subtle sm:hidden">
                    {visibleCoreEntities.map((row) => (
                      <Link
                        key={row.key}
                        to={row.link}
                        className="flex min-w-0 flex-col gap-1 px-4 py-3 transition-colors hover:bg-accent/50"
                      >
                        <div className="flex min-w-0 items-center justify-between gap-2">
                          <span
                            title={row.name}
                            className="machine min-w-0 flex-1 truncate text-sm font-medium text-foreground"
                          >
                            {row.name}
                          </span>
                          <span className="inline-flex shrink-0 items-center gap-1.5 text-xs text-foreground">
                            <span
                              className={cn(
                                "size-1.5 shrink-0 rounded-full",
                                statusDotClass(row.statusTone),
                              )}
                            />
                            <span>{row.statusText}</span>
                          </span>
                        </div>
                        <div className="flex min-w-0 items-center justify-between gap-2 text-xs text-muted-foreground">
                          <span className="shrink-0">{row.type}</span>
                          <span
                            title={row.summary}
                            className="machine min-w-0 truncate text-right"
                          >
                            {row.summary}
                          </span>
                        </div>
                      </Link>
                    ))}
                  </div>

                  <div className="hidden overflow-x-auto sm:block">
                    <Table className="table-fixed">
                      <colgroup>
                        <col className="w-[28%]" />
                        <col className="w-[16%]" />
                        <col className="w-[36%]" />
                        <col className="w-[20%]" />
                      </colgroup>
                      <TableHeader className="bg-surface-subtle/75 dark:bg-surface-subtle/40">
                        <TableRow className="hover:bg-transparent">
                          <TableHead className="px-4 sm:px-5">
                            {homeI18n("entityColName")}
                          </TableHead>
                          <TableHead className="px-3">
                            {homeI18n("entityColType")}
                          </TableHead>
                          <TableHead className="px-3">
                            {homeI18n("entityColSummary")}
                          </TableHead>
                          <TableHead className="px-4 text-right sm:px-5">
                            {homeI18n("entityColStatus")}
                          </TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {visibleCoreEntities.map((row) => (
                          <TableRow
                            key={row.key}
                            className="transition-colors hover:bg-accent/50"
                          >
                            <TableCell className="px-4 py-2.5 sm:px-5">
                              <Link
                                to={row.link}
                                title={row.name}
                                className="machine block w-full truncate text-[13px] font-medium text-foreground hover:text-signal hover:underline"
                              >
                                {row.name}
                              </Link>
                            </TableCell>
                            <TableCell className="px-3 py-2.5 text-xs text-muted-foreground">
                              {row.type}
                            </TableCell>
                            <TableCell
                              title={row.summary}
                              className="machine truncate px-3 py-2.5 text-xs text-secondary-foreground"
                            >
                              {row.summary}
                            </TableCell>
                            <TableCell className="px-4 py-2.5 text-right sm:px-5">
                              <span
                                title={row.statusText}
                                className="inline-flex max-w-full items-center justify-end gap-1.5 text-xs text-foreground"
                              >
                                <span
                                  className={cn(
                                    "size-1.5 shrink-0 rounded-full",
                                    statusDotClass(row.statusTone),
                                  )}
                                />
                                <span className="truncate">
                                  {row.statusText}
                                </span>
                              </span>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                </>
              )}
            </CardContent>
          </Card>
        </div>

        {/* Right Column (4 cols): Runtime & Build Metadata */}
        <Card className="min-w-0 border-border xl:col-span-4">
          <CardHeader className="flex flex-row items-center justify-between gap-2 border-b bg-surface-subtle px-4 py-3 sm:px-5">
            <h2 className="region-label">{homeI18n("runtimeBuildTitle")}</h2>
            <Cpu className="size-4 shrink-0 text-muted-foreground" />
          </CardHeader>
          <CardContent className="space-y-4 p-4 sm:p-5">
            {runtimeRows.length > 0 && (
              <div className="divide-y divide-border-subtle text-[13px]">
                {runtimeRows.map((item) => (
                  <div
                    key={item.key}
                    className="flex min-w-0 items-center justify-between gap-3 py-2 first:pt-0 last:pb-0"
                  >
                    <span className="shrink-0 text-xs text-muted-foreground">
                      {item.label}
                    </span>
                    {item.codeTag ? (
                      <span
                        title={item.value}
                        className="machine min-w-0 truncate rounded border border-border bg-surface-subtle px-2 py-0.5 text-xs font-medium text-foreground dark:bg-input-surface"
                      >
                        {item.value}
                      </span>
                    ) : (
                      <span
                        title={item.value}
                        className="machine min-w-0 truncate text-right text-xs font-medium text-card-foreground"
                      >
                        {item.value}
                      </span>
                    )}
                  </div>
                ))}
              </div>
            )}

            {basicInfo.features.length > 0 && (
              <div className="space-y-2 border-t border-border pt-3">
                <div className="text-xs font-medium text-muted-foreground">
                  {homeI18n("buildFeaturesLabel")}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {basicInfo.features.map((feat) => (
                    <span
                      key={feat}
                      className="machine rounded border border-border bg-surface-subtle px-2 py-0.5 text-[11px] font-medium text-foreground dark:bg-input-surface"
                    >
                      {feat}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {builtinPlugins.length > 0 && (
              <div className="space-y-2 border-t border-border pt-3">
                <div className="text-xs font-medium text-muted-foreground">
                  {homeI18n("builtinPluginsLabel")}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {builtinPlugins.map((plugin) => (
                    <span
                      key={plugin.name}
                      title={`${plugin.category} (${plugin.step})`}
                      className="machine rounded border border-signal/35 bg-signal/10 px-2 py-0.5 text-[11px] font-medium text-foreground"
                    >
                      {plugin.name}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </section>
    </PageShell>
  );
}
