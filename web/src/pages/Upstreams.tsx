import React from "react";
import { Activity, Info, LoaderCircle, TriangleAlert } from "lucide-react";
import { LoadingPage } from "@/components/loading";
import { useI18n } from "@/i18n";
import useConfigState, { Upstream } from "@/states/config";
import { toast } from "sonner";
import { ExForm, ExFormItem, type ExFormHandle } from "@/components/ex-form";
import { sortIntoSections } from "@/components/ex-form-sections";
import { z } from "zod";
import {
  ExFormItemCategory,
  newStringOptions,
  newBooleanOptions,
} from "@/constants";
import {
  newZodBytes,
  newZodDuration,
  newZodNumber,
  omitEmptyArrayString,
} from "@/helpers/util";
import {
  getDeleteBlockers,
  getUpstreamReferencingEntities,
  upstreamHasHostnameWithStaticDiscovery,
} from "@/helpers/config-relations";
import request from "@/helpers/request";
import { Link, useSearchParams } from "react-router-dom";
import { useShallow } from "zustand/react/shallow";
import History from "@/pages/History";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { EntityBadge } from "@/components/config-entity-badge";
import { PageShell } from "@/components/page-shell";
import { ConfigEntityList, EntityText } from "@/components/config-entity-list";
import { ConfigEntitySummary } from "@/components/config-entity-summary";
import { UPSTREAMS, goToLogin } from "@/routers";
import useBasicState from "@/states/basic";
import { cn } from "@/lib/utils";

interface BackendStatusDetail {
  addr: string;
  healthy: boolean;
  circuit_state: "closed" | "half_open" | "open";
  failure_rate_percent: number;
  rps: number;
  total_requests: number;
}

interface UpstreamStatusEntry {
  name: string;
  healthy: number;
  total: number;
  processing: number;
  connected?: number | null;
  backends: BackendStatusDetail[];
}

interface UpstreamsStatusResponse {
  control_panel?: boolean;
  upstreams: UpstreamStatusEntry[];
}

function getUpstreamConfig(name: string, upstreams?: Record<string, Upstream>) {
  if (!upstreams) {
    return {} as Upstream;
  }
  return (upstreams[name] || {}) as Upstream;
}

function hasPort443(addrs?: string[]): boolean {
  return (addrs || []).some((entry) => {
    const hostPort = entry.trim().split(/\s+/)[0] || "";
    if (!hostPort || hostPort.startsWith("unix:")) {
      return false;
    }
    if (hostPort.startsWith("[")) {
      const idx = hostPort.indexOf("]:");
      return idx !== -1 && hostPort.slice(idx + 2) === "443";
    }
    const firstColon = hostPort.indexOf(":");
    const lastColon = hostPort.lastIndexOf(":");
    return (
      firstColon !== -1 &&
      firstColon === lastColon &&
      hostPort.slice(lastColon + 1) === "443"
    );
  });
}

function deriveSniFromUpstream(addrs?: string[], host?: string): string {
  for (const entry of addrs || []) {
    const rawToken = entry.trim().split(/\s+/)[0] || "";
    const token = rawToken.replace(/^https?:\/\//i, "").split("/")[0] || "";
    if (!token || token.startsWith("unix:") || token.startsWith("[")) {
      continue;
    }
    const firstColon = token.indexOf(":");
    const lastColon = token.lastIndexOf(":");
    let hostname = token;
    if (firstColon !== -1 && firstColon === lastColon) {
      hostname = token.slice(0, lastColon);
    } else if (
      firstColon !== -1 &&
      firstColon !== lastColon &&
      /^[0-9a-fA-F:]+$/.test(token)
    ) {
      continue;
    }
    if (hostname && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) {
      return hostname;
    }
  }
  if (host?.trim()) {
    return host.trim();
  }
  return "$host";
}

export default function Upstreams() {
  const upstreamI18n = useI18n("upstream");
  const i18n = useI18n();
  const [searchParams, setSearchParams] = useSearchParams();

  const [config, initialized, update, remove, getIncludeOptions, version] =
    useConfigState(
      useShallow((state) => [
        state.data,
        state.initialized,
        state.update,
        state.remove,
        state.getIncludeOptions,
        state.version,
      ]),
    );
  const [basicInfo, basicInitialized] = useBasicState(
    useShallow((state) => [state.data, state.initialized]),
  );
  const sec = {
    backends: upstreamI18n("sectionBackends"),
    balancing: upstreamI18n("sectionBalancing"),
    timeout: upstreamI18n("sectionTimeout"),
    tls: upstreamI18n("sectionTls"),
    resilience: upstreamI18n("sectionResilience"),
    tcp: upstreamI18n("sectionTcp"),
  };

  const newUpstream = "*";
  const upstreams = Object.keys(config.upstreams || {});
  upstreams.sort();
  // No `name` in the url means the category overview, `*` means the create form.
  const currentUpstream = searchParams.get("name") || "";
  const exFormRef = React.useRef<ExFormHandle | null>(null);
  const patchScope = `${currentUpstream}-${version}`;
  const [liveState, setLiveState] = React.useState<{
    scope: string;
    patch: Record<string, unknown>;
  }>({ scope: patchScope, patch: {} });
  const livePatch = React.useMemo(
    () => (liveState.scope === patchScope ? liveState.patch : {}),
    [liveState, patchScope],
  );
  const [statusMap, setStatusMap] = React.useState<
    Record<string, UpstreamStatusEntry>
  >({});
  const [statusControlPanel, setStatusControlPanel] = React.useState(false);
  const [statusLoaded, setStatusLoaded] = React.useState(false);

  React.useEffect(() => {
    let active = true;
    const refreshStatus = () => {
      if (!active || document.hidden) {
        return;
      }
      request
        .get<UpstreamsStatusResponse>("/upstreams/status")
        .then(({ data }) => {
          if (!active) {
            return;
          }
          if (data) {
            setStatusControlPanel(Boolean(data.control_panel));
            const map: Record<string, UpstreamStatusEntry> = {};
            (data.upstreams || []).forEach((item) => {
              map[item.name] = item;
            });
            setStatusMap(map);
          }
          setStatusLoaded(true);
        })
        .catch((err: { status?: number }) => {
          if (err?.status === 401) {
            active = false;
            goToLogin();
            return;
          }
          if (active) {
            setStatusLoaded(true);
          }
        });
    };
    refreshStatus();
    const timer = window.setInterval(refreshStatus, 5000);
    const onVisibility = () => {
      if (!document.hidden) {
        refreshStatus();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      active = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, []);

  if (!initialized || !basicInitialized) {
    return <LoadingPage />;
  }

  if (!currentUpstream) {
    const values = config.upstreams || {};
    const hasDiscovery = upstreams.some((name) =>
      Boolean(values[name]?.discovery),
    );
    const hasAlgo = upstreams.some((name) => Boolean(values[name]?.algo));
    const statusPending =
      !statusLoaded && !statusControlPanel && upstreams.length > 0;
    const hasLiveStatus =
      !statusControlPanel &&
      (statusPending || Object.keys(statusMap).length > 0);
    const hasHealth =
      upstreams.some((name) => basicInfo.upstream_healthy_status?.[name]) ||
      hasLiveStatus;
    return (
      <ConfigEntityList<Upstream>
        title={upstreamI18n("title")}
        summary={upstreamI18n("summary", { count: upstreams.length })}
        nameLabel={upstreamI18n("name")}
        addLabel={upstreamI18n("add")}
        emptyText={upstreamI18n("empty")}
        basePath={UPSTREAMS}
        newValue={newUpstream}
        names={upstreams}
        values={values}
        columns={[
          {
            key: "addrs",
            label: upstreamI18n("addrs"),
            render: (value) => (
              <EntityText
                value={(value?.addrs || [])
                  .map((addr) => addr.split(" ")[0])
                  .join(", ")}
              />
            ),
          },
          ...(hasDiscovery
            ? [
                {
                  key: "discovery",
                  label: upstreamI18n("discovery"),
                  render: (value: Upstream | undefined) => (
                    <EntityText value={value?.discovery} />
                  ),
                },
              ]
            : []),
          ...(hasAlgo
            ? [
                {
                  key: "algo",
                  label: upstreamI18n("algo"),
                  render: (value: Upstream | undefined) => (
                    <EntityText value={value?.algo} />
                  ),
                },
              ]
            : []),
          ...(hasHealth
            ? [
                {
                  key: "healthyStatus",
                  label: upstreamI18n("healthyStatus"),
                  className: "figure text-right",
                  render: (_value: Upstream | undefined, name: string) => {
                    const live = statusMap[name];
                    const status = basicInfo.upstream_healthy_status[name];
                    const healthy = live?.healthy ?? status?.healthy;
                    const total = live?.total ?? status?.total;
                    if (healthy === undefined || total === undefined) {
                      return !statusLoaded ? (
                        <LoaderCircle className="inline size-3.5 animate-spin text-muted-foreground align-middle" />
                      ) : (
                        <EntityText />
                      );
                    }
                    const tripped = live?.backends.filter(
                      (b) => b.circuit_state !== "closed",
                    );
                    const hasOpen = tripped?.some(
                      (b) => b.circuit_state === "open",
                    );
                    return (
                      <span className="inline-flex items-center gap-1.5">
                        <span
                          className={cn(
                            "tabular-nums",
                            healthy === 0 && "font-medium text-down",
                            healthy > 0 &&
                              healthy < total &&
                              "font-medium text-warn",
                          )}
                        >
                          {healthy}/{total}
                        </span>
                        {tripped && tripped.length > 0 && (
                          <span
                            title={tripped
                              .map((b) => `${b.addr} (${b.circuit_state})`)
                              .join(", ")}
                            className={cn(
                              "rounded px-1.5 py-0.5 text-[10.5px] font-medium",
                              hasOpen
                                ? "bg-down/15 text-down"
                                : "bg-warn/15 text-warn",
                            )}
                          >
                            {hasOpen
                              ? upstreamI18n("circuitOpenShort")
                              : upstreamI18n("circuitHalfOpenShort")}
                          </span>
                        )}
                      </span>
                    );
                  },
                },
              ]
            : []),
          ...(hasLiveStatus
            ? [
                {
                  key: "liveTraffic",
                  label: upstreamI18n("liveColumn"),
                  className: "figure text-right",
                  render: (_value: Upstream | undefined, name: string) => {
                    const live = statusMap[name];
                    if (!live) {
                      return !statusLoaded ? (
                        <LoaderCircle className="inline size-3.5 animate-spin text-muted-foreground align-middle" />
                      ) : (
                        <EntityText />
                      );
                    }
                    const rps = live.backends.reduce((s, b) => s + b.rps, 0);
                    return (
                      <span
                        title={`${upstreamI18n("poolProcessing")}: ${live.processing}`}
                      >
                        {rps > 0
                          ? `${rps < 10 ? rps.toFixed(1) : Math.round(rps)}/s`
                          : "0/s"}
                        {live.processing > 0
                          ? ` · ${live.processing} ${upstreamI18n("inFlightShort")}`
                          : ""}
                      </span>
                    );
                  },
                },
              ]
            : []),
        ]}
      />
    );
  }

  const handleSelectUpstream = (name: string) => {
    const wasCreate = currentUpstream === newUpstream;
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set("name", name);
        return next;
      },
      wasCreate ? { replace: true } : undefined,
    );
  };

  const backToList = () => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete("name");
        return next;
      },
      { replace: true },
    );
  };

  const upstreamConfig = getUpstreamConfig(currentUpstream, config.upstreams);

  const healthTarget =
    currentUpstream === newUpstream ? "backend" : currentUpstream;

  const items: ExFormItem[] = [
    {
      name: "addrs",
      section: sec.backends,
      label: upstreamI18n("addrs"),
      placeholder: upstreamI18n("addrsPlaceholder"),
      defaultValue: upstreamConfig.addrs,
      span: 6,
      category: ExFormItemCategory.KV_LIST,
      separator: " ",
      cols: [3, 1],
      optionalValue: true,
    },
    {
      name: "discovery",
      section: sec.backends,
      label: upstreamI18n("discovery"),
      placeholder: upstreamI18n("discoveryPlaceholder"),
      defaultValue: upstreamConfig.discovery,
      span: 3,
      category: ExFormItemCategory.SELECT,
      options: newStringOptions(
        [
          "static",
          "dns",
          "srv",
          "docker",
          "http",
          "consul",
          "kubernetes",
          "transparent",
        ],
        true,
        true,
      ),
    },
    {
      name: "update_frequency",
      section: sec.backends,
      label: upstreamI18n("updateFrequency"),
      placeholder: upstreamI18n("updateFrequencyPlaceholder"),
      defaultValue: upstreamConfig.update_frequency,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "dns_server",
      section: sec.backends,
      label: upstreamI18n("dnsServer"),
      placeholder: upstreamI18n("dnsServerPlaceholder"),
      defaultValue: upstreamConfig.dns_server,
      span: 6,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "dns_domain",
      section: sec.backends,
      label: upstreamI18n("dnsDomain"),
      placeholder: upstreamI18n("dnsDomainPlaceholder"),
      defaultValue: upstreamConfig.dns_domain,
      span: 6,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "dns_search",
      section: sec.backends,
      label: upstreamI18n("dnsSearch"),
      placeholder: upstreamI18n("dnsSearchPlaceholder"),
      defaultValue: upstreamConfig.dns_search,
      span: 6,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "includes",
      section: sec.backends,
      label: i18n("includes"),
      placeholder: i18n("includesPlaceholder"),
      defaultValue: upstreamConfig.includes,
      span: 6,
      category: ExFormItemCategory.MULTI_SELECT,
      options: newStringOptions(getIncludeOptions(), false),
    },
    {
      name: "algo",
      section: sec.balancing,
      label: upstreamI18n("algo"),
      placeholder: upstreamI18n("algoPlaceholder"),
      tips: upstreamI18n("algoTips"),
      defaultValue: upstreamConfig.algo,
      span: 3,
      category: ExFormItemCategory.TEXT,
      presets: [
        { label: "round_robin", value: "round_robin" },
        { label: "hash:cookie:SESSIONID", value: "hash:cookie:SESSIONID" },
        { label: "hash:ip", value: "hash:ip" },
        { label: "least_conn", value: "least_conn" },
      ],
    },
    {
      name: "fail_open",
      section: sec.balancing,
      label: upstreamI18n("failOpen"),
      placeholder: "",
      tips: upstreamI18n("failOpenTips"),
      defaultValue: upstreamConfig.fail_open,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "slow_start",
      section: sec.balancing,
      label: upstreamI18n("slowStart"),
      placeholder: upstreamI18n("slowStartPlaceholder"),
      tips: upstreamI18n("slowStartTips"),
      defaultValue: upstreamConfig.slow_start,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "health_check",
      section: sec.balancing,
      label: upstreamI18n("healthCheck"),
      placeholder: upstreamI18n("healthCheckPlaceholder"),
      defaultValue: upstreamConfig.health_check,
      span: 3,
      category: ExFormItemCategory.TEXT,
      presets: [
        {
          label: `http://${healthTarget}/health`,
          value: `http://${healthTarget}/health`,
        },
        {
          label: `tcp://${healthTarget}?connection_timeout=3s`,
          value: `tcp://${healthTarget}?connection_timeout=3s`,
        },
      ],
    },
    {
      name: "connection_timeout",
      section: sec.timeout,
      label: upstreamI18n("connectionTimeout"),
      placeholder: upstreamI18n("connectionTimeoutPlaceholder"),
      defaultValue: upstreamConfig.connection_timeout,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "total_connection_timeout",
      section: sec.timeout,
      label: upstreamI18n("totalConnectionTimeout"),
      placeholder: upstreamI18n("totalConnectionTimeoutPlaceholder"),
      defaultValue: upstreamConfig.total_connection_timeout,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "read_timeout",
      section: sec.timeout,
      label: upstreamI18n("readTimeout"),
      placeholder: upstreamI18n("readTimeoutPlaceholder"),
      defaultValue: upstreamConfig.read_timeout,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "write_timeout",
      section: sec.timeout,
      label: upstreamI18n("writeTimeout"),
      placeholder: upstreamI18n("writeTimeoutPlaceholder"),
      defaultValue: upstreamConfig.write_timeout,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "idle_timeout",
      section: sec.timeout,
      label: upstreamI18n("idleTimeout"),
      placeholder: upstreamI18n("idleTimeoutPlaceholder"),
      defaultValue: upstreamConfig.idle_timeout,
      span: 6,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "alpn",
      section: sec.tls,
      label: upstreamI18n("alpn"),
      placeholder: "",
      defaultValue: upstreamConfig.alpn,
      span: 3,
      category: ExFormItemCategory.SELECT,
      options: [
        {
          label: "http1",
          option: "H1",
          value: "H1",
        },
        {
          label: "http2",
          option: "H2",
          value: "H2",
        },
        {
          label: "http2http1",
          option: "H2H1",
          value: "H2H1",
        },
        {
          label: i18n("optionUnset"),
          option: "none",
          value: null,
        },
      ],
    },
    {
      name: "max_h2_streams",
      section: sec.tls,
      label: upstreamI18n("maxH2Streams"),
      placeholder: upstreamI18n("maxH2StreamsPlaceholder"),
      defaultValue: upstreamConfig.max_h2_streams,
      span: 3,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "h2_stream_window_size",
      section: sec.tls,
      label: upstreamI18n("h2StreamWindowSize"),
      placeholder: upstreamI18n("h2StreamWindowSizePlaceholder"),
      defaultValue: upstreamConfig.h2_stream_window_size,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "h2_connection_window_size",
      section: sec.tls,
      label: upstreamI18n("h2ConnectionWindowSize"),
      placeholder: upstreamI18n("h2ConnectionWindowSizePlaceholder"),
      defaultValue: upstreamConfig.h2_connection_window_size,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "h2_ping_interval",
      section: sec.tls,
      label: upstreamI18n("h2PingInterval"),
      placeholder: upstreamI18n("h2PingIntervalPlaceholder"),
      defaultValue: upstreamConfig.h2_ping_interval,
      span: 6,
      category: ExFormItemCategory.TEXT,
    },
    // Request-header policy towards the upstream. Unset means pingora's
    // standards-oriented default; each switch is an escape hatch for a
    // backend that still depends on the old passthrough behaviour.
    {
      name: "h1_upgrade",
      section: sec.tls,
      label: upstreamI18n("h1Upgrade"),
      placeholder: "",
      defaultValue: upstreamConfig.h1_upgrade,
      span: 3,
      category: ExFormItemCategory.SELECT,
      options: [
        {
          label: upstreamI18n("h1UpgradeWebSocketOnly"),
          option: "websocket_only",
          value: "websocket_only",
        },
        {
          label: upstreamI18n("h1UpgradePreserve"),
          option: "preserve",
          value: "preserve",
        },
        {
          label: upstreamI18n("h1UpgradeDeny"),
          option: "deny",
          value: "deny",
        },
        {
          label: i18n("optionUnset"),
          option: "none",
          value: null,
        },
      ],
    },
    {
      name: "strip_hop_by_hop",
      section: sec.tls,
      label: upstreamI18n("stripHopByHop"),
      placeholder: "",
      defaultValue: upstreamConfig.strip_hop_by_hop,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(),
    },
    {
      name: "strip_connection_nominated",
      section: sec.tls,
      label: upstreamI18n("stripConnectionNominated"),
      placeholder: "",
      defaultValue: upstreamConfig.strip_connection_nominated,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(),
    },
    {
      name: "reject_malformed_connection_nominations",
      section: sec.tls,
      label: upstreamI18n("rejectMalformedConnectionNominations"),
      placeholder: "",
      defaultValue: upstreamConfig.reject_malformed_connection_nominations,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(),
    },
    {
      name: "host",
      section: sec.tls,
      label: upstreamI18n("host"),
      placeholder: upstreamI18n("hostPlaceholder"),
      tips: upstreamI18n("hostTips"),
      defaultValue: upstreamConfig.host,
      span: 6,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "sni",
      section: sec.tls,
      label: upstreamI18n("sni"),
      placeholder: upstreamI18n("sniPlaceholder"),
      tips: upstreamI18n("sniTips"),
      defaultValue: upstreamConfig.sni,
      span: 3,
      category: ExFormItemCategory.TEXT,
      presets: [{ label: "$host", value: "$host" }],
    },
    {
      name: "verify_cert",
      section: sec.tls,
      label: upstreamI18n("verifyCert"),
      placeholder: "",
      defaultValue: upstreamConfig.verify_cert,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(),
    },
    {
      name: "ca",
      section: sec.tls,
      label: upstreamI18n("ca"),
      placeholder: upstreamI18n("caPlaceholder"),
      defaultValue: upstreamConfig.ca,
      span: 6,
      category: ExFormItemCategory.TEXTAREA,
      rows: Math.min(
        20,
        Math.max(3, (upstreamConfig.ca || "").split("\n").length),
      ),
      nullAsEmpty: true,
      tips: basicInfo.features.includes("rustls")
        ? upstreamI18n("caRustlsTips")
        : undefined,
    },
    {
      name: "client_cert",
      section: sec.tls,
      label: upstreamI18n("clientCert"),
      placeholder: upstreamI18n("clientCertPlaceholder"),
      defaultValue: upstreamConfig.client_cert,
      span: 3,
      category: ExFormItemCategory.TEXTAREA,
      rows: Math.min(
        20,
        Math.max(3, (upstreamConfig.client_cert || "").split("\n").length),
      ),
      nullAsEmpty: true,
      tips: upstreamI18n("clientCertTips"),
    },
    {
      name: "client_key",
      section: sec.tls,
      label: upstreamI18n("clientKey"),
      placeholder: upstreamI18n("clientKeyPlaceholder"),
      defaultValue: upstreamConfig.client_key,
      span: 3,
      category: ExFormItemCategory.TEXTAREA,
      rows: Math.min(
        20,
        Math.max(3, (upstreamConfig.client_key || "").split("\n").length),
      ),
      nullAsEmpty: true,
    },
    {
      name: "ipv4_only",
      section: sec.tls,
      label: upstreamI18n("ipv4Only"),
      placeholder: "",
      defaultValue: upstreamConfig.ipv4_only,
      span: 6,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "enable_tracer",
      section: sec.resilience,
      label: upstreamI18n("enableTracer"),
      placeholder: "",
      defaultValue: upstreamConfig.enable_tracer,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "enable_backend_stats",
      section: sec.resilience,
      label: upstreamI18n("enableBackendStats"),
      placeholder: "",
      defaultValue: upstreamConfig.enable_backend_stats,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(),
    },
    {
      name: "backend_failure_status_code",
      section: sec.resilience,
      label: upstreamI18n("backendFailureStatusCode"),
      placeholder: upstreamI18n("backendFailureStatusCodePlaceholder"),
      defaultValue: upstreamConfig.backend_failure_status_code,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "backend_stats_interval",
      section: sec.resilience,
      label: upstreamI18n("backendStatsInterval"),
      placeholder: upstreamI18n("backendStatsIntervalPlaceholder"),
      defaultValue: upstreamConfig.backend_stats_interval,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "backend_slow_threshold",
      section: sec.resilience,
      label: upstreamI18n("backendSlowThreshold"),
      placeholder: upstreamI18n("backendSlowThresholdPlaceholder"),
      tips: upstreamI18n("backendSlowThresholdTips"),
      defaultValue: upstreamConfig.backend_slow_threshold,
      span: 6,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "circuit_break_max_consecutive_failures",
      section: sec.resilience,
      label: upstreamI18n("circuitBreakMaxConsecutiveFailures"),
      placeholder: upstreamI18n(
        "circuitBreakMaxConsecutiveFailuresPlaceholder",
      ),
      defaultValue: upstreamConfig.circuit_break_max_consecutive_failures,
      span: 3,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "circuit_break_max_failure_percent",
      section: sec.resilience,
      label: upstreamI18n("circuitBreakMaxFailurePercent"),
      placeholder: upstreamI18n("circuitBreakMaxFailurePercentPlaceholder"),
      defaultValue: upstreamConfig.circuit_break_max_failure_percent,
      span: 3,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "circuit_break_min_requests_threshold",
      section: sec.resilience,
      label: upstreamI18n("circuitBreakMinRequestsThreshold"),
      placeholder: upstreamI18n("circuitBreakMinRequestsThresholdPlaceholder"),
      defaultValue: upstreamConfig.circuit_break_min_requests_threshold,
      span: 3,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "circuit_break_half_open_consecutive_success_threshold",
      section: sec.resilience,
      label: upstreamI18n("circuitBreakHalfOpenConsecutiveSuccessThreshold"),
      placeholder: upstreamI18n(
        "circuitBreakHalfOpenConsecutiveSuccessThresholdPlaceholder",
      ),
      defaultValue:
        upstreamConfig.circuit_break_half_open_consecutive_success_threshold,
      span: 3,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "circuit_break_open_duration",
      section: sec.resilience,
      label: upstreamI18n("circuitBreakOpenDuration"),
      placeholder: upstreamI18n("circuitBreakOpenDurationPlaceholder"),
      defaultValue: upstreamConfig.circuit_break_open_duration,
      span: 6,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "tcp_fast_open",
      section: sec.tcp,
      label: upstreamI18n("tcpFastOpen"),
      placeholder: "",
      defaultValue: upstreamConfig.tcp_fast_open,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "tcp_user_timeout",
      section: sec.tcp,
      label: upstreamI18n("tcpUserTimeout"),
      placeholder: upstreamI18n("tcpUserTimeoutPlaceholder"),
      defaultValue: upstreamConfig.tcp_user_timeout,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "tcp_recv_buf",
      section: sec.tcp,
      label: upstreamI18n("tcpRecvBuf"),
      placeholder: upstreamI18n("tcpRecvBufPlaceholder"),
      defaultValue: upstreamConfig.tcp_recv_buf,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "tcp_idle",
      section: sec.tcp,
      label: upstreamI18n("tcpIdle"),
      placeholder: upstreamI18n("tcpIdlePlaceholder"),
      defaultValue: upstreamConfig.tcp_idle,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "tcp_interval",
      section: sec.tcp,
      label: upstreamI18n("tcpInterval"),
      placeholder: upstreamI18n("tcpIntervalPlaceholder"),
      defaultValue: upstreamConfig.tcp_interval,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "tcp_probe_count",
      section: sec.tcp,
      label: upstreamI18n("tcpProbeCount"),
      placeholder: upstreamI18n("tcpProbeCountPlaceholder"),
      defaultValue: upstreamConfig.tcp_probe_count,
      span: 3,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "send_proxy_protocol",
      section: sec.tcp,
      label: upstreamI18n("sendProxyProtocol"),
      placeholder: "",
      // "" is the Unset option: a missing key stays missing when saved
      defaultValue: upstreamConfig.send_proxy_protocol || "",
      span: 6,
      category: ExFormItemCategory.RADIOS,
      options: newStringOptions(["v1", "v2"], false, true),
      tips: upstreamI18n("sendProxyProtocolTips"),
    },
    {
      name: "remark",
      section: sec.backends,
      label: upstreamI18n("remark"),
      placeholder: "",
      defaultValue: upstreamConfig.remark,
      span: 6,
      category: ExFormItemCategory.TEXTAREA,
    },
  ];
  if (currentUpstream === newUpstream) {
    items.unshift({
      name: "name",
      section: sec.backends,
      label: upstreamI18n("name"),
      placeholder: upstreamI18n("namePlaceholder"),
      defaultValue: "",
      span: 6,
      category: ExFormItemCategory.TEXT,
    });
  }

  // Backends alone on the first screen — balancing / timeouts / TLS sit behind
  // More Settings so the create/edit form stays scannable.
  const defaultShow = sortIntoSections(
    items,
    [
      sec.backends,
      sec.balancing,
      sec.timeout,
      sec.tls,
      sec.resilience,
      sec.tcp,
    ],
    [sec.backends],
  );

  const schema = z.object({
    ...(currentUpstream === newUpstream
      ? {
          name: z
            .string()
            .trim()
            .min(1, {
              error: () =>
                i18n("nameRequired", { defaultValue: "Name is required" }),
            }),
        }
      : {}),
    addrs: z
      .array(z.string().trim().min(1), {
        error: () => upstreamI18n("addrsRequired"),
      })
      .min(1, {
        error: () => upstreamI18n("addrsRequired"),
      }),
    max_h2_streams: newZodNumber().optional(),
    backend_stats_interval: newZodDuration().optional(),
    circuit_break_max_consecutive_failures: newZodNumber().optional(),
    circuit_break_max_failure_percent: newZodNumber().optional(),
    circuit_break_min_requests_threshold: newZodNumber().optional(),
    circuit_break_half_open_consecutive_success_threshold:
      newZodNumber().optional(),
    circuit_break_open_duration: newZodDuration().optional(),
    tcp_probe_count: newZodNumber().optional(),
    update_frequency: newZodDuration().optional(),
    slow_start: newZodDuration().optional(),
    connection_timeout: newZodDuration().optional(),
    total_connection_timeout: newZodDuration().optional(),
    read_timeout: newZodDuration().optional(),
    idle_timeout: newZodDuration().optional(),
    write_timeout: newZodDuration().optional(),
    tcp_idle: newZodDuration().optional(),
    tcp_interval: newZodDuration().optional(),
    tcp_recv_buf: newZodBytes().optional(),
    h2_stream_window_size: newZodBytes().optional(),
    h2_connection_window_size: newZodBytes().optional(),
    h2_ping_interval: newZodDuration().optional(),
    backend_slow_threshold: newZodDuration().optional(),
  });

  const onRemove = async () => {
    return remove("upstream", currentUpstream).then(() => {
      backToList();
    });
  };

  const liveAddrs = (
    "addrs" in livePatch ? livePatch.addrs : upstreamConfig.addrs
  ) as string[] | undefined;
  const liveHost = (
    "host" in livePatch ? livePatch.host : upstreamConfig.host
  ) as string | undefined;
  const liveSni = ("sni" in livePatch ? livePatch.sni : upstreamConfig.sni) as
    string | undefined;
  const liveDiscovery = (
    "discovery" in livePatch ? livePatch.discovery : upstreamConfig.discovery
  ) as string | undefined;
  const showPort443SniWarning =
    hasPort443(liveAddrs) && !(liveSni || "").trim();
  const discoveryNeedsNoScheme =
    !liveDiscovery ||
    liveDiscovery === "static" ||
    liveDiscovery === "dns" ||
    liveDiscovery === "srv" ||
    liveDiscovery === "docker";
  const showSchemeInAddrWarning =
    discoveryNeedsNoScheme &&
    (liveAddrs || []).some((entry) => /^https?:\/\//i.test(entry.trim()));
  const showStaticHostnameHint = upstreamHasHostnameWithStaticDiscovery(
    liveAddrs,
    liveDiscovery,
  );
  const referencingEntities =
    currentUpstream !== newUpstream
      ? getUpstreamReferencingEntities(config, currentUpstream)
      : [];
  const deleteBlockers =
    currentUpstream !== newUpstream
      ? getDeleteBlockers(config, "upstream", currentUpstream)
      : [];

  return (
    <PageShell
      title={upstreamI18n("title")}
      description={upstreamI18n("description")}
      width="narrow"
      backTo={UPSTREAMS}
      backLabel={i18n("backToList")}
      badge={
        <EntityBadge
          name={currentUpstream}
          isNew={currentUpstream === newUpstream}
        />
      }
      actions={
        currentUpstream !== newUpstream ? (
          <History
            category="upstream"
            name={currentUpstream}
            onRestore={async (data) => {
              await update("upstream", currentUpstream, data);
            }}
          />
        ) : undefined
      }
    >
      {currentUpstream !== newUpstream && (
        <ConfigEntitySummary
          fields={[
            {
              label: upstreamI18n("addrs"),
              value: (upstreamConfig.addrs || [])
                .map((a) => a.split(" ")[0])
                .join(", "),
              mono: true,
            },
            {
              label: upstreamI18n("discovery"),
              value: upstreamConfig.discovery || "static",
            },
            {
              label: upstreamI18n("algo"),
              value: upstreamConfig.algo || undefined,
            },
            {
              label: upstreamI18n("sni"),
              value: upstreamConfig.sni || "—",
              mono: true,
            },
            {
              label: upstreamI18n("healthyStatus"),
              value: (() => {
                const live = statusMap[currentUpstream];
                const status =
                  basicInfo.upstream_healthy_status[currentUpstream];
                const healthy = live?.healthy ?? status?.healthy;
                const total = live?.total ?? status?.total;
                if (healthy !== undefined && total !== undefined) {
                  return `${healthy} / ${total}`;
                }
                if (!statusLoaded && !statusControlPanel) {
                  return (
                    <LoaderCircle className="inline size-3.5 animate-spin text-muted-foreground align-middle" />
                  );
                }
                return "—";
              })(),
            },
            ...(referencingEntities.length > 0
              ? [
                  {
                    label: upstreamI18n("referencedBy"),
                    value: (
                      <span className="inline-flex flex-wrap justify-end gap-1">
                        {referencingEntities.map((ref) => (
                          <Link
                            key={`${ref.category}:${ref.name}`}
                            to={ref.to}
                            className="machine rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-primary hover:underline"
                          >
                            {ref.category}:{ref.name}
                          </Link>
                        ))}
                      </span>
                    ),
                  },
                ]
              : []),
          ]}
        />
      )}
      {currentUpstream !== newUpstream &&
        !statusControlPanel &&
        !statusLoaded &&
        !statusMap[currentUpstream] && (
          <Card className="mb-4 overflow-hidden border-border">
            <CardHeader className="flex flex-row items-center justify-between gap-2 border-b bg-surface-subtle px-4 py-2.5 sm:px-5">
              <CardTitle className="region-label flex items-center gap-2">
                <Activity className="size-3.5 text-primary" />
                <span>{upstreamI18n("liveBackendsTitle")}</span>
              </CardTitle>
              <LoaderCircle className="size-3.5 animate-spin text-muted-foreground" />
            </CardHeader>
            <CardContent className="space-y-2.5 px-4 py-4 sm:px-5">
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
            </CardContent>
          </Card>
        )}
      {currentUpstream !== newUpstream &&
        !statusControlPanel &&
        statusMap[currentUpstream] &&
        (() => {
          const live = statusMap[currentUpstream];
          return (
            <Card className="mb-4 overflow-hidden border-border">
              <CardHeader className="flex flex-wrap flex-row items-center justify-between gap-2 border-b bg-surface-subtle px-4 py-2.5 sm:px-5">
                <CardTitle className="region-label flex items-center gap-2">
                  <Activity className="size-3.5 text-primary" />
                  <span>{upstreamI18n("liveBackendsTitle")}</span>
                </CardTitle>
                <div className="figure flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
                  <span>
                    {upstreamI18n("poolProcessing")}:{" "}
                    <span className="font-medium text-foreground">
                      {live.processing.toLocaleString()}
                    </span>
                  </span>
                  {live.connected != null && (
                    <span>
                      {upstreamI18n("poolConnected")}:{" "}
                      <span className="font-medium text-foreground">
                        {live.connected.toLocaleString()}
                      </span>
                    </span>
                  )}
                </div>
              </CardHeader>
              <CardContent className="p-0">
                {live.backends.length === 0 ? (
                  <p className="px-5 py-6 text-center text-sm text-muted-foreground">
                    {upstreamI18n("noBackendsResolved")}
                  </p>
                ) : (
                  <>
                    <div className="divide-y divide-border-subtle sm:hidden">
                      {live.backends.map((backend) => (
                        <div
                          key={backend.addr}
                          className="space-y-1.5 px-4 py-3"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span
                              className="machine min-w-0 flex-1 truncate font-medium"
                              title={backend.addr}
                            >
                              {backend.addr}
                            </span>
                            <Badge
                              variant={
                                backend.circuit_state === "open"
                                  ? "destructive"
                                  : backend.circuit_state === "half_open"
                                    ? "secondary"
                                    : "outline"
                              }
                              className={cn(
                                "shrink-0 text-[11px]",
                                backend.circuit_state === "half_open" &&
                                  "border-warn/40 bg-warn/15 text-warn",
                                backend.circuit_state === "closed" &&
                                  backend.healthy &&
                                  "border-ok/35 bg-ok/10 text-ok",
                              )}
                            >
                              {backend.healthy
                                ? upstreamI18n("backendHealthy")
                                : upstreamI18n("backendUnhealthy")}
                              {backend.circuit_state !== "closed" &&
                                ` · ${upstreamI18n(
                                  backend.circuit_state === "open"
                                    ? "circuitOpenShort"
                                    : "circuitHalfOpenShort",
                                )}`}
                            </Badge>
                          </div>
                          <div className="figure flex flex-wrap justify-between gap-2 text-xs text-muted-foreground">
                            <span>
                              {backend.rps < 10
                                ? backend.rps.toFixed(1)
                                : Math.round(backend.rps)}{" "}
                              req/s
                            </span>
                            <span>
                              {upstreamI18n("failureRate")}:{" "}
                              {backend.failure_rate_percent.toFixed(1)}%
                            </span>
                            <span>
                              {upstreamI18n("totalRequests")}:{" "}
                              {backend.total_requests.toLocaleString()}
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                    <div className="hidden overflow-x-auto sm:block">
                      <Table className="table-fixed">
                        <colgroup>
                          <col className="w-[34%]" />
                          <col className="w-[14%]" />
                          <col className="w-[16%]" />
                          <col className="w-[12%]" />
                          <col className="w-[12%]" />
                          <col className="w-[12%]" />
                        </colgroup>
                        <TableHeader>
                          <TableRow>
                            <TableHead className="pl-5">
                              {upstreamI18n("backendAddr")}
                            </TableHead>
                            <TableHead>
                              {upstreamI18n("healthyStatus")}
                            </TableHead>
                            <TableHead>
                              {upstreamI18n("circuitState")}
                            </TableHead>
                            <TableHead className="text-right">RPS</TableHead>
                            <TableHead className="text-right">
                              {upstreamI18n("failureRate")}
                            </TableHead>
                            <TableHead className="pr-5 text-right">
                              {upstreamI18n("totalRequests")}
                            </TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {live.backends.map((backend) => (
                            <TableRow key={backend.addr}>
                              <TableCell className="pl-5">
                                <span
                                  className="machine block truncate font-medium"
                                  title={backend.addr}
                                >
                                  {backend.addr}
                                </span>
                              </TableCell>
                              <TableCell>
                                <span className="inline-flex items-center gap-1.5 text-xs">
                                  <span
                                    className={cn(
                                      "size-1.5 shrink-0 rounded-full",
                                      backend.healthy ? "bg-ok" : "bg-down",
                                    )}
                                  />
                                  <span
                                    className={
                                      backend.healthy
                                        ? "text-foreground"
                                        : "font-medium text-down"
                                    }
                                  >
                                    {backend.healthy
                                      ? upstreamI18n("backendHealthy")
                                      : upstreamI18n("backendUnhealthy")}
                                  </span>
                                </span>
                              </TableCell>
                              <TableCell>
                                <Badge
                                  variant={
                                    backend.circuit_state === "open"
                                      ? "destructive"
                                      : backend.circuit_state === "half_open"
                                        ? "secondary"
                                        : "outline"
                                  }
                                  className={cn(
                                    "text-[11px]",
                                    backend.circuit_state === "half_open" &&
                                      "border-warn/40 bg-warn/15 text-warn",
                                    backend.circuit_state === "closed" &&
                                      "border-ok/35 bg-ok/10 text-ok",
                                  )}
                                >
                                  {upstreamI18n(
                                    backend.circuit_state === "open"
                                      ? "circuitOpen"
                                      : backend.circuit_state === "half_open"
                                        ? "circuitHalfOpen"
                                        : "circuitClosed",
                                  )}
                                </Badge>
                              </TableCell>
                              <TableCell className="figure text-right text-secondary-foreground">
                                {backend.rps < 10
                                  ? backend.rps.toFixed(1)
                                  : Math.round(backend.rps).toLocaleString()}
                              </TableCell>
                              <TableCell
                                className={cn(
                                  "figure text-right text-secondary-foreground",
                                  backend.failure_rate_percent > 0 &&
                                    "font-medium text-warn",
                                )}
                              >
                                {backend.failure_rate_percent.toFixed(1)}%
                              </TableCell>
                              <TableCell className="figure pr-5 text-right text-secondary-foreground">
                                {backend.total_requests.toLocaleString()}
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
          );
        })()}
      {showSchemeInAddrWarning && (
        <div
          role="alert"
          className="mb-4 flex items-start gap-2.5 rounded-lg border border-warn/35 bg-warn/[0.08] px-4 py-3 text-xs text-foreground"
        >
          <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" />
          <span>{upstreamI18n("schemeInAddrWarning")}</span>
        </div>
      )}
      {showStaticHostnameHint && (
        <div
          role="status"
          className="mb-4 flex items-start gap-2.5 rounded-lg border border-border bg-surface-subtle px-4 py-3 text-xs text-muted-foreground"
        >
          <Info className="mt-0.5 size-4 shrink-0 text-primary" />
          <span>{upstreamI18n("staticHostnameWarning")}</span>
        </div>
      )}
      {showPort443SniWarning && (
        <div
          role="alert"
          className="mb-4 flex flex-wrap items-center justify-between gap-2.5 rounded-lg border border-warn/35 bg-warn/[0.08] px-4 py-3 text-xs text-foreground"
        >
          <div className="flex min-w-0 flex-1 items-start gap-2.5">
            <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" />
            <span>{upstreamI18n("sniPort443Warning")}</span>
          </div>
          {!basicInfo.read_only && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-7 shrink-0 cursor-pointer border-warn/40 bg-card px-2.5 text-[11.5px] hover:bg-accent"
              onClick={() => {
                const derivedHost = deriveSniFromUpstream(liveAddrs, liveHost);
                exFormRef.current?.applyValues({ sni: derivedHost });
                toast.success(`${upstreamI18n("sni")}: ${derivedHost}`);
              }}
            >
              {i18n("upstreamQuickSetSni", {
                defaultValue: "Expand TLS & fill SNI",
              })}
            </Button>
          )}
        </div>
      )}
      <ExForm
        formRef={exFormRef}
        category="upstream"
        key={`${currentUpstream}-${version}`}
        items={items}
        schema={schema}
        defaultShow={defaultShow}
        deleteBlockers={deleteBlockers}
        onValueChange={(patch) => setLiveState({ scope: patchScope, patch })}
        onRemove={currentUpstream === newUpstream ? undefined : onRemove}
        onSave={async (value) => {
          const isCreate = currentUpstream === newUpstream;
          const name = isCreate
            ? String(value["name"] || "").trim()
            : currentUpstream;
          // The form only carries the fields it shows, and the server replaces
          // the whole entry with what it receives. Start from the loaded entry
          // so fields the form has no item for survive a save. Merged before
          // empty values are dropped, so a field cleared in the form is still
          // removed.
          const data: Record<string, unknown> = {
            ...(config.upstreams || {})[currentUpstream],
            ...value,
          };
          if (isCreate) {
            delete data.name;
          }
          omitEmptyArrayString(data);
          await update("upstream", name, data);
          handleSelectUpstream(name);
        }}
      />
    </PageShell>
  );
}
