import React from "react";
import { AlertTriangle } from "lucide-react";
import { LoadingPage } from "@/components/loading";
import useBasicState from "@/states/basic";
import useConfigState, {
  compareLocationsByPriority,
  Server,
} from "@/states/config";
import { ExForm, type ExFormHandle, ExFormItem } from "@/components/ex-form";
import { Button } from "@/components/ui/button";
import { sortIntoSections } from "@/components/ex-form-sections";
import { z } from "zod";
import { useI18n } from "@/i18n";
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
  findServerReferences,
  serverHasPort443WithoutTls,
} from "@/helpers/config-relations";
import { Link, useSearchParams } from "react-router-dom";
import { useShallow } from "zustand/react/shallow";
import History from "@/pages/History";
import { EntityBadge } from "@/components/config-entity-badge";
import { PageShell } from "@/components/page-shell";
import { ConfigEntityList, EntityText } from "@/components/config-entity-list";
import { ConfigEntitySummary } from "@/components/config-entity-summary";
import { QuickSiteWizard } from "@/components/quick-site-wizard";
import { LOCATIONS, SERVERS } from "@/routers";

function getServerConfig(name: string, servers?: Record<string, Server>) {
  if (!servers) {
    return {} as Server;
  }
  return (servers[name] || {}) as Server;
}

export default function Servers() {
  const serverI18n = useI18n("server");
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
  // rustls fixes TLS 1.2/1.3 + default suites; cipher/version fields are
  // rejected at config validation, so the form shows them read-only.
  const rustlsBackend = basicInfo.features.includes("rustls");

  const sec = {
    basic: serverI18n("sectionBasic"),
    logging: serverI18n("sectionLogging"),
    tls: serverI18n("sectionTls"),
    connection: serverI18n("sectionConnection"),
    tcp: serverI18n("sectionTcp"),
  };

  const newServer = "*";
  const servers = Object.keys(config.servers || {});
  servers.sort();

  // No `name` in the url means the category overview, `*` means the create form.
  const currentServer = searchParams.get("name") || "";
  const exFormRef = React.useRef<ExFormHandle | null>(null);
  const patchScope = `${currentServer}-${version}`;
  const [liveState, setLiveState] = React.useState<{
    scope: string;
    patch: Record<string, unknown>;
  }>({ scope: patchScope, patch: {} });

  if (!initialized || !basicInitialized) {
    return <LoadingPage />;
  }

  if (!currentServer) {
    const values = config.servers || {};
    const hasThreads = servers.some((name) => values[name]?.threads != null);
    return (
      <ConfigEntityList<Server>
        title={serverI18n("title")}
        summary={serverI18n("summary", { count: servers.length })}
        nameLabel={serverI18n("name")}
        addLabel={serverI18n("add")}
        emptyText={serverI18n("empty")}
        basePath={SERVERS}
        newValue={newServer}
        names={servers}
        values={values}
        extraActions={<QuickSiteWizard variant="outline" size="default" />}
        columns={[
          {
            key: "addr",
            label: serverI18n("addr"),
            render: (value) => <EntityText value={value?.addr} />,
          },
          {
            key: "locations",
            label: serverI18n("locations"),
            render: (value) => (
              <EntityText value={(value?.locations || []).join(", ")} />
            ),
          },
          ...(hasThreads
            ? [
                {
                  key: "threads",
                  label: serverI18n("threads"),
                  className: "figure text-right",
                  render: (value: Server | undefined) => (
                    <EntityText value={value?.threads} />
                  ),
                },
              ]
            : []),
        ]}
      />
    );
  }

  const locationsMap = config.locations || {};
  const locations = Object.keys(locationsMap);
  locations.sort((a, b) =>
    compareLocationsByPriority(locationsMap[a], locationsMap[b]),
  );

  const handleSelectServer = (name: string) => {
    const wasCreate = currentServer === newServer;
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

  const serverConfig = getServerConfig(currentServer, config.servers);
  const items: ExFormItem[] = [
    {
      name: "addr",
      section: sec.basic,
      label: serverI18n("addr"),
      placeholder: serverI18n("addrPlaceholder"),
      tips: serverI18n("addrTips"),
      defaultValue: serverConfig.addr,
      span: 3,
      restartRequired: true,
      category: ExFormItemCategory.TEXT,
      presets: [
        { label: "0.0.0.0:80", value: "0.0.0.0:80" },
        { label: "0.0.0.0:443", value: "0.0.0.0:443" },
        { label: "127.0.0.1:8080", value: "127.0.0.1:8080" },
      ],
    },
    {
      name: "locations",
      section: sec.basic,
      label: serverI18n("locations"),
      placeholder: serverI18n("locationsPlaceholder"),
      tips: serverI18n("locationsTips"),
      span: 3,
      defaultValue: serverConfig.locations,
      category: ExFormItemCategory.MULTI_SELECT,
      options: newStringOptions(locations, false),
    },
    {
      name: "threads",
      section: sec.basic,
      label: serverI18n("threads"),
      placeholder: serverI18n("threadsPlaceholder"),
      tips: serverI18n("threadsTips"),
      defaultValue: serverConfig.threads,
      span: 3,
      restartRequired: true,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "global_certificates",
      section: sec.tls,
      label: serverI18n("globalCertificates"),
      placeholder: "",
      defaultValue: serverConfig.global_certificates,
      span: 2,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "strict_sni",
      section: sec.tls,
      label: serverI18n("strictSni"),
      placeholder: "",
      tips: serverI18n("strictSniTips"),
      defaultValue: serverConfig.strict_sni,
      span: 2,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "ja4",
      section: sec.tls,
      label: serverI18n("ja4"),
      placeholder: "",
      tips: serverI18n("ja4Tips"),
      defaultValue: serverConfig.ja4,
      span: 2,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "access_log",
      section: sec.logging,
      label: serverI18n("accessLog"),
      placeholder: serverI18n("accessLogPlaceholder"),
      tips: serverI18n("accessLogTips"),
      defaultValue: serverConfig.access_log,
      span: 6,
      category: ExFormItemCategory.TEXT,
      presets: [
        { label: "combined", value: "combined" },
        { label: "json", value: "json" },
        { label: "short", value: "short" },
        { label: "tiny", value: "tiny" },
      ],
    },
    {
      name: "enabled_h2",
      section: sec.connection,
      label: serverI18n("enabledH2"),
      placeholder: "",
      tips: serverI18n("enabledH2Tips"),
      defaultValue: serverConfig.enabled_h2,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    // Downstream HTTP/2 SETTINGS. Empty keeps pingora's bounded defaults
    // (100 streams, 64 KiB header list).
    {
      name: "h2_max_concurrent_streams",
      section: sec.connection,
      label: serverI18n("h2MaxConcurrentStreams"),
      placeholder: serverI18n("h2MaxConcurrentStreamsPlaceholder"),
      defaultValue: serverConfig.h2_max_concurrent_streams,
      span: 3,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "h2_max_header_list_size",
      section: sec.connection,
      label: serverI18n("h2MaxHeaderListSize"),
      placeholder: serverI18n("h2MaxHeaderListSizePlaceholder"),
      defaultValue: serverConfig.h2_max_header_list_size,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "h2_idle_timeout",
      section: sec.connection,
      label: serverI18n("h2IdleTimeout"),
      placeholder: serverI18n("h2IdleTimeoutPlaceholder"),
      defaultValue: serverConfig.h2_idle_timeout,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "h1_pipelining",
      section: sec.connection,
      label: serverI18n("h1Pipelining"),
      placeholder: "",
      tips: serverI18n("h1PipeliningTips"),
      defaultValue: serverConfig.h1_pipelining,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "keepalive_request_limit",
      section: sec.connection,
      label: serverI18n("keepaliveRequestLimit"),
      placeholder: serverI18n("keepaliveRequestLimitPlaceholder"),
      tips: serverI18n("keepaliveRequestLimitTips"),
      defaultValue: serverConfig.keepalive_request_limit,
      span: 3,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "h2_initial_window_size",
      section: sec.connection,
      label: serverI18n("h2InitialWindowSize"),
      placeholder: serverI18n("h2InitialWindowSizePlaceholder"),
      defaultValue: serverConfig.h2_initial_window_size,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "h2_initial_connection_window_size",
      section: sec.connection,
      label: serverI18n("h2InitialConnectionWindowSize"),
      placeholder: serverI18n("h2InitialConnectionWindowSizePlaceholder"),
      defaultValue: serverConfig.h2_initial_connection_window_size,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "enable_server_timing",
      section: sec.logging,
      label: serverI18n("enabledServerTiming"),
      placeholder: "",
      defaultValue: serverConfig.enable_server_timing,
      span: 6,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "downstream_read_timeout",
      section: sec.connection,
      label: serverI18n("downstreamReadTimeout"),
      placeholder: serverI18n("downstreamReadTimeoutPlaceholder"),
      defaultValue: serverConfig.downstream_read_timeout,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "downstream_write_timeout",
      section: sec.connection,
      label: serverI18n("downstreamWriteTimeout"),
      placeholder: serverI18n("downstreamWriteTimeoutPlaceholder"),
      defaultValue: serverConfig.downstream_write_timeout,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "min_send_rate",
      section: sec.connection,
      label: serverI18n("minSendRate"),
      placeholder: serverI18n("minSendRatePlaceholder"),
      tips: serverI18n("minSendRateTips"),
      defaultValue: serverConfig.min_send_rate,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "total_drain_timeout",
      section: sec.connection,
      label: serverI18n("totalDrainTimeout"),
      placeholder: serverI18n("totalDrainTimeoutPlaceholder"),
      tips: serverI18n("totalDrainTimeoutTips"),
      defaultValue: serverConfig.total_drain_timeout,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "allow_ips",
      section: sec.connection,
      label: serverI18n("allowIps"),
      placeholder: serverI18n("allowIpsPlaceholder"),
      tips: serverI18n("ipAclTips"),
      defaultValue: serverConfig.allow_ips,
      span: 3,
      category: ExFormItemCategory.TEXTS,
    },
    {
      name: "deny_ips",
      section: sec.connection,
      label: serverI18n("denyIps"),
      placeholder: serverI18n("denyIpsPlaceholder"),
      tips: serverI18n("ipAclTips"),
      defaultValue: serverConfig.deny_ips,
      span: 3,
      category: ExFormItemCategory.TEXTS,
    },
    {
      name: "reuse_port",
      section: sec.connection,
      label: serverI18n("reusePort"),
      placeholder: "",
      defaultValue: serverConfig.reuse_port,
      span: 3,
      restartRequired: true,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "proxy_protocol",
      section: sec.connection,
      label: serverI18n("proxyProtocol"),
      placeholder: "",
      tips: serverI18n("proxyProtocolTips"),
      defaultValue: serverConfig.proxy_protocol,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "modules",
      section: sec.basic,
      label: serverI18n("modules"),
      placeholder: serverI18n("modulesPlaceholder"),
      defaultValue: serverConfig.modules,
      span: 3,
      category: ExFormItemCategory.MULTI_SELECT,
      options: newStringOptions(["grpc-web"], false),
    },
    {
      name: "includes",
      section: sec.basic,
      label: i18n("includes"),
      placeholder: i18n("includesPlaceholder"),
      defaultValue: serverConfig.includes,
      span: 6,
      category: ExFormItemCategory.MULTI_SELECT,
      options: newStringOptions(getIncludeOptions(), false),
    },
    {
      name: "tls_cipher_list",
      section: sec.tls,
      label: serverI18n("tlsCipherList"),
      placeholder: serverI18n("tlsCipherListPlaceholder"),
      defaultValue: serverConfig.tls_cipher_list,
      span: 3,
      category: ExFormItemCategory.TEXT,
      readOnly: rustlsBackend && !serverConfig.tls_cipher_list,
      tips: rustlsBackend ? serverI18n("tlsSettingsRustlsTips") : undefined,
    },
    {
      name: "tls_ciphersuites",
      section: sec.tls,
      label: serverI18n("tlsCiphersuites"),
      placeholder: serverI18n("tlsCiphersuitesPlaceholder"),
      defaultValue: serverConfig.tls_ciphersuites,
      span: 3,
      category: ExFormItemCategory.TEXT,
      readOnly: rustlsBackend && !serverConfig.tls_ciphersuites,
      tips: rustlsBackend ? serverI18n("tlsSettingsRustlsTips") : undefined,
    },
    {
      name: "tls_min_version",
      section: sec.tls,
      label: serverI18n("tlsMinVersion"),
      placeholder: "",
      defaultValue: serverConfig.tls_min_version || "",
      span: 3,
      category: ExFormItemCategory.SELECT,
      options: newStringOptions(["tlsv1.1", "tlsv1.2", "tlsv1.3"], false, true),
      readOnly: rustlsBackend && !serverConfig.tls_min_version,
      tips: rustlsBackend ? serverI18n("tlsSettingsRustlsTips") : undefined,
    },
    {
      name: "tls_max_version",
      section: sec.tls,
      label: serverI18n("tlsMaxVersion"),
      placeholder: "",
      defaultValue: serverConfig.tls_max_version || "",
      span: 3,
      category: ExFormItemCategory.SELECT,
      options: newStringOptions(["tlsv1.1", "tlsv1.2", "tlsv1.3"], false, true),
      readOnly: rustlsBackend && !serverConfig.tls_max_version,
      tips: rustlsBackend ? serverI18n("tlsSettingsRustlsTips") : undefined,
    },
    {
      name: "tls_client_ca",
      section: sec.tls,
      label: serverI18n("tlsClientCa"),
      placeholder: serverI18n("tlsClientCaPlaceholder"),
      defaultValue: serverConfig.tls_client_ca,
      span: 4,
      category: ExFormItemCategory.TEXTAREA,
      rows: Math.min(
        20,
        Math.max(3, (serverConfig.tls_client_ca || "").split("\n").length),
      ),
      nullAsEmpty: true,
      tips: serverI18n("tlsClientCaTips"),
    },
    {
      name: "tls_client_auth",
      section: sec.tls,
      label: serverI18n("tlsClientAuth"),
      placeholder: "",
      defaultValue: serverConfig.tls_client_auth || "",
      span: 2,
      category: ExFormItemCategory.RADIOS,
      options: newStringOptions(["require", "optional"], false, true),
      tips: serverI18n("tlsClientAuthTips"),
    },
    {
      name: "tls_client_crl",
      section: sec.tls,
      label: serverI18n("tlsClientCrl"),
      placeholder: serverI18n("tlsClientCrlPlaceholder"),
      defaultValue: serverConfig.tls_client_crl,
      span: 6,
      category: ExFormItemCategory.TEXTAREA,
      rows: Math.min(
        20,
        Math.max(3, (serverConfig.tls_client_crl || "").split("\n").length),
      ),
      nullAsEmpty: true,
      tips: serverI18n("tlsClientCrlTips"),
    },
    {
      name: "tcp_fastopen",
      section: sec.tcp,
      label: serverI18n("tcpFastOpen"),
      placeholder: serverI18n("tcpFastOpenPlaceholder"),
      defaultValue: serverConfig.tcp_fastopen,
      span: 3,
      restartRequired: true,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "tcp_user_timeout",
      section: sec.tcp,
      label: serverI18n("tcpUserTimeout"),
      placeholder: serverI18n("tcpUserTimeoutPlaceholder"),
      defaultValue: serverConfig.tcp_user_timeout,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "tcp_idle",
      section: sec.tcp,
      label: serverI18n("tcpIdle"),
      placeholder: serverI18n("tcpIdlePlaceholder"),
      defaultValue: serverConfig.tcp_idle,
      span: 2,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "tcp_interval",
      section: sec.tcp,
      label: serverI18n("tcpInterval"),
      placeholder: serverI18n("tcpIntervalPlaceholder"),
      defaultValue: serverConfig.tcp_interval,
      span: 2,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "tcp_probe_count",
      section: sec.tcp,
      label: serverI18n("tcpProbeCount"),
      placeholder: serverI18n("tcpProbeCountPlaceholder"),
      defaultValue: serverConfig.tcp_probe_count,
      span: 2,
      category: ExFormItemCategory.NUMBER,
    },
  ];

  if (basicInfo.features.includes("tracing")) {
    items.push(
      {
        name: "prometheus_metrics",
        section: sec.logging,
        label: serverI18n("prometheusMetrics"),
        placeholder: serverI18n("prometheusMetricsPlaceholder"),
        defaultValue: serverConfig.prometheus_metrics,
        span: 6,
        category: ExFormItemCategory.TEXT,
      },
      {
        name: "otlp_exporter",
        section: sec.logging,
        label: serverI18n("otlpExporter"),
        placeholder: serverI18n("otlpExporterPlaceholder"),
        defaultValue: serverConfig.otlp_exporter,
        span: 6,
        category: ExFormItemCategory.TEXT,
      },
    );
  }
  items.push({
    name: "remark",
    section: sec.basic,
    label: serverI18n("remark"),
    placeholder: "",
    defaultValue: serverConfig.remark,
    span: 6,
    category: ExFormItemCategory.TEXTAREA,
  });
  if (currentServer === newServer) {
    items.unshift({
      name: "name",
      section: sec.basic,
      label: serverI18n("name"),
      placeholder: serverI18n("namePlaceholder"),
      defaultValue: "",
      span: 6,
      category: ExFormItemCategory.TEXT,
    });
  }

  const defaultShow = sortIntoSections(
    items,
    [sec.basic, sec.logging, sec.tls, sec.connection, sec.tcp],
    [sec.basic, sec.logging],
  );

  const schema = z.object({
    ...(currentServer === newServer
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
    addr: z
      .string({ error: () => i18n("validation.required") })
      .trim()
      .min(1, { error: () => i18n("validation.required") }),
    threads: newZodNumber().optional(),
    h2_max_concurrent_streams: newZodNumber().optional(),
    keepalive_request_limit: newZodNumber().optional(),
    tcp_fastopen: newZodNumber().optional(),
    tcp_probe_count: newZodNumber().optional(),
    downstream_read_timeout: newZodDuration().optional(),
    downstream_write_timeout: newZodDuration().optional(),
    tcp_user_timeout: newZodDuration().optional(),
    tcp_idle: newZodDuration().optional(),
    tcp_interval: newZodDuration().optional(),
    h2_idle_timeout: newZodDuration().optional(),
    min_send_rate: newZodBytes().optional(),
    total_drain_timeout: newZodDuration().optional(),
    h2_max_header_list_size: newZodBytes().optional(),
    h2_initial_window_size: newZodBytes().optional(),
    h2_initial_connection_window_size: newZodBytes().optional(),
  });

  const deleteBlockers =
    currentServer !== newServer
      ? findServerReferences(config, currentServer)
      : [];

  const onRemove = async () => {
    return remove("server", currentServer).then(() => {
      backToList();
    });
  };

  const livePatch = liveState.scope === patchScope ? liveState.patch : {};
  const liveAddr = (
    "addr" in livePatch ? livePatch.addr : serverConfig.addr
  ) as string | undefined;
  const liveGlobalCerts = (
    "global_certificates" in livePatch
      ? livePatch.global_certificates
      : serverConfig.global_certificates
  ) as boolean | null | undefined;
  const showPort443NoTls = serverHasPort443WithoutTls(
    liveAddr,
    liveGlobalCerts,
    serverConfig.tls_cert,
  );

  return (
    <PageShell
      title={serverI18n("title")}
      description={serverI18n("description")}
      width="narrow"
      backTo={SERVERS}
      backLabel={i18n("backToList")}
      badge={
        <EntityBadge name={currentServer} isNew={currentServer === newServer} />
      }
      actions={
        currentServer !== newServer ? (
          <History
            category="server"
            name={currentServer}
            onRestore={async (data) => {
              await update("server", currentServer, data);
            }}
          />
        ) : undefined
      }
    >
      {currentServer !== newServer && (
        <ConfigEntitySummary
          fields={[
            { label: serverI18n("addr"), value: serverConfig.addr, mono: true },
            {
              label: serverI18n("locations"),
              value:
                (serverConfig.locations || []).length > 0 ? (
                  <span className="inline-flex flex-wrap justify-end gap-1">
                    {(serverConfig.locations || []).map((loc) => (
                      <Link
                        key={loc}
                        to={`${LOCATIONS}?name=${encodeURIComponent(loc)}`}
                        className="machine rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-primary hover:underline"
                      >
                        {loc}
                      </Link>
                    ))}
                  </span>
                ) : undefined,
            },
            {
              label: serverI18n("threads"),
              value:
                serverConfig.threads === 0
                  ? "auto"
                  : serverConfig.threads != null
                    ? serverConfig.threads
                    : undefined,
            },
            {
              label: serverI18n("tlsCert"),
              value: serverConfig.tls_cert || undefined,
              mono: true,
            },
          ]}
        />
      )}
      {showPort443NoTls && (
        <div
          role="status"
          className="mb-4 flex flex-wrap items-center justify-between gap-2.5 rounded-lg border border-warn/35 bg-warn/[0.08] px-3.5 py-2.5 text-xs text-foreground"
        >
          <div className="flex min-w-0 flex-1 items-start gap-2.5">
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
            <span>{serverI18n("tls443Warning")}</span>
          </div>
          {!basicInfo.read_only && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 shrink-0 cursor-pointer border-warn/40 bg-card/80 text-xs hover:bg-card"
              onClick={() => {
                exFormRef.current?.applyValues({ global_certificates: true });
              }}
            >
              {serverI18n("enableGlobalCertificates")}
            </Button>
          )}
        </div>
      )}
      <ExForm
        formRef={exFormRef}
        category="server"
        key={`${currentServer}-${version}`}
        items={items}
        schema={schema}
        defaultShow={defaultShow}
        deleteBlockers={deleteBlockers}
        onValueChange={(patch) => {
          setLiveState({ scope: patchScope, patch });
        }}
        onRemove={currentServer === newServer ? undefined : onRemove}
        onSave={async (value) => {
          const isCreate = currentServer === newServer;
          const name = isCreate
            ? String(value["name"] || "").trim()
            : currentServer;
          // The form only carries the fields it shows, and the server replaces
          // the whole entry with what it receives. Start from the loaded entry
          // so fields the form has no item for survive a save. Merged before
          // empty values are dropped, so a field cleared in the form is still
          // removed.
          const data: Record<string, unknown> = {
            ...(config.servers || {})[currentServer],
            ...value,
          };
          if (isCreate) {
            delete data.name;
          }
          omitEmptyArrayString(data);
          await update("server", name, data);
          handleSelectServer(name);
        }}
      />
    </PageShell>
  );
}
