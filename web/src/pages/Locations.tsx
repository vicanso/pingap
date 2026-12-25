import React from "react";
import { AlertTriangle, Play, Plus } from "lucide-react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { LoadingPage } from "@/components/loading";
import { useI18n } from "@/i18n";
import useConfigState, { getLocationWeight, Location } from "@/states/config";
import useBasicState, { getBuiltinProxyPlugins } from "@/states/basic";
import { ExForm, ExFormItem } from "@/components/ex-form";
import { sortIntoSections } from "@/components/ex-form-sections";
import { z } from "zod";
import {
  ExFormItemCategory,
  type ExFormOption,
  getPrimaryPluginStepLabel,
  newBooleanOptions,
  newStringOptions,
} from "@/constants";
import {
  formatError,
  newZodBytes,
  newZodDuration,
  omitEmptyArrayString,
} from "@/helpers/util";
import {
  getDeleteBlockers,
  getLocationMountedServers,
} from "@/helpers/config-relations";
import { useShallow } from "zustand/react/shallow";
import History from "@/pages/History";
import { EntityBadge } from "@/components/config-entity-badge";
import { PageShell } from "@/components/page-shell";
import { ConfigEntityList, EntityText } from "@/components/config-entity-list";
import { ConfigEntitySummary } from "@/components/config-entity-summary";
import { PluginPresetDialog } from "@/components/plugin-preset-dialog";
import { QuickSiteWizard } from "@/components/quick-site-wizard";
import { Button } from "@/components/ui/button";
import { DIAGNOSTICS, LOCATIONS, SERVERS, UPSTREAMS } from "@/routers";

function getLocationConfig(name: string, locations?: Record<string, Location>) {
  if (!locations) {
    return {} as Location;
  }
  return (locations[name] || {}) as Location;
}

function samplePathFromLocation(rawPath?: string): string {
  const trimmed = (rawPath || "").trim();
  if (!trimmed) {
    return "/";
  }
  if (trimmed.startsWith("=")) {
    return trimmed.slice(1).trim() || "/";
  }
  if (!trimmed.startsWith("~")) {
    return trimmed;
  }
  let expr = trimmed.replace(/^~\*?/, "").trim();
  expr = expr.replace(/^\(\?[a-zA-Z-]+\)/, "");
  expr = expr.replace(/^\^/, "").replace(/\$$/, "");
  expr = expr.replace(/\\([./_-])/g, "$1");
  expr = expr
    .replace(/\\d(?:\+|\*|\{\d+(?:,\d*)?\})?/g, "1")
    .replace(/\\w(?:\+|\*|\{\d+(?:,\d*)?\})?/g, "a");
  expr = expr.replace(
    /\[([^\]]+)\](?:[+*?]|\{\d+(?:,\d*)?\})?/g,
    (_match, cls: string) => {
      if (cls.includes("0-9")) {
        return "1";
      }
      if (cls.includes("a-z") || cls.includes("A-Z")) {
        return "a";
      }
      const first = cls.replace(/^\^/, "")[0];
      return first && first !== "\\" ? first : "a";
    },
  );
  expr = expr.replace(
    /\((?:\?:)?([^()]+)\)(?:[+*?]|\{\d+(?:,\d*)?\})?/g,
    (_match, inner: string) => {
      const firstAlt = inner.split("|")[0] || "";
      return firstAlt.replace(/[.*+?]/g, "");
    },
  );
  expr = expr
    .replace(/\.\*/g, "sample")
    .replace(/\.\+/g, "sample")
    .replace(/\{[\d,]+\}/g, "")
    .replace(/[*+?()^$|\\]/g, "");
  expr = (expr.split("|")[0] || "").trim();
  if (!expr) {
    return "/";
  }
  return expr.startsWith("/") ? expr : `/${expr}`;
}

export default function Locations() {
  const locationI18n = useI18n("location");
  const i18n = useI18n();
  const [searchParams, setSearchParams] = useSearchParams();

  const [
    config,
    initialized,
    update,
    batchUpdate,
    remove,
    getIncludeOptions,
    version,
  ] = useConfigState(
    useShallow((state) => [
      state.data,
      state.initialized,
      state.update,
      state.batchUpdate,
      state.remove,
      state.getIncludeOptions,
      state.version,
    ]),
  );

  const [basicInfo, basicInitialized] = useBasicState(
    useShallow((state) => [state.data, state.initialized]),
  );

  const sec = {
    match: locationI18n("sectionMatch"),
    upstream: locationI18n("sectionUpstream"),
    headers: locationI18n("sectionHeaders"),
    limit: locationI18n("sectionLimit"),
    plugins: locationI18n("sectionPlugins"),
    portal: locationI18n("sectionPortal"),
  };

  const newLocation = "*";
  const locations = Object.keys(config.locations || {});
  locations.sort();
  const serverNames = Object.keys(config.servers || {}).sort();
  const [attachServersChoice, setAttachServersChoice] = React.useState<
    string[] | null
  >(null);
  const [attachingServer, setAttachingServer] = React.useState<string | null>(
    null,
  );
  // No `name` in the url means the category overview, `*` means the create form.
  const currentLocation = searchParams.get("name") || "";

  if (!initialized || !basicInitialized) {
    return <LoadingPage />;
  }

  if (!currentLocation) {
    const values = config.locations || {};
    const hasHost = locations.some((name) => Boolean(values[name]?.host));
    const hasPlugins = locations.some(
      (name) => (values[name]?.plugins || []).length > 0,
    );
    return (
      <ConfigEntityList<Location>
        title={locationI18n("title")}
        summary={locationI18n("summary", { count: locations.length })}
        nameLabel={locationI18n("name")}
        addLabel={locationI18n("add")}
        emptyText={locationI18n("empty")}
        basePath={LOCATIONS}
        newValue={newLocation}
        names={locations}
        values={values}
        defaultSortKey="weight"
        defaultSortDir="desc"
        extraActions={
          <div className="flex flex-wrap items-center gap-2">
            <QuickSiteWizard variant="outline" size="default" />
            <PluginPresetDialog />
          </div>
        }
        columns={[
          ...(hasHost
            ? [
                {
                  key: "host",
                  label: locationI18n("host"),
                  render: (value: Location | undefined) => (
                    <EntityText value={value?.host} />
                  ),
                },
              ]
            : []),
          {
            key: "path",
            label: locationI18n("path"),
            render: (value) => <EntityText value={value?.path} />,
          },
          {
            key: "upstream",
            label: locationI18n("upstream"),
            render: (value) => <EntityText value={value?.upstream} />,
          },
          {
            key: "servers",
            label: locationI18n("servers"),
            render: (_value, name) => {
              const mounted = getLocationMountedServers(config, name);
              if (mounted.length === 0) {
                return (
                  <span className="inline-flex items-center rounded border border-warn/35 bg-warn/12 px-1.5 py-0.5 text-[11px] font-medium text-warn">
                    {locationI18n("unmountedBadge")}
                  </span>
                );
              }
              return <EntityText value={mounted.join(", ")} />;
            },
          },
          {
            key: "weight",
            label: locationI18n("weight"),
            className: "figure text-right",
            sortValue: (name) => {
              const loc = values[name];
              return loc ? getLocationWeight(loc) : 0;
            },
            render: (value) => (
              <EntityText
                value={value ? getLocationWeight(value) : undefined}
              />
            ),
          },
          ...(hasPlugins
            ? [
                {
                  key: "plugins",
                  label: locationI18n("plugins"),
                  render: (value: Location | undefined) => (
                    <EntityText value={(value?.plugins || []).join(", ")} />
                  ),
                },
              ]
            : []),
        ]}
      />
    );
  }

  const upstreams = Object.keys(config.upstreams || {});

  const handleSelectLocation = (name: string) => {
    const wasCreate = currentLocation === newLocation;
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

  const currentPlugins = config.plugins || {};
  const plugins: ExFormOption[] = Object.keys(currentPlugins)
    .sort()
    .map((name) => {
      const item = currentPlugins[name];
      const cat = (item.category as string) || "";
      const step =
        typeof item.step === "string" && item.step
          ? item.step
          : getPrimaryPluginStepLabel(cat);
      return {
        label: `${name} (${cat})`,
        option: name,
        value: name,
        badge: step,
      };
    });

  for (const builtin of getBuiltinProxyPlugins(basicInfo)) {
    if (currentPlugins[builtin.name]) {
      continue;
    }
    plugins.push({
      label: `${builtin.name} (${builtin.category})`,
      option: builtin.name,
      value: builtin.name,
      badge: builtin.step || getPrimaryPluginStepLabel(builtin.category),
    });
  }

  const locationConfig = getLocationConfig(currentLocation, config.locations);

  const items: ExFormItem[] = [
    {
      name: "host",
      section: sec.match,
      label: locationI18n("host"),
      placeholder: locationI18n("hostPlaceholder"),
      defaultValue: locationConfig.host,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "path",
      section: sec.match,
      label: locationI18n("path"),
      placeholder: locationI18n("pathPlaceholder"),
      defaultValue: locationConfig.path,
      span: 3,
      category: ExFormItemCategory.TEXT,
      presets: [
        { label: "/", value: "/" },
        { label: "/api/", value: "/api/" },
        { label: "= /health", value: "= /health" },
        { label: "~ ^/api/v[0-9]+/", value: "~ ^/api/v[0-9]+/" },
      ],
    },
    {
      name: "upstream",
      section: sec.upstream,
      label: locationI18n("upstream"),
      placeholder: locationI18n("upstreamPlaceholder"),
      defaultValue: locationConfig.upstream,
      span: 3,
      category: ExFormItemCategory.INPUT_SELECT,
      options: newStringOptions(upstreams, false, true),
    },
    {
      name: "fallback_upstream",
      section: sec.upstream,
      label: locationI18n("fallbackUpstream"),
      placeholder: locationI18n("fallbackUpstreamPlaceholder"),
      tips: locationI18n("fallbackUpstreamTips"),
      defaultValue: locationConfig.fallback_upstream || "",
      span: 3,
      category: ExFormItemCategory.INPUT_SELECT,
      options: newStringOptions(upstreams, false, true),
    },
    {
      name: "rewrite",
      section: sec.match,
      label: locationI18n("rewrite"),
      placeholder: locationI18n("rewritePlaceholder"),
      defaultValue: locationConfig.rewrite,
      span: 3,
      category: ExFormItemCategory.TEXT,
      presets: [{ label: "^/api/(.*) /$1", value: "^/api/(.*) /$1" }],
    },
    {
      name: "proxy_set_headers",
      section: sec.headers,
      label: locationI18n("proxySetHeaders"),
      placeholder: locationI18n("proxySetHeadersPlaceholder"),
      defaultValue: locationConfig.proxy_set_headers,
      span: 3,
      category: ExFormItemCategory.KV_LIST,
    },
    {
      name: "proxy_add_headers",
      section: sec.headers,
      label: locationI18n("proxyAddHeaders"),
      placeholder: locationI18n("proxyAddHeadersPlaceholder"),
      defaultValue: locationConfig.proxy_add_headers,
      span: 3,
      category: ExFormItemCategory.KV_LIST,
    },
    {
      name: "max_retries",
      section: sec.upstream,
      label: locationI18n("maxRetries"),
      placeholder: locationI18n("maxRetriesPlaceholder"),
      defaultValue: locationConfig.max_retries,
      span: 3,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "max_retry_window",
      section: sec.upstream,
      label: locationI18n("maxRetryWindow"),
      placeholder: locationI18n("maxRetryWindowPlaceholder"),
      defaultValue: locationConfig.max_retry_window,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "retry_status_codes",
      section: sec.upstream,
      label: locationI18n("retryStatusCodes"),
      placeholder: locationI18n("retryStatusCodesPlaceholder"),
      tips: locationI18n("retryStatusCodesTips"),
      defaultValue: locationConfig.retry_status_codes,
      span: 6,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "retry_non_idempotent",
      section: sec.upstream,
      label: locationI18n("retryNonIdempotent"),
      placeholder: "",
      tips: locationI18n("retryNonIdempotentTips"),
      defaultValue: locationConfig.retry_non_idempotent,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(),
    },
    {
      name: "fallback_on_status",
      section: sec.upstream,
      label: locationI18n("fallbackOnStatus"),
      placeholder: "",
      tips: locationI18n("fallbackOnStatusTips"),
      defaultValue: locationConfig.fallback_on_status,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(),
    },
    {
      name: "connection_timeout",
      section: sec.upstream,
      label: locationI18n("connectionTimeout"),
      placeholder: locationI18n("connectionTimeoutPlaceholder"),
      tips: locationI18n("timeoutTips"),
      defaultValue: locationConfig.connection_timeout,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "read_timeout",
      section: sec.upstream,
      label: locationI18n("readTimeout"),
      placeholder: locationI18n("readTimeoutPlaceholder"),
      tips: locationI18n("timeoutTips"),
      defaultValue: locationConfig.read_timeout,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "write_timeout",
      section: sec.upstream,
      label: locationI18n("writeTimeout"),
      placeholder: locationI18n("writeTimeoutPlaceholder"),
      tips: locationI18n("timeoutTips"),
      defaultValue: locationConfig.write_timeout,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "enable_reverse_proxy_headers",
      section: sec.upstream,
      label: locationI18n("enableReverseProxyHeaders"),
      placeholder: "",
      defaultValue: locationConfig.enable_reverse_proxy_headers,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "includes",
      section: sec.plugins,
      label: i18n("includes"),
      placeholder: i18n("includesPlaceholder"),
      defaultValue: locationConfig.includes,
      span: 3,
      category: ExFormItemCategory.MULTI_SELECT,
      options: newStringOptions(getIncludeOptions(), false),
    },
    {
      name: "grpc_web",
      section: sec.plugins,
      label: locationI18n("grpcWeb"),
      placeholder: "",
      defaultValue: locationConfig.grpc_web,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "weight",
      section: sec.match,
      label: locationI18n("weight"),
      placeholder: locationI18n("weightPlaceholder"),
      defaultValue: locationConfig.weight,
      span: 3,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "match_methods",
      section: sec.match,
      label: locationI18n("matchMethods"),
      placeholder: locationI18n("matchMethodsPlaceholder"),
      tips: locationI18n("matchMethodsTips"),
      defaultValue: locationConfig.match_methods,
      span: 3,
      category: ExFormItemCategory.TEXTS,
    },
    {
      name: "match_headers",
      section: sec.match,
      label: locationI18n("matchHeaders"),
      placeholder: locationI18n("matchHeadersPlaceholder"),
      tips: locationI18n("matchConditionTips"),
      defaultValue: locationConfig.match_headers,
      span: 3,
      category: ExFormItemCategory.TEXTS,
    },
    {
      name: "match_query",
      section: sec.match,
      label: locationI18n("matchQuery"),
      placeholder: locationI18n("matchQueryPlaceholder"),
      tips: locationI18n("matchConditionTips"),
      defaultValue: locationConfig.match_query,
      span: 3,
      category: ExFormItemCategory.TEXTS,
    },
    {
      name: "match_cookies",
      section: sec.match,
      label: locationI18n("matchCookies"),
      placeholder: locationI18n("matchCookiesPlaceholder"),
      tips: locationI18n("matchConditionTips"),
      defaultValue: locationConfig.match_cookies,
      span: 3,
      category: ExFormItemCategory.TEXTS,
    },
    {
      name: "client_max_body_size",
      section: sec.limit,
      label: locationI18n("clientMaxBodySize"),
      placeholder: locationI18n("clientMaxBodySizePlaceholder"),
      defaultValue: locationConfig.client_max_body_size,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "max_processing",
      section: sec.limit,
      label: locationI18n("maxProcessing"),
      placeholder: locationI18n("maxProcessingPlaceholder"),
      defaultValue: locationConfig.max_processing,
      span: 3,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "plugins",
      section: sec.plugins,
      label: locationI18n("plugins"),
      placeholder: locationI18n("pluginsPlaceholder"),
      defaultValue: locationConfig.plugins || [],
      span: 6,
      category: ExFormItemCategory.SORT_CHECKBOXS,
      options: plugins,
    },
    {
      name: "portal_show",
      section: sec.portal,
      label: locationI18n("portalShow"),
      placeholder: "",
      tips: locationI18n("portalShowTips"),
      defaultValue: locationConfig.portal_show,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "portal_name",
      section: sec.portal,
      label: locationI18n("portalName"),
      placeholder: locationI18n("portalNamePlaceholder"),
      defaultValue: locationConfig.portal_name,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "portal_icon",
      section: sec.portal,
      label: locationI18n("portalIcon"),
      placeholder: locationI18n("portalIconPlaceholder"),
      tips: locationI18n("portalIconTips"),
      defaultValue: locationConfig.portal_icon,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "portal_url",
      section: sec.portal,
      label: locationI18n("portalUrl"),
      placeholder: locationI18n("portalUrlPlaceholder"),
      tips: locationI18n("portalUrlTips"),
      defaultValue: locationConfig.portal_url,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "portal_description",
      section: sec.portal,
      label: locationI18n("portalDescription"),
      placeholder: locationI18n("portalDescriptionPlaceholder"),
      defaultValue: locationConfig.portal_description,
      span: 6,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "remark",
      section: sec.match,
      label: locationI18n("remark"),
      placeholder: "",
      defaultValue: locationConfig.remark,
      span: 6,
      category: ExFormItemCategory.TEXTAREA,
    },
  ];
  if (currentLocation === newLocation) {
    items.unshift({
      name: "name",
      section: sec.match,
      label: locationI18n("name"),
      placeholder: locationI18n("namePlaceholder"),
      defaultValue: "",
      span: 6,
      category: ExFormItemCategory.TEXT,
    });
  }

  // Matching + upstream are the routing essentials; headers / limits / plugins /
  // portal stay behind "More Settings".
  const defaultShow = sortIntoSections(
    items,
    [sec.match, sec.upstream, sec.headers, sec.limit, sec.plugins, sec.portal],
    [sec.match, sec.upstream],
  );

  const schema = z.object({
    ...(currentLocation === newLocation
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
    client_max_body_size: newZodBytes().optional(),
    max_retry_window: newZodDuration().optional(),
    retry_status_codes: z.string().optional(),
    connection_timeout: newZodDuration().optional(),
    read_timeout: newZodDuration().optional(),
    write_timeout: newZodDuration().optional(),
  });
  const onRemove = async () => {
    return remove("location", currentLocation).then(() => {
      backToList();
    });
  };

  const mountedServers =
    currentLocation !== newLocation
      ? getLocationMountedServers(config, currentLocation)
      : [];
  const attachServers =
    attachServersChoice ?? (serverNames.length === 1 ? [serverNames[0]] : []);
  const samplePath = samplePathFromLocation(locationConfig.path);
  const firstHost = (locationConfig.host || "").split(",")[0]?.trim() || "";
  const testRouteUrl = `${DIAGNOSTICS}?server=${encodeURIComponent(mountedServers[0] || serverNames[0] || "")}&path=${encodeURIComponent(samplePath)}&host=${encodeURIComponent(firstHost)}&autorun=1`;
  const deleteBlockers =
    currentLocation !== newLocation
      ? getDeleteBlockers(config, "location", currentLocation)
      : [];

  const handleAttachToServer = async (srvName: string) => {
    if (basicInfo.read_only || attachingServer) {
      return;
    }
    const srvConf = config.servers?.[srvName];
    if (!srvConf) {
      return;
    }
    setAttachingServer(srvName);
    try {
      await update("server", srvName, {
        ...srvConf,
        locations: Array.from(
          new Set([...(srvConf.locations || []), currentLocation]),
        ),
      });
      toast.success(i18n("saveSuccessTitle"));
    } catch (err) {
      toast.error(i18n("saveConfigFail"), {
        description: formatError(err),
      });
    } finally {
      setAttachingServer(null);
    }
  };

  return (
    <PageShell
      title={locationI18n("title")}
      description={locationI18n("description")}
      width="narrow"
      backTo={LOCATIONS}
      backLabel={i18n("backToList")}
      badge={
        <EntityBadge
          name={currentLocation}
          isNew={currentLocation === newLocation}
        />
      }
      actions={
        currentLocation !== newLocation ? (
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" size="sm" asChild>
              <Link to={testRouteUrl}>
                <Play className="size-3.5" />
                {locationI18n("testRoute")}
              </Link>
            </Button>
            {!basicInfo.read_only && (
              <PluginPresetDialog
                defaultLocations={[currentLocation]}
                variant="outline"
                size="sm"
              />
            )}
            <History
              category="location"
              name={currentLocation}
              onRestore={async (data) => {
                await update("location", currentLocation, data);
              }}
            />
          </div>
        ) : undefined
      }
    >
      {currentLocation !== newLocation && (
        <ConfigEntitySummary
          fields={[
            {
              label: locationI18n("servers"),
              value:
                mountedServers.length > 0 ? (
                  <span className="inline-flex flex-wrap justify-end gap-1">
                    {mountedServers.map((srv) => (
                      <Link
                        key={srv}
                        to={`${SERVERS}?name=${encodeURIComponent(srv)}`}
                        className="machine rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-primary hover:underline"
                      >
                        {srv}
                      </Link>
                    ))}
                  </span>
                ) : (
                  <span className="inline-flex items-center rounded border border-warn/35 bg-warn/12 px-1.5 py-0.5 text-[11px] font-medium text-warn">
                    {locationI18n("unmountedBadge")}
                  </span>
                ),
            },
            {
              label: locationI18n("upstream"),
              value: locationConfig.upstream ? (
                <Link
                  to={`${UPSTREAMS}?name=${encodeURIComponent(locationConfig.upstream)}`}
                  className="machine text-primary hover:underline"
                >
                  {locationConfig.upstream}
                </Link>
              ) : undefined,
            },
            {
              label: locationI18n("host"),
              value: locationConfig.host || undefined,
              mono: true,
            },
            {
              label: locationI18n("path"),
              value: locationConfig.path || "/",
              mono: true,
            },
            {
              label: locationI18n("rewrite"),
              value: locationConfig.rewrite || undefined,
              mono: true,
            },
          ]}
        />
      )}
      {currentLocation !== newLocation &&
        mountedServers.length === 0 &&
        serverNames.length > 0 && (
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2.5 rounded-lg border border-warn/35 bg-warn/[0.08] px-3.5 py-2.5 text-xs text-foreground">
            <div className="flex min-w-0 items-start gap-2">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
              <span>{locationI18n("unmountedWarning")}</span>
            </div>
            {!basicInfo.read_only && (
              <div className="flex flex-wrap items-center gap-1.5">
                {serverNames.map((srvName) => (
                  <Button
                    key={srvName}
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={attachingServer !== null}
                    className="h-7 cursor-pointer border-warn/40 bg-card px-2 text-[11.5px] hover:bg-accent"
                    onClick={() => handleAttachToServer(srvName)}
                  >
                    <Plus className="size-3" />
                    {locationI18n("attachServer", { server: srvName })}
                  </Button>
                ))}
              </div>
            )}
          </div>
        )}
      {currentLocation === newLocation &&
        !basicInfo.read_only &&
        serverNames.length > 0 && (
          <div className="mb-4 rounded-lg border border-border bg-card px-4 py-3 sm:px-5">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <span className="text-xs font-medium text-foreground">
                {locationI18n("mountOnSaveTitle")}
              </span>
              <span className="text-[11.5px] text-muted-foreground">
                {locationI18n("mountOnSaveHint")}
              </span>
            </div>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {serverNames.map((srvName) => {
                const selected = attachServers.includes(srvName);
                return (
                  <button
                    key={srvName}
                    type="button"
                    onClick={() =>
                      setAttachServersChoice(
                        selected
                          ? attachServers.filter((s) => s !== srvName)
                          : [...attachServers, srvName],
                      )
                    }
                    className={
                      selected
                        ? "machine cursor-pointer rounded-md border border-primary/50 bg-primary/10 px-2.5 py-1 text-xs font-medium text-primary transition-[background-color,border-color,transform] duration-150 ease-out active:scale-[0.98]"
                        : "machine cursor-pointer rounded-md border border-border bg-surface-subtle px-2.5 py-1 text-xs text-muted-foreground transition-[background-color,border-color,transform] duration-150 ease-out hover:border-foreground/25 hover:text-foreground active:scale-[0.98]"
                    }
                  >
                    {selected ? `✓ ${srvName}` : `+ ${srvName}`}
                  </button>
                );
              })}
            </div>
          </div>
        )}
      <ExForm
        category="location"
        key={`${currentLocation}-${version}`}
        items={items}
        schema={schema}
        defaultShow={defaultShow}
        deleteBlockers={deleteBlockers}
        onRemove={currentLocation === newLocation ? undefined : onRemove}
        onSave={async (value) => {
          const isCreate = currentLocation === newLocation;
          const name = isCreate
            ? String(value["name"] || "").trim()
            : currentLocation;
          // The form only carries the fields it shows, and the server replaces
          // the whole entry with what it receives. Start from the loaded entry
          // so fields the form has no item for survive a save. Merged before
          // empty values are dropped, so a field cleared in the form is still
          // removed.
          const data: Record<string, unknown> = {
            ...(config.locations || {})[currentLocation],
            ...value,
          };
          if (isCreate) {
            delete data.name;
          }
          omitEmptyArrayString(data);
          if (isCreate && attachServers.length > 0) {
            const upserts = [
              {
                category: "location",
                name,
                config: data,
              },
              ...attachServers.flatMap((srvName) => {
                const srvConf =
                  useConfigState.getState().data.servers?.[srvName];
                if (!srvConf) {
                  return [];
                }
                return [
                  {
                    category: "server",
                    name: srvName,
                    config: {
                      ...srvConf,
                      locations: Array.from(
                        new Set([...(srvConf.locations || []), name]),
                      ),
                    },
                  },
                ];
              }),
            ];
            await batchUpdate({
              upserts,
              remark: `create location ${name}`,
            });
            setAttachServersChoice(null);
          } else {
            await update("location", name, data);
          }
          handleSelectLocation(name);
        }}
      />
    </PageShell>
  );
}
