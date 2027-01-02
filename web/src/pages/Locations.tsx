import React from "react";
import { AlertTriangle, Plus, ShieldCheck } from "lucide-react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { LoadingPage } from "@/components/loading";
import { useI18n } from "@/i18n";
import useConfigState, {
  compareLocationsByPriority,
  Location,
} from "@/states/config";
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
  newZodNumber,
  omitEmptyArrayString,
} from "@/helpers/util";
import {
  getDeleteBlockers,
  getLocationMountedServers,
} from "@/helpers/config-relations";
import {
  filterLocationNames,
  resolveActiveLocationName,
  samplePathFromLocation,
} from "@/helpers/locations-upstreams";
import { useShallow } from "zustand/react/shallow";
import { EntityBadge } from "@/components/config-entity-badge";
import { PageShell } from "@/components/page-shell";
import { ConfigEntitySummary } from "@/components/config-entity-summary";
import { LocationInspectorHeader } from "@/components/locations/location-inspector-header";
import { LocationListenersStrip } from "@/components/locations/location-listeners-strip";
import { LocationRouteListPanel } from "@/components/locations/location-route-list-panel";
import { PluginPresetDialog } from "@/components/plugin-preset-dialog";
import { QuickSiteWizard } from "@/components/quick-site-wizard";
import { Button } from "@/components/ui/button";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { useIsCompact } from "@/hooks/use-mobile";
import {
  DIAGNOSTICS,
  LOCATIONS,
  PLUGINS,
  SERVERS,
  UPSTREAMS,
} from "@/routers";

function getLocationConfig(name: string, locations?: Record<string, Location>) {
  if (!locations) {
    return {} as Location;
  }
  return (locations[name] || {}) as Location;
}

export default function Locations() {
  const locationI18n = useI18n("location");
  const presetI18n = useI18n("pluginPreset");
  const i18n = useI18n();
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const isCompact = useIsCompact();

  const [
    config,
    digests,
    initialized,
    update,
    batchUpdate,
    remove,
    getIncludeOptions,
  ] = useConfigState(
    useShallow((state) => [
      state.data,
      state.digests,
      state.initialized,
      state.update,
      state.batchUpdate,
      state.remove,
      state.getIncludeOptions,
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
  const allLocations = Object.keys(config.locations || {}).sort(
    (a, b) =>
      compareLocationsByPriority(config.locations?.[a], config.locations?.[b]) ||
      a.localeCompare(b),
  );
  const serverNames = Object.keys(config.servers || {}).sort();
  const streamNames = Object.keys(config.streams || {}).sort();
  const [attachServersChoice, setAttachServersChoice] = React.useState<
    string[] | null
  >(null);
  const [attachingServer, setAttachingServer] = React.useState<string | null>(
    null,
  );
  const [serverFilter, setServerFilter] = React.useState<string | null>(null);
  const [showAllListeners, setShowAllListeners] = React.useState(false);
  const [searchQuery, setSearchQuery] = React.useState("");
  const [formNonce, setFormNonce] = React.useState(0);
  const [presetScope, setPresetScope] = React.useState<
    "global" | "active" | null
  >(null);
  const [discardOpen, setDiscardOpen] = React.useState(false);
  const pendingActionRef = React.useRef<(() => void) | null>(null);
  const [patchState, setPatchState] = React.useState<{
    formKey: string;
    dirty: boolean;
  }>({ formKey: "", dirty: false });

  const filterLocationsFor = (query: string, srvFilter: string | null) =>
    filterLocationNames(config, allLocations, query, srvFilter);

  const currentLocation = searchParams.get("name") || "";
  const resolveActiveLocationFor = (filtered: string[]) =>
    resolveActiveLocationName({
      isCompact,
      currentLocation,
      newLocation,
      filteredLocations: filtered,
    });

  const activeServerFilter =
    serverFilter && config.servers?.[serverFilter] ? serverFilter : null;
  const trimmedQuery = searchQuery.trim().toLowerCase();
  const filteredLocations = filterLocationsFor(searchQuery, serverFilter);

  // No `name` in the url opens the list overview on compact viewports, or
  // defaults to the highest-priority route in the desktop master-detail view.
  const activeLocation = resolveActiveLocationFor(filteredLocations);
  const isCreating = activeLocation === newLocation;
  const activeLocationDigest =
    !isCreating && activeLocation
      ? (digests.locations?.[activeLocation] ?? "")
      : "";
  const formKey = `${activeLocation}-${formNonce}-${activeLocationDigest}`;
  const isFormDirty =
    Boolean(activeLocation) &&
    patchState.formKey === formKey &&
    patchState.dirty;

  React.useEffect(() => {
    if (
      !initialized ||
      !basicInitialized ||
      isCompact ||
      !activeLocation ||
      currentLocation === activeLocation ||
      isFormDirty
    ) {
      return;
    }
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set("name", activeLocation);
        return next;
      },
      { replace: true },
    );
  }, [
    initialized,
    basicInitialized,
    isCompact,
    activeLocation,
    currentLocation,
    isFormDirty,
    setSearchParams,
  ]);

  if (!initialized || !basicInitialized) {
    return <LoadingPage />;
  }

  const guardDirtyAction = (action: () => void) => {
    if (isFormDirty) {
      pendingActionRef.current = action;
      setDiscardOpen(true);
      return;
    }
    action();
  };

  const openNewResource = (route: string) => {
    const target = `${route}?name=${encodeURIComponent("*")}`;
    if (isFormDirty) {
      guardDirtyAction(() => {
        window.setTimeout(() => navigate(target), 0);
      });
      return;
    }
    navigate(target);
  };

  const applySearchQueryChange = (nextQuery: string) => {
    const nextFilteredLocations = filterLocationsFor(nextQuery, serverFilter);
    const nextActiveLocation = resolveActiveLocationFor(nextFilteredLocations);
    const apply = () => setSearchQuery(nextQuery);
    if (nextActiveLocation !== activeLocation) {
      guardDirtyAction(apply);
      return;
    }
    apply();
  };

  const applyServerFilterChange = (nextServerFilter: string | null) => {
    const nextFilteredLocations = filterLocationsFor(
      searchQuery,
      nextServerFilter,
    );
    const nextActiveLocation = resolveActiveLocationFor(nextFilteredLocations);
    const apply = () => setServerFilter(nextServerFilter);
    if (nextActiveLocation !== activeLocation) {
      guardDirtyAction(apply);
      return;
    }
    apply();
  };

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

  const builtinPlugins = getBuiltinProxyPlugins(basicInfo);
  const builtinPluginMap = new Map(
    builtinPlugins.map((item) => [item.name, item]),
  );

  for (const builtin of builtinPlugins) {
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

  const resolvePluginMeta = (pluginName: string) => {
    const custom = currentPlugins[pluginName];
    if (custom) {
      const category = (custom.category as string) || "";
      const step =
        typeof custom.step === "string" && custom.step
          ? custom.step
          : getPrimaryPluginStepLabel(category);
      return { category, step };
    }
    const builtin = builtinPluginMap.get(pluginName);
    if (builtin) {
      return {
        category: builtin.category,
        step: builtin.step || getPrimaryPluginStepLabel(builtin.category),
      };
    }
    return { category: "", step: "" };
  };

  const locationConfig = getLocationConfig(activeLocation, config.locations);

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
      span: 6,
      category: ExFormItemCategory.KV_LIST,
    },
    {
      name: "proxy_add_headers",
      section: sec.headers,
      label: locationI18n("proxyAddHeaders"),
      placeholder: locationI18n("proxyAddHeadersPlaceholder"),
      defaultValue: locationConfig.proxy_add_headers,
      span: 6,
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
  if (isCreating) {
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
    ...(isCreating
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
    max_retries: newZodNumber().optional(),
    weight: newZodNumber().optional(),
    max_processing: newZodNumber().optional(),
    client_max_body_size: newZodBytes().optional(),
    max_retry_window: newZodDuration().optional(),
    retry_status_codes: z.string().optional(),
    connection_timeout: newZodDuration().optional(),
    read_timeout: newZodDuration().optional(),
    write_timeout: newZodDuration().optional(),
  });
  const onRemove = async () => {
    return remove("location", activeLocation).then(() => {
      backToList();
    });
  };

  const mountedServers =
    !isCreating && activeLocation
      ? getLocationMountedServers(config, activeLocation)
      : [];
  const attachServers =
    attachServersChoice ?? (serverNames.length === 1 ? [serverNames[0]] : []);
  const samplePath = samplePathFromLocation(locationConfig.path);
  const firstHost = (locationConfig.host || "").split(",")[0]?.trim() || "";
  const testRouteUrl = `${DIAGNOSTICS}?server=${encodeURIComponent(mountedServers[0] || serverNames[0] || "")}&path=${encodeURIComponent(samplePath)}&host=${encodeURIComponent(firstHost)}&autorun=1`;
  const deleteBlockers =
    !isCreating && activeLocation
      ? getDeleteBlockers(config, "location", activeLocation)
      : [];

  const handleToggleServerMount = async (srvName: string) => {
    if (
      basicInfo.read_only ||
      attachingServer ||
      !activeLocation ||
      isCreating
    ) {
      return;
    }
    const srvConf = config.servers?.[srvName];
    if (!srvConf) {
      return;
    }
    const existing = srvConf.locations || [];
    const isMounted = existing.includes(activeLocation);
    const nextLocations = isMounted
      ? existing.filter((locName) => locName !== activeLocation)
      : Array.from(new Set([...existing, activeLocation]));
    setAttachingServer(srvName);
    try {
      await update("server", srvName, {
        ...srvConf,
        locations: nextLocations,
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

  const listenersStrip = (
    <LocationListenersStrip
      serverNames={serverNames}
      streamNames={streamNames}
      servers={config.servers}
      allLocationsCount={allLocations.length}
      activeServerFilter={activeServerFilter}
      showAllListeners={showAllListeners}
      onSelectServerFilter={applyServerFilterChange}
      onToggleShowAll={() => setShowAllListeners((prev) => !prev)}
    />
  );

  const routeListPanel = (
    <LocationRouteListPanel
      isCompact={isCompact}
      isCreating={isCreating}
      readOnly={Boolean(basicInfo.read_only)}
      activeLocation={activeLocation}
      allLocationsCount={allLocations.length}
      filteredLocations={filteredLocations}
      config={config}
      searchQuery={searchQuery}
      activeServerFilter={activeServerFilter}
      onSearchQueryChange={applySearchQueryChange}
      onClearServerFilter={() => applyServerFilterChange(null)}
      onSelectNewLocation={() => handleSelectLocation(newLocation)}
    />
  );

  const isFilteredEmpty =
    allLocations.length > 0 && filteredLocations.length === 0;
  const editorSection = !activeLocation ? (
    <div className="flex flex-col items-center justify-center rounded-lg border border-border bg-card px-6 py-12 text-center">
      <p className="text-sm text-muted-foreground">
        {isFilteredEmpty ? locationI18n("emptyFiltered") : locationI18n("empty")}
      </p>
      <div className="mt-4 flex flex-wrap justify-center gap-2">
        {isFilteredEmpty ? (
          <>
            {activeServerFilter && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => applyServerFilterChange(null)}
              >
                {locationI18n("clearServerFilter")}
              </Button>
            )}
            {trimmedQuery && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => applySearchQueryChange("")}
              >
                {i18n("clearSearch")}
              </Button>
            )}
          </>
        ) : !basicInfo.read_only ? (
          <QuickSiteWizard variant="outline" size="sm" />
        ) : null}
        {!basicInfo.read_only && (
          <Button
            type="button"
            size="sm"
            onClick={() => handleSelectLocation(newLocation)}
          >
            <Plus className="size-3.5" />
            {locationI18n("add")}
          </Button>
        )}
      </div>
    </div>
  ) : (
    <>
      <LocationInspectorHeader
        activeLocation={activeLocation}
        isCreating={isCreating}
        readOnly={Boolean(basicInfo.read_only)}
        locationConfig={locationConfig}
        testRouteUrl={testRouteUrl}
        serverNames={serverNames}
        mountedServers={mountedServers}
        attachingServer={attachingServer}
        resolvePluginMeta={resolvePluginMeta}
        onOpenPresets={() => guardDirtyAction(() => setPresetScope("active"))}
        onRestoreHistory={async (data) => {
          await update("location", activeLocation, data);
          setFormNonce((n) => n + 1);
        }}
        onToggleServerMount={handleToggleServerMount}
      />

      {!isCreating && (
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
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-warn">
                    <span className="size-1.5 rounded-full bg-warn" />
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

      {!isCreating && mountedServers.length === 0 && serverNames.length > 0 && (
        <div className="mb-4 flex items-start gap-2 rounded-lg border border-warn/35 bg-warn/[0.08] px-3.5 py-2.5 text-xs text-foreground">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
          <span>{locationI18n("unmountedWarning")}</span>
        </div>
      )}

      {isCreating && !basicInfo.read_only && serverNames.length > 0 && (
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
                  aria-pressed={selected}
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
        key={formKey}
        items={items}
        schema={schema}
        defaultShow={defaultShow}
        deleteBlockers={deleteBlockers}
        sectionActions={
          !basicInfo.read_only
            ? {
                [sec.upstream]: (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 cursor-pointer gap-1 px-2.5 text-xs"
                    onClick={() => openNewResource(UPSTREAMS)}
                  >
                    <Plus className="size-3.5" />
                    {locationI18n("newUpstreamAction")}
                  </Button>
                ),
                [sec.plugins]: (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 cursor-pointer gap-1 px-2.5 text-xs"
                    onClick={() => openNewResource(PLUGINS)}
                  >
                    <Plus className="size-3.5" />
                    {locationI18n("newPluginAction")}
                  </Button>
                ),
              }
            : undefined
        }
        onValueChange={(nextPatch) => {
          setPatchState({
            formKey,
            dirty: Object.keys(nextPatch).length > 0,
          });
        }}
        onRemove={isCreating ? undefined : onRemove}
        onSave={async (value) => {
          const isCreate = activeLocation === newLocation;
          const name = isCreate
            ? String(value["name"] || "").trim()
            : activeLocation;
          // The form only carries the fields it shows, and the server replaces
          // the whole entry with what it receives. Start from the loaded entry
          // so fields the form has no item for survive a save. Merged before
          // empty values are dropped, so a field cleared in the form is still
          // removed.
          const data: Record<string, unknown> = {
            ...(config.locations || {})[activeLocation],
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
          if (!isCreate) {
            setFormNonce((n) => n + 1);
          }
          handleSelectLocation(name);
        }}
      />
    </>
  );

  const sharedDialogs = (
    <>
      <PluginPresetDialog
        hideTrigger
        open={presetScope !== null}
        onOpenChange={(open) => {
          if (!open) {
            setPresetScope(null);
          }
        }}
        defaultLocations={
          presetScope === "active" && activeLocation && !isCreating
            ? [activeLocation]
            : undefined
        }
      />
      <AlertDialog
        open={discardOpen}
        onOpenChange={(open) => {
          setDiscardOpen(open);
          if (!open) {
            pendingActionRef.current = null;
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {i18n("discardChangesTitle", {
                defaultValue: "Discard unsaved changes?",
              })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {i18n("unsavedDescription")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="cursor-pointer">
              {i18n("cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="cursor-pointer"
              onClick={() => {
                const action = pendingActionRef.current;
                pendingActionRef.current = null;
                setDiscardOpen(false);
                setFormNonce((n) => n + 1);
                action?.();
              }}
            >
              {i18n("confirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );

  if (isCompact && currentLocation) {
    return (
      <PageShell
        title={locationI18n("title")}
        description={locationI18n("description")}
        width="narrow"
        backTo={LOCATIONS}
        backLabel={i18n("backToList")}
        badge={<EntityBadge name={currentLocation} isNew={isCreating} />}
      >
        {editorSection}
        {sharedDialogs}
      </PageShell>
    );
  }

  return (
    <PageShell
      title={locationI18n("title")}
      description={locationI18n("description")}
      width="wide"
      actions={
        !basicInfo.read_only ? (
          <div className="flex flex-wrap items-center gap-2">
            <QuickSiteWizard variant="outline" size="sm" />
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="cursor-pointer"
              onClick={() => guardDirtyAction(() => setPresetScope("global"))}
            >
              <ShieldCheck className="size-4" />
              {presetI18n("trigger")}
            </Button>
            <Button
              type="button"
              size="sm"
              onClick={() => handleSelectLocation(newLocation)}
            >
              <Plus className="size-3.5" />
              {locationI18n("add")}
            </Button>
          </div>
        ) : undefined
      }
    >
      {listenersStrip}
      {isCompact ? (
        routeListPanel
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 lg:items-start">
          <div className="lg:col-span-4">{routeListPanel}</div>
          <div className="min-w-0 lg:col-span-8">{editorSection}</div>
        </div>
      )}
      {sharedDialogs}
    </PageShell>
  );
}
