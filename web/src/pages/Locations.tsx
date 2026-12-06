import { LoadingPage } from "@/components/loading";
import { useI18n } from "@/i18n";
import useConfigState, { getLocationWeight, Location } from "@/states/config";
import useBasicState from "@/states/basic";
import { ExForm, ExFormItem } from "@/components/ex-form";
import { sortIntoSections } from "@/components/ex-form-sections";
import { z } from "zod";
import {
  ExFormItemCategory,
  type ExFormOption,
  newBooleanOptions,
  newStringOptions,
} from "@/constants";
import {
  newZodBytes,
  newZodDuration,
  omitEmptyArrayString,
} from "@/helpers/util";
import { useSearchParams } from "react-router-dom";
import { useShallow } from "zustand/react/shallow";
import History from "@/pages/History";
import { EntityBadge } from "@/components/config-entity-badge";
import { PageShell } from "@/components/page-shell";
import { ConfigEntityList, EntityText } from "@/components/config-entity-list";
import { ConfigEntitySummary } from "@/components/config-entity-summary";
import { PluginPresetDialog } from "@/components/plugin-preset-dialog";
import { LOCATIONS } from "@/routers";

function getLocationConfig(name: string, locations?: Record<string, Location>) {
  if (!locations) {
    return {} as Location;
  }
  return (locations[name] || {}) as Location;
}

export default function Locations() {
  const locationI18n = useI18n("location");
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
    match: locationI18n("sectionMatch"),
    upstream: locationI18n("sectionUpstream"),
    headers: locationI18n("sectionHeaders"),
    limit: locationI18n("sectionLimit"),
    plugins: locationI18n("sectionPlugins"),
  };

  const newLocation = "*";
  const locations = Object.keys(config.locations || {});
  locations.sort();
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
        extraActions={<PluginPresetDialog />}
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
            key: "weight",
            label: locationI18n("weight"),
            className: "figure text-right",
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
    searchParams.set("name", name);
    setSearchParams(searchParams);
  };

  const backToList = () => {
    searchParams.delete("name");
    setSearchParams(searchParams);
  };

  const currentPlugins = config.plugins || {};
  const plugins: ExFormOption[] = Object.keys(currentPlugins)
    .sort()
    .map((name) => {
      const item = currentPlugins[name];
      return {
        label: `${name} (${item.category || ""})`,
        option: name,
        value: name,
      };
    });

  plugins.push(
    ...newStringOptions([...(basicInfo.supported_plugins || [])].sort(), false),
  );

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
      options: newBooleanOptions(),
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
      options: newBooleanOptions(),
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

  // Matching + upstream are the routing essentials; headers / limits / plugins
  // stay behind "More Settings".
  const defaultShow = sortIntoSections(
    items,
    [sec.match, sec.upstream, sec.headers, sec.limit, sec.plugins],
    [sec.match, sec.upstream],
  );

  const schema = z.object({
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
          <div className="flex items-center gap-2">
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
              // Upstream is edited in the form below — keep the summary for
              // host/path/rewrite only so the page does not say it twice.
              label: locationI18n("rewrite"),
              value: locationConfig.rewrite || undefined,
              mono: true,
            },
          ]}
        />
      )}
      <ExForm
        category="location"
        key={`${currentLocation}-${version}`}
        items={items}
        schema={schema}
        defaultShow={defaultShow}
        onRemove={currentLocation === newLocation ? undefined : onRemove}
        onSave={async (value) => {
          let name = currentLocation;
          if (name === newLocation) {
            name = value["name"] as string;
          }
          // The form only carries the fields it shows, and the server replaces
          // the whole entry with what it receives. Start from the loaded entry
          // so fields the form has no item for survive a save. Merged before
          // empty values are dropped, so a field cleared in the form is still
          // removed.
          const data = {
            ...(config.locations || {})[currentLocation],
            ...value,
          };
          omitEmptyArrayString(data);
          await update("location", name, data);
          handleSelectLocation(name);
        }}
      />
    </PageShell>
  );
}
