import { Check, Database, LoaderCircle, PlugZap } from "lucide-react";
import { toast } from "sonner";
import { LoadingPage } from "@/components/loading";
import useConfigState from "@/states/config";
import { ExForm, ExFormItem, type ExFormHandle } from "@/components/ex-form";
import { z } from "zod";
import { useI18n } from "@/i18n";
import React from "react";
import {
  ExFormItemCategory,
  newStringOptions,
  PluginCategory,
  getPluginSteps,
} from "@/constants";
import { PLUGIN_FIELDS } from "@/plugin-fields";
import { Link, useSearchParams } from "react-router-dom";
import { useShallow } from "zustand/react/shallow";
import useBasicState from "@/states/basic";
import {
  formatError,
  newZodBytes,
  newZodDuration,
  newZodNumber,
  omitEmptyArrayString,
} from "@/helpers/util";
import {
  getDeleteBlockers,
  getPluginMountedLocations,
} from "@/helpers/config-relations";
import History from "@/pages/History";
import { EntityBadge } from "@/components/config-entity-badge";
import { PageShell } from "@/components/page-shell";
import {
  ConfigEntityList,
  EntityText,
  type ConfigEntityColumn,
} from "@/components/config-entity-list";
import { ConfigEntitySummary } from "@/components/config-entity-summary";
import { sortIntoSections } from "@/components/ex-form-sections";
import { PluginPresetDialog } from "@/components/plugin-preset-dialog";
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
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { CACHE, LOCATIONS, PLUGINS } from "@/routers";

function getPluginConfig(
  name: string,
  plugins?: Record<string, Record<string, unknown>>,
) {
  if (!plugins) {
    return {} as Record<string, unknown>;
  }
  return (plugins[name] || {}) as Record<string, unknown>;
}

export default function Plugins() {
  const pluginI18n = useI18n("plugin");
  const i18n = useI18n();
  const [searchParams, setSearchParams] = useSearchParams();

  const [config, digests, initialized, update, remove] = useConfigState(
    useShallow((state) => [
      state.data,
      state.digests,
      state.initialized,
      state.update,
      state.remove,
    ]),
  );

  const [basicInfo, basicInitialized] = useBasicState(
    useShallow((state) => [state.data, state.initialized]),
  );

  const newPlugin = "*";
  const plugins = Object.keys(config.plugins || {});
  plugins.sort();

  // No `name` in the url means the category overview, `*` means the create form.
  const currentPlugin = searchParams.get("name") || "";
  const urlCategoryParam =
    currentPlugin === newPlugin
      ? (searchParams.get("category") || "").trim()
      : "";
  const validUrlCategory =
    basicInitialized &&
    urlCategoryParam &&
    basicInfo.supported_plugins.includes(urlCategoryParam)
      ? urlCategoryParam
      : "";
  const pluginConfig = getPluginConfig(currentPlugin, config.plugins);
  const [prevPlugin, setPrevPlugin] = React.useState(currentPlugin);
  const [prevUrlCategory, setPrevUrlCategory] =
    React.useState(validUrlCategory);
  const [currentCategory, setCurrentCategory] = React.useState(
    currentPlugin === newPlugin
      ? validUrlCategory
      : (pluginConfig.category as string) || "",
  );
  const [draftName, setDraftName] = React.useState("");
  const [pendingCategory, setPendingCategory] = React.useState<string | null>(
    null,
  );
  const [formNonce, setFormNonce] = React.useState(0);
  if (currentPlugin !== prevPlugin || validUrlCategory !== prevUrlCategory) {
    const pluginChanged = currentPlugin !== prevPlugin;
    setPrevPlugin(currentPlugin);
    setPrevUrlCategory(validUrlCategory);
    setCurrentCategory(
      currentPlugin === newPlugin
        ? validUrlCategory
        : (pluginConfig.category as string) || "",
    );
    if (pluginChanged) {
      setDraftName("");
    }
    setPendingCategory(null);
  }
  const exFormRef = React.useRef<ExFormHandle | null>(null);
  const hasEditedOptionsRef = React.useRef(false);
  const pendingCreateSyncRef = React.useRef<{
    name: string;
    category: string;
  } | null>(null);
  const [mountOpen, setMountOpen] = React.useState(false);
  const [mountingLoc, setMountingLoc] = React.useState<string | null>(null);

  const key =
    currentPlugin === newPlugin
      ? `new-plugin-${currentCategory}`
      : `${currentPlugin}-${digests.plugins?.[currentPlugin] ?? ""}-${formNonce}`;

  React.useEffect(() => {
    hasEditedOptionsRef.current = false;
  }, [currentPlugin]);

  React.useEffect(() => {
    if (currentPlugin !== newPlugin) {
      pendingCreateSyncRef.current = null;
      return;
    }
    const pending = pendingCreateSyncRef.current;
    if (!pending) {
      return;
    }
    pendingCreateSyncRef.current = null;
    if (!pending.name && !pending.category) {
      return;
    }
    exFormRef.current?.applyValues({
      ...(pending.name ? { _name_: pending.name } : {}),
      ...(pending.category ? { category: pending.category } : {}),
    });
  }, [currentPlugin, newPlugin, key]);

  if (!initialized || !basicInitialized) {
    return <LoadingPage />;
  }

  if (!currentPlugin) {
    const pluginValues = config.plugins || {};
    // Only show optional columns when at least one row has a value — otherwise
    // a cache plugin with no step/remark paints a row of empty dashes.
    const hasStep = plugins.some((name) => Boolean(pluginValues[name]?.step));
    const hasRemark = plugins.some((name) =>
      Boolean(pluginValues[name]?.remark),
    );
    const columns: ConfigEntityColumn<Record<string, unknown>>[] = [
      {
        key: "category",
        label: pluginI18n("category"),
        render: (value) => <EntityText value={value?.category as string} />,
      },
      {
        key: "locations",
        label: pluginI18n("locations"),
        render: (_value, name) => (
          <EntityText
            value={getPluginMountedLocations(config, name).join(", ")}
          />
        ),
      },
    ];
    if (hasStep) {
      columns.push({
        key: "step",
        label: pluginI18n("step"),
        render: (value) => <EntityText value={value?.step as string} />,
      });
    }
    if (hasRemark) {
      columns.push({
        key: "remark",
        label: pluginI18n("remark"),
        render: (value) => <EntityText value={value?.remark as string} />,
      });
    }
    return (
      <ConfigEntityList<Record<string, unknown>>
        title={pluginI18n("title")}
        summary={pluginI18n("summary", { count: plugins.length })}
        nameLabel={pluginI18n("name")}
        addLabel={pluginI18n("add")}
        emptyText={pluginI18n("empty")}
        basePath={PLUGINS}
        newValue={newPlugin}
        names={plugins}
        values={pluginValues}
        columns={columns}
        extraActions={<PluginPresetDialog />}
      />
    );
  }

  const handleSelectPlugin = (name: string) => {
    const latestPlugins = useConfigState.getState().data.plugins;
    const conf = getPluginConfig(name, latestPlugins ?? config.plugins);
    const wasCreate = currentPlugin === newPlugin;
    pendingCreateSyncRef.current = null;
    hasEditedOptionsRef.current = false;
    setPendingCategory(null);
    setDraftName("");
    setCurrentCategory((conf.category as string) || "");
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set("name", name);
        next.delete("category");
        return next;
      },
      wasCreate ? { replace: true } : undefined,
    );
  };

  const backToList = () => {
    pendingCreateSyncRef.current = null;
    hasEditedOptionsRef.current = false;
    setPendingCategory(null);
    setDraftName("");
    setCurrentCategory("");
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete("name");
        next.delete("category");
        return next;
      },
      { replace: true },
    );
  };

  const sec = {
    basic: pluginI18n("sectionBasic"),
    options: pluginI18n("sectionOptions"),
  };
  const items: ExFormItem[] = [];
  if (currentPlugin === newPlugin) {
    items.unshift(
      {
        name: "_name_",
        section: sec.basic,
        label: pluginI18n("name"),
        placeholder: pluginI18n("namePlaceholder"),
        defaultValue: "",
        span: 6,
        category: ExFormItemCategory.TEXT,
      },
      {
        name: "category",
        section: sec.basic,
        label: pluginI18n("category"),
        placeholder: "",
        defaultValue: validUrlCategory,
        category: ExFormItemCategory.PLUGIN_CATEGORY,
        span: 6,
        options: newStringOptions(basicInfo.supported_plugins, false),
      },
    );
  } else {
    items.unshift({
      name: "category",
      section: sec.basic,
      label: pluginI18n("category"),
      placeholder: "",
      defaultValue: pluginConfig.category as string,
      category: ExFormItemCategory.LABEL,
      span: 6,
    });
  }
  // `currentCategory` exists only so the create form can react to the category
  // radio. For a saved plugin the category is whatever its config says — letting
  // the state win here made a plugin reached by url or by a list row render the
  // fields of whichever category was picked last.
  const category =
    currentPlugin === newPlugin
      ? currentCategory
      : (pluginConfig.category as string);
  if (category) {
    const options = getPluginSteps(category);
    if (options.length > 1) {
      items.push({
        name: "step",
        section: sec.basic,
        label: pluginI18n("step"),
        placeholder: "",
        defaultValue: (pluginConfig.step as string) || options[0].value,
        category: ExFormItemCategory.RADIOS,
        options,
        span: 6,
      });
    }
  }
  // Per-category fields live in plugin-fields.ts; every builder is pure, so
  // the page only needs to look one up and append what it returns.
  const buildFields = PLUGIN_FIELDS[category as PluginCategory];
  const optionFields = buildFields ? buildFields(pluginConfig, pluginI18n) : [];
  const fieldLabels = new Map<string, string>(
    optionFields.map((field) => [field.name, field.label]),
  );
  if (optionFields.length > 0) {
    items.push(
      ...optionFields.map((field) => ({
        ...field,
        section: field.section ?? sec.options,
      })),
    );
  }
  if (category) {
    items.push({
      name: "remark",
      section: sec.options,
      label: pluginI18n("remark"),
      placeholder: "",
      defaultValue: pluginConfig.remark as string,
      span: 6,
      category: ExFormItemCategory.TEXTAREA,
    });
  }

  const defaultShow = sortIntoSections(
    items,
    [sec.basic, sec.options],
    [sec.basic, sec.options],
  );

  const optionalFloat = z
    .string()
    .refine(
      (val) =>
        /^($|\$(?:ENV|FILE):.+|(?:\d+(?:\.\d+)?|\.\d+))$/.test(val.trim()),
      {
        error: () => i18n("validation.float"),
      },
    )
    .optional();

  const schema = z.object({
    ...(currentPlugin === newPlugin
      ? {
          _name_: z
            .string()
            .trim()
            .min(1, {
              error: () =>
                i18n("nameRequired", { defaultValue: "Name is required" }),
            }),
        }
      : {}),
    step: z.string().optional(),
    timeout: newZodDuration().optional(),
    jwks_ttl: newZodDuration().optional(),
    leeway: newZodDuration().optional(),
    default_ttl: newZodDuration().optional(),
    clock_skew: newZodDuration().optional(),
    database_refresh: newZodDuration().optional(),
    session_ttl: newZodDuration().optional(),
    ban_duration: newZodDuration().optional(),
    window: newZodDuration().optional(),
    refresh_interval: newZodDuration().optional(),
    max_ttl: newZodDuration().optional(),
    max_file_size: newZodBytes().optional(),
    slice_size: newZodBytes().optional(),
    interval: newZodDuration().optional(),
    max_age: newZodDuration().optional(),
    ttl: newZodDuration().optional(),
    max_size: newZodBytes().optional(),
    lock: newZodDuration().optional(),
    lock_age: newZodDuration().optional(),
    lock_timeout: newZodDuration().optional(),
    stale_while_revalidate: newZodDuration().optional(),
    stale_if_error: newZodDuration().optional(),
    ip_fail_window: newZodDuration().optional(),
    cooldown: newZodDuration().optional(),
    delay: newZodDuration().optional(),
    sync_interval: newZodDuration().optional(),
    retry_after: newZodDuration().optional(),
    rate: newZodBytes().optional(),
    after: newZodBytes().optional(),
    chunk_size: newZodBytes().optional(),
    max_body_size: newZodBytes().optional(),
    max_body_bytes: (category === PluginCategory.LLM_ROUTER
      ? newZodNumber()
      : newZodBytes()
    ).optional(),
    ip_fail_limit: newZodNumber().optional(),
    status: newZodNumber().optional(),
    percentage: newZodNumber().optional(),
    lock_retries: newZodNumber().optional(),
    min_uses: newZodNumber().optional(),
    size: newZodNumber().optional(),
    gzip_level: newZodNumber().optional(),
    br_level: newZodNumber().optional(),
    zstd_level: newZodNumber().optional(),
    min_length: newZodNumber().optional(),
    max: newZodNumber().optional(),
    max_keys: newZodNumber().optional(),
    min_healthy: newZodNumber().optional(),
    max_inflight: newZodNumber().optional(),
    png_quality: newZodNumber().optional(),
    jpeg_quality: newZodNumber().optional(),
    webp_quality: newZodNumber().optional(),
    avif_quality: newZodNumber().optional(),
    avif_speed: newZodNumber().optional(),
    weight: newZodNumber().optional(),
    fallback_chars_per_token: newZodNumber().optional(),
    max_errors: newZodNumber().optional(),
    block_path_threshold: newZodNumber().optional(),
    prompt_weight: optionalFloat,
    completion_weight: optionalFloat,
  });
  const onRemove = async () => {
    return remove("plugin", currentPlugin).then(() => {
      backToList();
    });
  };

  const mountedLocations =
    currentPlugin !== newPlugin
      ? getPluginMountedLocations(config, currentPlugin)
      : [];
  const locationNames = Object.keys(config.locations || {}).sort();
  const deleteBlockers =
    currentPlugin !== newPlugin
      ? getDeleteBlockers(config, "plugin", currentPlugin)
      : [];

  const handleToggleMountLocation = async (locName: string) => {
    if (basicInfo.read_only || mountingLoc) {
      return;
    }
    const locConf = config.locations?.[locName];
    if (!locConf) {
      return;
    }
    const currentList = locConf.plugins || [];
    const hasPlugin = currentList.includes(currentPlugin);
    const nextPlugins = hasPlugin
      ? currentList.filter((p) => p !== currentPlugin)
      : [...currentList, currentPlugin];
    const nextData: Record<string, unknown> = {
      ...locConf,
      plugins: nextPlugins,
    };
    omitEmptyArrayString(nextData);
    setMountingLoc(locName);
    try {
      await update("location", locName, nextData);
      toast.success(pluginI18n("mountSaved"));
    } catch (err) {
      toast.error(i18n("saveConfigFail"), {
        description: formatError(err),
      });
    } finally {
      setMountingLoc(null);
    }
  };

  return (
    <PageShell
      title={pluginI18n("title")}
      description={pluginI18n("description")}
      width="narrow"
      backTo={PLUGINS}
      backLabel={i18n("backToList")}
      badge={
        <EntityBadge name={currentPlugin} isNew={currentPlugin === newPlugin} />
      }
      actions={
        currentPlugin !== newPlugin ? (
          <div className="flex flex-wrap items-center gap-2">
            {category === "cache" && (
              <Button type="button" variant="outline" size="sm" asChild>
                <Link
                  to={`${CACHE}?plugin=${encodeURIComponent(currentPlugin)}`}
                >
                  <Database className="size-3.5" />
                  {pluginI18n("manageCache")}
                </Link>
              </Button>
            )}
            {!basicInfo.read_only && locationNames.length > 0 && (
              <Popover open={mountOpen} onOpenChange={setMountOpen}>
                <PopoverTrigger asChild>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="cursor-pointer"
                  >
                    <PlugZap className="size-3.5" />
                    {pluginI18n("mountToLocations")}
                  </Button>
                </PopoverTrigger>
                <PopoverContent align="end" className="w-64 p-2">
                  <p className="px-2 py-1 text-[11.5px] font-medium text-muted-foreground">
                    {pluginI18n("mountHint")}
                  </p>
                  <div className="mt-1 max-h-56 space-y-0.5 overflow-y-auto overscroll-contain">
                    {locationNames.map((locName) => {
                      const mounted = mountedLocations.includes(locName);
                      const busy = mountingLoc === locName;
                      return (
                        <button
                          key={locName}
                          type="button"
                          disabled={mountingLoc !== null}
                          onClick={() => handleToggleMountLocation(locName)}
                          className="flex w-full cursor-pointer items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-xs transition-colors hover:bg-accent disabled:opacity-60"
                        >
                          <span
                            className="machine min-w-0 truncate"
                            title={locName}
                          >
                            {locName}
                          </span>
                          {busy ? (
                            <LoaderCircle className="size-3.5 shrink-0 animate-spin text-muted-foreground" />
                          ) : mounted ? (
                            <Check className="size-3.5 shrink-0 text-primary" />
                          ) : null}
                        </button>
                      );
                    })}
                  </div>
                </PopoverContent>
              </Popover>
            )}
            <History
              category="plugin"
              name={currentPlugin}
              onRestore={async (data) => {
                await update("plugin", currentPlugin, data);
                setFormNonce((n) => n + 1);
              }}
            />
          </div>
        ) : undefined
      }
    >
      {currentPlugin !== newPlugin && (
        <ConfigEntitySummary
          fields={[
            {
              label: pluginI18n("category"),
              value: (pluginConfig.category as string) || undefined,
            },
            {
              label: pluginI18n("name"),
              value: currentPlugin,
              mono: true,
            },
            ...(mountedLocations.length > 0
              ? [
                  {
                    label: pluginI18n("locations"),
                    value: (
                      <span className="inline-flex flex-wrap justify-end gap-1">
                        {mountedLocations.map((loc) => (
                          <Link
                            key={loc}
                            to={`${LOCATIONS}?name=${encodeURIComponent(loc)}`}
                            className="machine rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-primary hover:underline"
                          >
                            {loc}
                          </Link>
                        ))}
                      </span>
                    ),
                  },
                ]
              : []),
            // Surface a few scalar options so More Settings is not a black box.
            ...Object.entries(pluginConfig)
              .filter(([key, value]) => {
                if (["category", "step", "remark"].includes(key)) {
                  return false;
                }
                if (value === undefined || value === null || value === "") {
                  return false;
                }
                return (
                  typeof value === "string" ||
                  typeof value === "number" ||
                  typeof value === "boolean"
                );
              })
              .slice(0, 3)
              .map(([key, value]) => ({
                label: fieldLabels.get(key) || key,
                value: String(value),
                mono: typeof value === "string",
              })),
          ]}
        />
      )}
      <ExForm
        formRef={exFormRef}
        category="plugin"
        key={key}
        items={items}
        schema={schema}
        defaultShow={defaultShow}
        deleteBlockers={deleteBlockers}
        allowSave={
          currentPlugin === newPlugin &&
          Boolean(currentCategory) &&
          Boolean(draftName.trim())
        }
        onValueChange={(value) => {
          const isCreate = currentPlugin === newPlugin;
          const nextName =
            isCreate &&
            Object.prototype.hasOwnProperty.call(value, "_name_") &&
            typeof value["_name_"] === "string"
              ? value["_name_"]
              : "";
          if (isCreate) {
            setDraftName(nextName);
            if (Object.keys(value).length === 0) {
              pendingCreateSyncRef.current = null;
              hasEditedOptionsRef.current = false;
              setPendingCategory(null);
              setCurrentCategory(validUrlCategory);
              return;
            }
          }
          hasEditedOptionsRef.current = Object.keys(value).some(
            (k) => k !== "_name_" && k !== "category",
          );
          const nextCategory = value.category as string;
          if (nextCategory && nextCategory !== currentCategory) {
            if (isCreate && currentCategory && hasEditedOptionsRef.current) {
              exFormRef.current?.applyValues({ category: currentCategory });
              setPendingCategory(nextCategory);
            } else {
              hasEditedOptionsRef.current = false;
              if (isCreate) {
                pendingCreateSyncRef.current = {
                  name: nextName,
                  category: nextCategory,
                };
              }
              setCurrentCategory(nextCategory);
            }
          }
        }}
        onRemove={currentPlugin === newPlugin ? undefined : onRemove}
        onSave={async (value) => {
          const isCreate = currentPlugin === newPlugin;
          const name = isCreate
            ? String(value["_name_"] || "").trim()
            : currentPlugin;
          delete value["_name_"];
          const data = {
            ...pluginConfig,
            ...value,
          };
          omitEmptyArrayString(data);
          await update("plugin", name, data);
          hasEditedOptionsRef.current = false;
          if (isCreate) {
            setDraftName("");
            setCurrentCategory("");
          }
          handleSelectPlugin(name);
        }}
      />

      <AlertDialog
        open={Boolean(pendingCategory)}
        onOpenChange={(open) => {
          if (!open) {
            setPendingCategory(null);
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {i18n("switchCategoryConfirmTitle", {
                defaultValue: "Discard current plugin fields?",
              })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {i18n("switchCategoryConfirmDesc", {
                defaultValue:
                  "Switching the plugin category resets the current unsaved option fields.",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="cursor-pointer">
              {i18n("cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="cursor-pointer"
              onClick={() => {
                if (pendingCategory) {
                  hasEditedOptionsRef.current = false;
                  if (currentPlugin === newPlugin) {
                    pendingCreateSyncRef.current = {
                      name: draftName,
                      category: pendingCategory,
                    };
                  }
                  setCurrentCategory(pendingCategory);
                }
                setPendingCategory(null);
              }}
            >
              {i18n("confirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </PageShell>
  );
}
