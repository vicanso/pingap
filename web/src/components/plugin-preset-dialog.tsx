import React, { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Layers, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import { useI18n } from "@/i18n";
import useBasicState from "@/states/basic";
import useConfigState, { type ApplyPluginPresetPayload } from "@/states/config";
import { formatError } from "@/helpers/util";
import {
  applyPresetRecipeDefaults,
  buildPresetBaseline,
  buildPresetRecipePlugins,
  DEFAULT_PRESET_ALLOW_IPS,
  isPresetDialogDirty,
  parseSavedTemplates,
  validateBuiltinPresetSubmission,
  type BuiltinRecipe,
  type PresetDialogBaseline,
} from "@/helpers/plugin-presets";
import { BuiltinRecipeForm } from "@/components/plugin-preset/builtin-recipe-form";
import { SavedTemplatesTab } from "@/components/plugin-preset/saved-templates-tab";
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
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

interface PluginPresetDialogProps {
  defaultLocations?: string[];
  variant?: "default" | "outline";
  size?: "default" | "sm";
  triggerLabel?: string;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  hideTrigger?: boolean;
}

export function PluginPresetDialog({
  defaultLocations = [],
  variant = "outline",
  size = "default",
  triggerLabel,
  open: openProp,
  onOpenChange: onOpenChangeProp,
  hideTrigger = false,
}: PluginPresetDialogProps) {
  const { t } = useTranslation();
  const presetI18n = useI18n("pluginPreset");
  const commonI18n = useI18n();
  const readOnly = useBasicState((state) => state.data.read_only);
  const [config, applyPluginPreset, remove] = useConfigState(
    useShallow((state) => [state.data, state.applyPluginPreset, state.remove]),
  );

  const locationNames = useMemo(
    () => Object.keys(config.locations || {}).sort(),
    [config.locations],
  );
  const existingPluginNames = useMemo(
    () => Object.keys(config.plugins || {}).sort(),
    [config.plugins],
  );
  const existingPluginOptions = useMemo(
    () =>
      existingPluginNames.map((name) => ({
        label: name,
        value: name,
        badge: (config.plugins?.[name]?.category as string) || undefined,
      })),
    [existingPluginNames, config.plugins],
  );
  const savedTemplates = useMemo(
    () => parseSavedTemplates(config.storages),
    [config.storages],
  );

  const [internalOpen, setInternalOpen] = useState(false);
  const open = openProp !== undefined ? openProp : internalOpen;
  const setOpen = (nextOpen: boolean) => {
    if (openProp === undefined) {
      setInternalOpen(nextOpen);
    }
    onOpenChangeProp?.(nextOpen);
  };

  const [activeTab, setActiveTab] = useState<"builtin" | "saved">("builtin");
  const [submitting, setSubmitting] = useState(false);
  const [discardConfirmOpen, setDiscardConfirmOpen] = useState(false);
  const [deleteTemplateTarget, setDeleteTemplateTarget] = useState<
    string | null
  >(null);

  const [recipe, setRecipe] = useState<BuiltinRecipe>("access_list");
  const [prefix, setPrefix] = useState("acl");
  const [prefixTouched, setPrefixTouched] = useState(false);
  const [allowIpsInput, setAllowIpsInput] = useState(DEFAULT_PRESET_ALLOW_IPS);
  const [basicAuthInput, setBasicAuthInput] = useState("");
  const [enableUriBlock, setEnableUriBlock] = useState(false);
  const [uriBlockDryRun, setUriBlockDryRun] = useState(true);
  const [enableSecurityHeaders, setEnableSecurityHeaders] = useState(true);
  const [rateMax, setRateMax] = useState("120");
  const [corsOrigin, setCorsOrigin] = useState("*");
  const [authKind, setAuthKind] = useState<"basic_auth" | "forward_auth">(
    "basic_auth",
  );
  const [forwardAuthUrl, setForwardAuthUrl] = useState("");
  const [enableAutoBan, setEnableAutoBan] = useState(false);
  const [overwritePlugins, setOverwritePlugins] = useState(false);
  const [saveAsTemplate, setSaveAsTemplate] = useState(false);
  const [templateName, setTemplateName] = useState("");
  const [templateDesc, setTemplateDesc] = useState("");
  const [selectedLocations, setSelectedLocations] =
    useState<string[]>(defaultLocations);
  const [position, setPosition] = useState<"prepend" | "append">("prepend");

  const [selectedTemplateName, setSelectedTemplateName] = useState("");
  const [mountLocations, setMountLocations] =
    useState<string[]>(defaultLocations);
  const [mountPosition, setMountPosition] = useState<"prepend" | "append">(
    "prepend",
  );
  const [newTplName, setNewTplName] = useState("");
  const [newTplDesc, setNewTplDesc] = useState("");
  const [newTplPlugins, setNewTplPlugins] = useState<string[]>([]);
  const [savePluginsKey, setSavePluginsKey] = useState(0);

  const [baseline, setBaseline] = useState<PresetDialogBaseline>(() =>
    buildPresetBaseline(defaultLocations),
  );

  const resetDialogState = (locs: string[] = defaultLocations) => {
    const nextBaseline = buildPresetBaseline(locs);
    setBaseline(nextBaseline);
    setActiveTab("builtin");
    setRecipe(nextBaseline.recipe);
    setPrefix(nextBaseline.prefix);
    setPrefixTouched(false);
    setAllowIpsInput(nextBaseline.allowIpsInput);
    setBasicAuthInput(nextBaseline.basicAuthInput);
    setEnableUriBlock(nextBaseline.enableUriBlock);
    setUriBlockDryRun(nextBaseline.uriBlockDryRun);
    setEnableSecurityHeaders(nextBaseline.enableSecurityHeaders);
    setRateMax(nextBaseline.rateMax);
    setCorsOrigin(nextBaseline.corsOrigin);
    setAuthKind(nextBaseline.authKind);
    setForwardAuthUrl(nextBaseline.forwardAuthUrl);
    setEnableAutoBan(nextBaseline.enableAutoBan);
    setOverwritePlugins(nextBaseline.overwritePlugins);
    setSaveAsTemplate(nextBaseline.saveAsTemplate);
    setTemplateName(nextBaseline.templateName);
    setTemplateDesc(nextBaseline.templateDesc);
    setSelectedLocations(nextBaseline.selectedLocations);
    setPosition(nextBaseline.position);
    setSelectedTemplateName(savedTemplates[0]?.name || "");
    setMountLocations(nextBaseline.mountLocations);
    setMountPosition(nextBaseline.mountPosition);
    setNewTplName(nextBaseline.newTplName);
    setNewTplDesc(nextBaseline.newTplDesc);
    setNewTplPlugins(nextBaseline.newTplPlugins);
    setSavePluginsKey((prev) => prev + 1);
    setDiscardConfirmOpen(false);
    setDeleteTemplateTarget(null);
  };

  const syncKey = `${open ? 1 : 0}|${defaultLocations.join(",")}`;
  const [prevSyncKey, setPrevSyncKey] = useState(syncKey);
  if (syncKey !== prevSyncKey) {
    setPrevSyncKey(syncKey);
    if (open) {
      resetDialogState(defaultLocations);
    }
  }

  const hasUnsavedChanges = useMemo(
    () =>
      isPresetDialogDirty(
        {
          recipe,
          prefix,
          allowIpsInput,
          basicAuthInput,
          enableUriBlock,
          uriBlockDryRun,
          enableSecurityHeaders,
          rateMax,
          corsOrigin,
          authKind,
          forwardAuthUrl,
          enableAutoBan,
          overwritePlugins,
          saveAsTemplate,
          templateName,
          templateDesc,
          selectedLocations,
          position,
          mountLocations,
          mountPosition,
          newTplName,
          newTplDesc,
          newTplPlugins,
        },
        baseline,
      ),
    [
      baseline,
      recipe,
      prefix,
      allowIpsInput,
      basicAuthInput,
      enableUriBlock,
      uriBlockDryRun,
      enableSecurityHeaders,
      rateMax,
      corsOrigin,
      authKind,
      forwardAuthUrl,
      enableAutoBan,
      overwritePlugins,
      saveAsTemplate,
      templateName,
      templateDesc,
      selectedLocations,
      position,
      mountLocations,
      mountPosition,
      newTplName,
      newTplDesc,
      newTplPlugins,
    ],
  );

  const handleOpenChange = (nextOpen: boolean) => {
    if (nextOpen) {
      resetDialogState(defaultLocations);
      setOpen(true);
      return;
    }
    if (submitting) {
      return;
    }
    if (!readOnly && hasUnsavedChanges) {
      setDiscardConfirmOpen(true);
      return;
    }
    resetDialogState(defaultLocations);
    setOpen(false);
  };

  const handleRecipeChange = (next: BuiltinRecipe) => {
    const patch = applyPresetRecipeDefaults(next, prefixTouched);
    setRecipe(patch.recipe);
    if (patch.prefix !== undefined) setPrefix(patch.prefix);
    if (patch.enableUriBlock !== undefined)
      setEnableUriBlock(patch.enableUriBlock);
    if (patch.allowIpsInput !== undefined)
      setAllowIpsInput(patch.allowIpsInput);
  };

  const builtPlugins = useMemo(
    () =>
      buildPresetRecipePlugins({
        recipe,
        prefix,
        templateName,
        allowIpsInput,
        basicAuthInput,
        enableUriBlock,
        uriBlockDryRun,
        enableSecurityHeaders,
        rateMax,
        corsOrigin,
        authKind,
        forwardAuthUrl,
        enableAutoBan,
      }),
    [
      recipe,
      prefix,
      templateName,
      allowIpsInput,
      basicAuthInput,
      enableUriBlock,
      uriBlockDryRun,
      enableSecurityHeaders,
      rateMax,
      corsOrigin,
      authKind,
      forwardAuthUrl,
      enableAutoBan,
    ],
  );

  const toggleLocation = (
    list: string[],
    setList: React.Dispatch<React.SetStateAction<string[]>>,
    name: string,
    checked: boolean,
  ) => {
    setList(
      checked
        ? list.includes(name)
          ? list
          : [...list, name]
        : list.filter((item) => item !== name),
    );
  };

  const handleApplyBuiltin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (readOnly) {
      return;
    }
    const errKey = validateBuiltinPresetSubmission({
      prefix,
      saveAsTemplate,
      templateName,
      recipe,
      allowIpsInput,
      authKind,
      basicAuthInput,
      forwardAuthUrl,
      builtPluginsCount: builtPlugins.length,
    });
    if (errKey) {
      toast.error(presetI18n(errKey));
      return;
    }
    const payload: ApplyPluginPresetPayload = {
      plugins: builtPlugins,
      locations: selectedLocations,
      position,
      overwrite_plugins: overwritePlugins,
    };
    if (saveAsTemplate) {
      payload.save_preset_name = templateName.trim();
      if (templateDesc.trim()) {
        payload.save_preset_description = templateDesc.trim();
      }
    }
    setSubmitting(true);
    try {
      const res = await applyPluginPreset(payload);
      toast.success(presetI18n("applySuccessTitle"), {
        description: presetI18n("applySuccessDescription", {
          created: res.created_plugins.length,
          reused: res.reused_plugins.length,
          locations: res.updated_locations.length,
        }),
      });
      resetDialogState(defaultLocations);
      setOpen(false);
    } catch (err) {
      toast.error(presetI18n("applyFailTitle"), {
        description: formatError(err),
      });
    } finally {
      setSubmitting(false);
    }
  };

  const selectedTemplate =
    savedTemplates.find((item) => item.name === selectedTemplateName) ||
    savedTemplates[0];

  const handleMountSaved = async () => {
    if (readOnly || !selectedTemplate) {
      return;
    }
    setSubmitting(true);
    try {
      const res = await applyPluginPreset({
        plugins: selectedTemplate.plugins,
        plugin_names: selectedTemplate.plugin_names,
        locations: mountLocations,
        position: mountPosition,
        overwrite_plugins: false,
      });
      toast.success(presetI18n("applySuccessTitle"), {
        description: presetI18n("applySuccessDescription", {
          created: res.created_plugins.length,
          reused: res.reused_plugins.length,
          locations: res.updated_locations.length,
        }),
      });
      resetDialogState(defaultLocations);
      setOpen(false);
    } catch (err) {
      toast.error(presetI18n("applyFailTitle"), {
        description: formatError(err),
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteTemplate = async (name: string) => {
    if (readOnly) {
      return;
    }
    setSubmitting(true);
    try {
      await remove("storage", name);
      toast.success(presetI18n("deleteTemplateSuccess", { name }));
      if (selectedTemplateName === name) {
        setSelectedTemplateName("");
      }
      setDeleteTemplateTarget(null);
    } catch (err) {
      toast.error(presetI18n("deleteTemplateFail"), {
        description: formatError(err),
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleSaveFromExisting = async (e: React.FormEvent) => {
    e.preventDefault();
    if (readOnly) {
      return;
    }
    if (!newTplName.trim()) {
      toast.error(presetI18n("templateNameRequired"));
      return;
    }
    if (newTplPlugins.length === 0) {
      toast.error(presetI18n("templatePluginsRequired"));
      return;
    }
    setSubmitting(true);
    try {
      await applyPluginPreset({
        save_preset_name: newTplName.trim(),
        save_preset_description: newTplDesc.trim() || undefined,
        plugin_names: newTplPlugins,
        locations: [],
      });
      toast.success(
        presetI18n("saveTemplateSuccess", { name: newTplName.trim() }),
      );
      setSelectedTemplateName(newTplName.trim());
      setNewTplName("");
      setNewTplDesc("");
      setNewTplPlugins([]);
      setSavePluginsKey((prev) => prev + 1);
    } catch (err) {
      toast.error(presetI18n("applyFailTitle"), {
        description: formatError(err),
      });
    } finally {
      setSubmitting(false);
    }
  };

  if (readOnly && !hideTrigger) {
    return null;
  }

  return (
    <>
      <Dialog open={open} onOpenChange={handleOpenChange}>
        {!hideTrigger && (
          <DialogTrigger asChild>
            <Button variant={variant} size={size} className="cursor-pointer">
              <ShieldCheck className="size-4" />
              {triggerLabel || presetI18n("trigger")}
            </Button>
          </DialogTrigger>
        )}
        <DialogContent className="flex max-h-[90dvh] flex-col gap-0 overflow-hidden p-0 sm:max-w-2xl">
          <DialogHeader className="shrink-0 border-b border-border bg-surface-subtle px-5 py-4 pr-12 text-left sm:px-6">
            <DialogTitle className="flex items-center gap-2">
              <Layers className="size-4 shrink-0 text-primary" />
              <span className="min-w-0 break-words">{presetI18n("title")}</span>
            </DialogTitle>
            <DialogDescription>{presetI18n("description")}</DialogDescription>
          </DialogHeader>

          <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 pt-4 pb-5 sm:px-6">
            {readOnly && (
              <div className="mb-3 rounded-md border border-border bg-surface-subtle px-3 py-2 text-xs text-muted-foreground">
                {commonI18n("readOnlyTips")}
              </div>
            )}
            <Tabs
              value={activeTab}
              onValueChange={(v) => setActiveTab(v as "builtin" | "saved")}
            >
              <TabsList className="grid h-auto w-full grid-cols-1 gap-1 group-data-[orientation=horizontal]/tabs:h-auto sm:grid-cols-2 sm:group-data-[orientation=horizontal]/tabs:h-9">
                <TabsTrigger value="builtin" className="cursor-pointer">
                  {presetI18n("tabBuiltin")}
                </TabsTrigger>
                <TabsTrigger value="saved" className="cursor-pointer">
                  {presetI18n("tabSaved")} ({savedTemplates.length})
                </TabsTrigger>
              </TabsList>

              <TabsContent value="builtin" className="mt-4">
                <BuiltinRecipeForm
                  readOnly={readOnly}
                  submitting={submitting}
                  recipe={recipe}
                  prefix={prefix}
                  position={position}
                  allowIpsInput={allowIpsInput}
                  basicAuthInput={basicAuthInput}
                  enableUriBlock={enableUriBlock}
                  uriBlockDryRun={uriBlockDryRun}
                  enableSecurityHeaders={enableSecurityHeaders}
                  rateMax={rateMax}
                  corsOrigin={corsOrigin}
                  authKind={authKind}
                  forwardAuthUrl={forwardAuthUrl}
                  enableAutoBan={enableAutoBan}
                  overwritePlugins={overwritePlugins}
                  saveAsTemplate={saveAsTemplate}
                  templateName={templateName}
                  templateDesc={templateDesc}
                  locationNames={locationNames}
                  selectedLocations={selectedLocations}
                  builtPlugins={builtPlugins}
                  onRecipeChange={handleRecipeChange}
                  onPrefixChange={(val) => {
                    setPrefixTouched(true);
                    setPrefix(val);
                  }}
                  onPositionChange={setPosition}
                  onAllowIpsChange={setAllowIpsInput}
                  onBasicAuthChange={setBasicAuthInput}
                  onEnableUriBlockChange={setEnableUriBlock}
                  onUriBlockDryRunChange={setUriBlockDryRun}
                  onEnableSecurityHeadersChange={setEnableSecurityHeaders}
                  onRateMaxChange={setRateMax}
                  onCorsOriginChange={setCorsOrigin}
                  onAuthKindChange={setAuthKind}
                  onForwardAuthUrlChange={setForwardAuthUrl}
                  onEnableAutoBanChange={setEnableAutoBan}
                  onOverwritePluginsChange={setOverwritePlugins}
                  onSaveAsTemplateChange={setSaveAsTemplate}
                  onTemplateNameChange={setTemplateName}
                  onTemplateDescChange={setTemplateDesc}
                  onSelectedLocationsChange={setSelectedLocations}
                  onToggleLocation={(loc, checked) =>
                    toggleLocation(
                      selectedLocations,
                      setSelectedLocations,
                      loc,
                      checked,
                    )
                  }
                  onCancel={() => handleOpenChange(false)}
                  onSubmit={handleApplyBuiltin}
                />
              </TabsContent>

              <TabsContent value="saved" className="mt-4">
                <SavedTemplatesTab
                  readOnly={readOnly}
                  submitting={submitting}
                  savedTemplates={savedTemplates}
                  selectedTemplate={selectedTemplate}
                  locationNames={locationNames}
                  mountLocations={mountLocations}
                  mountPosition={mountPosition}
                  newTplName={newTplName}
                  newTplDesc={newTplDesc}
                  newTplPlugins={newTplPlugins}
                  savePluginsKey={savePluginsKey}
                  existingPluginOptions={existingPluginOptions}
                  onSelectTemplate={setSelectedTemplateName}
                  onRequestDeleteTemplate={setDeleteTemplateTarget}
                  onMountPositionChange={setMountPosition}
                  onToggleMountLocation={(loc, checked) =>
                    toggleLocation(mountLocations, setMountLocations, loc, checked)
                  }
                  onMountSaved={() => void handleMountSaved()}
                  onNewTplNameChange={setNewTplName}
                  onNewTplDescChange={setNewTplDesc}
                  onNewTplPluginsChange={setNewTplPlugins}
                  onSaveFromExisting={handleSaveFromExisting}
                />
              </TabsContent>
            </Tabs>
          </div>
        </DialogContent>
      </Dialog>
      <AlertDialog
        open={Boolean(deleteTemplateTarget)}
        onOpenChange={(nextOpen) => {
          if (!nextOpen && !submitting) {
            setDeleteTemplateTarget(null);
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{commonI18n("removeConfirm")}</AlertDialogTitle>
            <AlertDialogDescription>
              {deleteTemplateTarget
                ? `${deleteTemplateTarget} — ${commonI18n("removeTips")}`
                : commonI18n("removeTips")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="cursor-pointer" disabled={submitting}>
              {commonI18n("cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              className="cursor-pointer"
              disabled={submitting || !deleteTemplateTarget}
              onClick={() => {
                if (deleteTemplateTarget) {
                  void handleDeleteTemplate(deleteTemplateTarget);
                }
              }}
            >
              {commonI18n("remove")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <AlertDialog
        open={discardConfirmOpen}
        onOpenChange={setDiscardConfirmOpen}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("discardChangesTitle", {
                defaultValue: "Discard unsaved changes?",
              })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("discardChangesDesc", {
                defaultValue: "Closing now will discard your unsaved edits.",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="cursor-pointer">
              {commonI18n("cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="cursor-pointer"
              onClick={() => {
                setDiscardConfirmOpen(false);
                resetDialogState(defaultLocations);
                setOpen(false);
              }}
            >
              {commonI18n("confirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
