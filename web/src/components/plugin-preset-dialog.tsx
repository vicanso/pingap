import React, { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Layers, LoaderCircle, ShieldCheck, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import { useI18n } from "@/i18n";
import useBasicState from "@/states/basic";
import useConfigState, {
  type ApplyPluginPresetPayload,
  type PresetPluginDef,
} from "@/states/config";
import { encodeBasicAuthCredential } from "@/helpers/config-relations";
import { decodeBase64Utf8, formatError } from "@/helpers/util";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";

type BuiltinRecipe =
  | "access_list"
  | "hardening"
  | "api_guard"
  | "static_perf"
  | "auth_app"
  | "lan_allowlist";

interface SavedPresetTemplate {
  name: string;
  description?: string;
  plugin_names: string[];
  plugins: PresetPluginDef[];
  created_at?: number;
}

interface PluginPresetDialogProps {
  defaultLocations?: string[];
  variant?: "default" | "outline";
  size?: "default" | "sm";
  triggerLabel?: string;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  hideTrigger?: boolean;
}

function splitTokens(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function parseBasicAuthLine(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  if (trimmed.includes(":")) {
    return encodeBasicAuthCredential(trimmed);
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed) || trimmed.length % 4 !== 0) {
    return null;
  }
  try {
    const decoded = decodeBase64Utf8(trimmed);
    return encodeBasicAuthCredential(decoded) ? trimmed : null;
  } catch {
    return null;
  }
}

function parseSavedTemplates(
  storages?: Record<
    string,
    {
      category: string;
      value: string;
      remark?: string;
      created_at?: number;
    }
  >,
): SavedPresetTemplate[] {
  if (!storages) {
    return [];
  }
  const templates: SavedPresetTemplate[] = [];
  for (const name of Object.keys(storages).sort()) {
    const item = storages[name];
    if (item?.category !== "plugin_preset") {
      continue;
    }
    try {
      const parsed = JSON.parse(item.value) as {
        description?: string;
        plugin_names?: unknown;
        plugins?: unknown;
      };
      const pluginNames = Array.isArray(parsed.plugin_names)
        ? parsed.plugin_names.filter(
            (v): v is string => typeof v === "string" && v.length > 0,
          )
        : [];
      const plugins = Array.isArray(parsed.plugins)
        ? (parsed.plugins as PresetPluginDef[]).filter(
            (p) =>
              p &&
              typeof p.name === "string" &&
              typeof p.config === "object" &&
              p.config !== null,
          )
        : [];
      templates.push({
        name,
        description: parsed.description || item.remark,
        plugin_names: pluginNames,
        plugins,
        created_at: item.created_at,
      });
    } catch {
      templates.push({
        name,
        description: item.remark,
        plugin_names: [],
        plugins: [],
        created_at: item.created_at,
      });
    }
  }
  return templates;
}

const DEFAULT_PREFIX_BY_RECIPE: Record<BuiltinRecipe, string> = {
  access_list: "acl",
  hardening: "hardening",
  api_guard: "api-guard",
  static_perf: "static-opt",
  auth_app: "auth-app",
  lan_allowlist: "lan-only",
};

const DEFAULT_ALLOW_IPS = "127.0.0.1, 10.0.0.0/8, 192.168.0.0/16";

interface PresetDialogBaseline {
  recipe: BuiltinRecipe;
  prefix: string;
  allowIpsInput: string;
  basicAuthInput: string;
  enableUriBlock: boolean;
  uriBlockDryRun: boolean;
  enableSecurityHeaders: boolean;
  rateMax: string;
  corsOrigin: string;
  authKind: "basic_auth" | "forward_auth";
  forwardAuthUrl: string;
  enableAutoBan: boolean;
  overwritePlugins: boolean;
  saveAsTemplate: boolean;
  templateName: string;
  templateDesc: string;
  selectedLocations: string[];
  position: "prepend" | "append";
  mountLocations: string[];
  mountPosition: "prepend" | "append";
  newTplName: string;
  newTplDesc: string;
  newTplPlugins: string[];
}

function sameStringList(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((item, idx) => item === b[idx]);
}

function buildPresetBaseline(defaultLocations: string[]): PresetDialogBaseline {
  return {
    recipe: "access_list",
    prefix: "acl",
    allowIpsInput: DEFAULT_ALLOW_IPS,
    basicAuthInput: "",
    enableUriBlock: false,
    uriBlockDryRun: true,
    enableSecurityHeaders: true,
    rateMax: "120",
    corsOrigin: "*",
    authKind: "basic_auth",
    forwardAuthUrl: "",
    enableAutoBan: false,
    overwritePlugins: false,
    saveAsTemplate: false,
    templateName: "",
    templateDesc: "",
    selectedLocations: [...defaultLocations],
    position: "prepend",
    mountLocations: [...defaultLocations],
    mountPosition: "prepend",
    newTplName: "",
    newTplDesc: "",
    newTplPlugins: [],
  };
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

  // Built-in recipe state
  const [recipe, setRecipe] = useState<BuiltinRecipe>("access_list");
  const [prefix, setPrefix] = useState("acl");
  const [prefixTouched, setPrefixTouched] = useState(false);
  const [allowIpsInput, setAllowIpsInput] = useState(DEFAULT_ALLOW_IPS);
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

  // Saved template tab state
  const [selectedTemplateName, setSelectedTemplateName] = useState("");
  const [mountLocations, setMountLocations] =
    useState<string[]>(defaultLocations);
  const [mountPosition, setMountPosition] = useState<"prepend" | "append">(
    "prepend",
  );
  const [newTplName, setNewTplName] = useState("");
  const [newTplDesc, setNewTplDesc] = useState("");
  const [newTplPlugins, setNewTplPlugins] = useState<string[]>([]);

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

  const hasUnsavedChanges = useMemo(() => {
    return (
      recipe !== baseline.recipe ||
      prefix !== baseline.prefix ||
      allowIpsInput !== baseline.allowIpsInput ||
      basicAuthInput !== baseline.basicAuthInput ||
      enableUriBlock !== baseline.enableUriBlock ||
      uriBlockDryRun !== baseline.uriBlockDryRun ||
      enableSecurityHeaders !== baseline.enableSecurityHeaders ||
      rateMax !== baseline.rateMax ||
      corsOrigin !== baseline.corsOrigin ||
      authKind !== baseline.authKind ||
      forwardAuthUrl !== baseline.forwardAuthUrl ||
      enableAutoBan !== baseline.enableAutoBan ||
      overwritePlugins !== baseline.overwritePlugins ||
      saveAsTemplate !== baseline.saveAsTemplate ||
      templateName !== baseline.templateName ||
      templateDesc !== baseline.templateDesc ||
      !sameStringList(selectedLocations, baseline.selectedLocations) ||
      position !== baseline.position ||
      !sameStringList(mountLocations, baseline.mountLocations) ||
      mountPosition !== baseline.mountPosition ||
      newTplName !== baseline.newTplName ||
      newTplDesc !== baseline.newTplDesc ||
      !sameStringList(newTplPlugins, baseline.newTplPlugins)
    );
  }, [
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
  ]);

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
    setRecipe(next);
    if (!prefixTouched) {
      setPrefix(DEFAULT_PREFIX_BY_RECIPE[next]);
    }
    if (next === "hardening") {
      setEnableUriBlock(true);
    }
    if (next === "lan_allowlist") {
      setAllowIpsInput(
        "127.0.0.1, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16",
      );
    }
  };

  const effectivePrefix =
    prefix.trim() || templateName.trim() || DEFAULT_PREFIX_BY_RECIPE[recipe];

  const builtPlugins = useMemo((): PresetPluginDef[] => {
    const defs: PresetPluginDef[] = [];
    const pfx = effectivePrefix;
    if (recipe === "access_list") {
      if (enableUriBlock) {
        defs.push({
          name: `${pfx}-uri-block`,
          config: {
            category: "uri_block",
            presets: ["common"],
            status: 404,
            message: "Not Found",
            dry_run: uriBlockDryRun,
          },
        });
      }
      const ips = splitTokens(allowIpsInput);
      if (ips.length > 0) {
        defs.push({
          name: `${pfx}-ip-allow`,
          config: {
            category: "ip_restriction",
            type: "allow",
            ip_list: ips,
          },
        });
      }
      const auths = basicAuthInput
        .split(/\n+/)
        .map(parseBasicAuthLine)
        .filter((v): v is string => Boolean(v));
      if (auths.length > 0) {
        defs.push({
          name: `${pfx}-basic-auth`,
          config: {
            category: "basic_auth",
            authorizations: auths,
            hide_credentials: true,
          },
        });
      }
      if (enableSecurityHeaders) {
        defs.push({
          name: `${pfx}-security-headers`,
          config: {
            category: "response_headers",
            preset: "security",
            always: true,
          },
        });
      }
      return defs;
    }

    if (recipe === "lan_allowlist") {
      const ips = splitTokens(allowIpsInput);
      if (ips.length > 0) {
        defs.push({
          name: `${pfx}-ip-allow`,
          config: {
            category: "ip_restriction",
            type: "allow",
            ip_list: ips,
          },
        });
      }
      if (enableSecurityHeaders) {
        defs.push({
          name: `${pfx}-security-headers`,
          config: {
            category: "response_headers",
            preset: "security",
            always: true,
          },
        });
      }
      return defs;
    }

    if (recipe === "auth_app") {
      if (authKind === "basic_auth") {
        const auths = basicAuthInput
          .split(/\n+/)
          .map(parseBasicAuthLine)
          .filter((v): v is string => Boolean(v));
        if (auths.length > 0) {
          defs.push({
            name: `${pfx}-basic-auth`,
            config: {
              category: "basic_auth",
              authorizations: auths,
              hide_credentials: true,
            },
          });
        }
      } else if (forwardAuthUrl.trim()) {
        defs.push({
          name: `${pfx}-forward-auth`,
          config: {
            category: "forward_auth",
            auth_url: forwardAuthUrl.trim(),
          },
        });
      }
      if (enableSecurityHeaders) {
        defs.push({
          name: `${pfx}-security-headers`,
          config: {
            category: "response_headers",
            preset: "security",
            always: true,
          },
        });
      }
      return defs;
    }

    if (recipe === "hardening") {
      defs.push({
        name: `${pfx}-uri-block`,
        config: {
          category: "uri_block",
          presets: ["common"],
          status: 404,
          message: "Not Found",
          dry_run: uriBlockDryRun,
        },
      });
      if (enableAutoBan) {
        defs.push({
          name: `${pfx}-auto-ban`,
          config: {
            category: "auto_ban",
            ban_duration: "15m",
            window: "1m",
            max_errors: 20,
            error_statuses: "401,403,404",
            block_path_threshold: 1,
            block_paths: ["/.env", "/wp-admin", "/.git"],
            dry_run: uriBlockDryRun,
          },
        });
      }
      defs.push({
        name: `${pfx}-rate-limit`,
        config: {
          category: "limit",
          type: "rate",
          mode: "exact",
          tag: "ip",
          max: Math.max(1, Number(rateMax) || 120),
          interval: "1m",
        },
      });
      defs.push({
        name: `${pfx}-security-headers`,
        config: {
          category: "response_headers",
          preset: "security",
          always: true,
        },
      });
      return defs;
    }

    if (recipe === "api_guard") {
      defs.push({
        name: `${pfx}-rate-limit`,
        config: {
          category: "limit",
          type: "rate",
          mode: "exact",
          tag: "ip",
          max: Math.max(1, Number(rateMax) || 120),
          interval: "1m",
        },
      });
      defs.push({
        name: `${pfx}-cors`,
        config: {
          category: "cors",
          allow_origin: corsOrigin.trim() || "*",
          allow_methods: "GET, POST, PUT, PATCH, DELETE, OPTIONS",
          allow_headers: "Content-Type, Authorization",
          max_age: "1h",
        },
      });
      defs.push({
        name: `${pfx}-security-headers`,
        config: {
          category: "response_headers",
          preset: "security",
          always: true,
        },
      });
      return defs;
    }

    defs.push({
      name: `${pfx}-compression`,
      config: {
        category: "compression",
        gzip_level: 6,
        br_level: 6,
        zstd_level: 3,
      },
    });
    defs.push({
      name: `${pfx}-security-headers`,
      config: {
        category: "response_headers",
        preset: "security",
        always: true,
      },
    });
    return defs;
  }, [
    recipe,
    effectivePrefix,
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
  ]);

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
    if (!prefix.trim() && (!saveAsTemplate || !templateName.trim())) {
      toast.error(presetI18n("prefixRequired"));
      return;
    }
    if (saveAsTemplate && !templateName.trim()) {
      toast.error(presetI18n("templateNameRequired"));
      return;
    }
    if (recipe === "lan_allowlist" && splitTokens(allowIpsInput).length === 0) {
      toast.error(presetI18n("lanAllowIpsRequired"));
      return;
    }
    if (recipe === "auth_app") {
      if (authKind === "basic_auth") {
        const rawLines = basicAuthInput
          .split(/\n+/)
          .map((line) => line.trim())
          .filter((line) => line.length > 0);
        if (rawLines.length === 0) {
          toast.error(presetI18n("authBasicRequired"));
          return;
        }
        if (rawLines.some((line) => !parseBasicAuthLine(line))) {
          toast.error(presetI18n("authBasicInvalid"));
          return;
        }
      } else if (!forwardAuthUrl.trim()) {
        toast.error(presetI18n("authForwardUrlRequired"));
        return;
      }
    }
    if (recipe === "access_list") {
      const rawLines = basicAuthInput
        .split(/\n+/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0);
      if (rawLines.some((line) => !parseBasicAuthLine(line))) {
        toast.error(presetI18n("authBasicInvalid"));
        return;
      }
    }
    if (builtPlugins.length === 0) {
      toast.error(presetI18n("accessListEmpty"));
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
                <form onSubmit={handleApplyBuiltin} className="space-y-4">
                  <div className="space-y-2">
                    <Label>{presetI18n("builtinSelectLabel")}</Label>
                    <div className="grid gap-2 sm:grid-cols-2">
                      {(
                        [
                          [
                            "access_list",
                            presetI18n("recipeAccessList"),
                            presetI18n("recipeAccessListDesc"),
                          ],
                          [
                            "hardening",
                            presetI18n("recipeHardening"),
                            presetI18n("recipeHardeningDesc"),
                          ],
                          [
                            "api_guard",
                            presetI18n("recipeApiGuard"),
                            presetI18n("recipeApiGuardDesc"),
                          ],
                          [
                            "static_perf",
                            presetI18n("recipeStaticPerf"),
                            presetI18n("recipeStaticPerfDesc"),
                          ],
                          [
                            "auth_app",
                            presetI18n("recipeAuthApp"),
                            presetI18n("recipeAuthAppDesc"),
                          ],
                          [
                            "lan_allowlist",
                            presetI18n("recipeLanAllowlist"),
                            presetI18n("recipeLanAllowlistDesc"),
                          ],
                        ] as const
                      ).map(([key, title, desc]) => (
                        <button
                          key={key}
                          type="button"
                          aria-pressed={recipe === key}
                          onClick={() => handleRecipeChange(key)}
                          className={`min-w-0 cursor-pointer rounded-md border p-2.5 text-left transition-[border-color,background-color,transform] duration-150 ease-out active:scale-[0.98] ${
                            recipe === key
                              ? "border-primary bg-primary/5"
                              : "border-border hover:bg-accent/50"
                          }`}
                        >
                          <p className="min-w-0 break-words text-sm font-medium">
                            {title}
                          </p>
                          <p className="mt-0.5 min-w-0 break-words text-xs text-muted-foreground">
                            {desc}
                          </p>
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1.5">
                      <Label htmlFor="preset-prefix">
                        {presetI18n("prefixLabel")}
                      </Label>
                      <Input
                        id="preset-prefix"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="machine"
                        value={prefix}
                        onChange={(e) => {
                          setPrefixTouched(true);
                          setPrefix(e.target.value);
                        }}
                        placeholder={presetI18n("prefixPlaceholder")}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label>{presetI18n("positionLabel")}</Label>
                      <Select
                        value={position}
                        onValueChange={(v) =>
                          setPosition(v as "prepend" | "append")
                        }
                      >
                        <SelectTrigger className="w-full">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="prepend">
                            {presetI18n("positionPrepend")}
                          </SelectItem>
                          <SelectItem value="append">
                            {presetI18n("positionAppend")}
                          </SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>

                  {(recipe === "access_list" || recipe === "lan_allowlist") && (
                    <div className="space-y-3">
                      <div className="space-y-1.5">
                        <Label htmlFor="preset-ips">
                          {presetI18n("allowIpsLabel")}
                        </Label>
                        <Textarea
                          id="preset-ips"
                          rows={2}
                          autoCapitalize="none"
                          autoCorrect="off"
                          spellCheck={false}
                          className="machine"
                          value={allowIpsInput}
                          onChange={(e) => setAllowIpsInput(e.target.value)}
                          placeholder={presetI18n("allowIpsPlaceholder")}
                        />
                      </div>
                      {recipe === "access_list" && (
                        <div className="space-y-1.5">
                          <Label htmlFor="preset-auth">
                            {presetI18n("basicAuthLabel")}
                          </Label>
                          <Textarea
                            id="preset-auth"
                            rows={2}
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            className="machine"
                            value={basicAuthInput}
                            onChange={(e) => setBasicAuthInput(e.target.value)}
                            placeholder={presetI18n("basicAuthPlaceholder")}
                          />
                          <p className="text-xs text-muted-foreground">
                            {presetI18n("basicAuthHint")}
                          </p>
                        </div>
                      )}
                      <div className="flex items-center justify-between gap-3">
                        <Label
                          htmlFor="preset-sec-hdr"
                          className="cursor-pointer font-normal"
                        >
                          {presetI18n("enableSecurityHeadersLabel")}
                        </Label>
                        <Switch
                          id="preset-sec-hdr"
                          checked={enableSecurityHeaders}
                          onCheckedChange={setEnableSecurityHeaders}
                        />
                      </div>
                      {recipe === "access_list" && (
                        <div className="flex items-center justify-between gap-3">
                          <Label
                            htmlFor="preset-uri-blk"
                            className="cursor-pointer font-normal"
                          >
                            {presetI18n("enableUriBlockLabel")}
                          </Label>
                          <Switch
                            id="preset-uri-blk"
                            checked={enableUriBlock}
                            onCheckedChange={setEnableUriBlock}
                          />
                        </div>
                      )}
                    </div>
                  )}

                  {recipe === "auth_app" && (
                    <div className="space-y-3">
                      <div className="space-y-1.5">
                        <Label>{presetI18n("authTypeLabel")}</Label>
                        <Select
                          value={authKind}
                          onValueChange={(v) =>
                            setAuthKind(v as "basic_auth" | "forward_auth")
                          }
                        >
                          <SelectTrigger className="w-full">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="basic_auth">
                              basic_auth
                            </SelectItem>
                            <SelectItem value="forward_auth">
                              forward_auth
                            </SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      {authKind === "basic_auth" ? (
                        <div className="space-y-1.5">
                          <Label htmlFor="preset-auth-app">
                            {presetI18n("basicAuthLabel")}
                          </Label>
                          <Textarea
                            id="preset-auth-app"
                            rows={2}
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            className="machine"
                            value={basicAuthInput}
                            onChange={(e) => setBasicAuthInput(e.target.value)}
                            placeholder={presetI18n("basicAuthPlaceholder")}
                          />
                          <p className="text-xs text-muted-foreground">
                            {presetI18n("basicAuthHint")}
                          </p>
                        </div>
                      ) : (
                        <div className="space-y-1.5">
                          <Label htmlFor="preset-forward-url">
                            {presetI18n("forwardAuthUrlLabel")}
                          </Label>
                          <Input
                            id="preset-forward-url"
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            className="machine"
                            value={forwardAuthUrl}
                            onChange={(e) => setForwardAuthUrl(e.target.value)}
                            placeholder="http://127.0.0.1:4180/oauth2/auth"
                          />
                        </div>
                      )}
                      <div className="flex items-center justify-between gap-3">
                        <Label
                          htmlFor="preset-auth-sec-hdr"
                          className="cursor-pointer font-normal"
                        >
                          {presetI18n("enableSecurityHeadersLabel")}
                        </Label>
                        <Switch
                          id="preset-auth-sec-hdr"
                          checked={enableSecurityHeaders}
                          onCheckedChange={setEnableSecurityHeaders}
                        />
                      </div>
                    </div>
                  )}

                  {recipe === "hardening" && (
                    <div className="flex items-center justify-between gap-3">
                      <Label
                        htmlFor="preset-autoban"
                        className="cursor-pointer font-normal"
                      >
                        {presetI18n("enableAutoBanLabel")}
                      </Label>
                      <Switch
                        id="preset-autoban"
                        checked={enableAutoBan}
                        onCheckedChange={setEnableAutoBan}
                      />
                    </div>
                  )}

                  {(recipe === "hardening" || recipe === "api_guard") && (
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div className="space-y-1.5">
                        <Label htmlFor="preset-rate">
                          {presetI18n("rateMaxLabel")}
                        </Label>
                        <Input
                          id="preset-rate"
                          type="number"
                          min={1}
                          value={rateMax}
                          onChange={(e) => setRateMax(e.target.value)}
                        />
                      </div>
                      {recipe === "api_guard" && (
                        <div className="space-y-1.5">
                          <Label htmlFor="preset-cors">
                            {presetI18n("corsOriginLabel")}
                          </Label>
                          <Input
                            id="preset-cors"
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            className="machine"
                            value={corsOrigin}
                            onChange={(e) => setCorsOrigin(e.target.value)}
                          />
                        </div>
                      )}
                    </div>
                  )}

                  {((recipe === "access_list" && enableUriBlock) ||
                    recipe === "hardening") && (
                    <div className="flex items-center justify-between gap-3">
                      <Label
                        htmlFor="preset-dry-run"
                        className="cursor-pointer font-normal"
                      >
                        {presetI18n("uriBlockDryRunLabel")}
                      </Label>
                      <Switch
                        id="preset-dry-run"
                        checked={uriBlockDryRun}
                        onCheckedChange={setUriBlockDryRun}
                      />
                    </div>
                  )}

                  <div className="flex items-center justify-between gap-3">
                    <Label
                      htmlFor="preset-overwrite"
                      className="cursor-pointer font-normal"
                    >
                      {presetI18n("overwritePluginsLabel")}
                    </Label>
                    <Switch
                      id="preset-overwrite"
                      checked={overwritePlugins}
                      onCheckedChange={setOverwritePlugins}
                    />
                  </div>

                  <Separator />

                  <div className="space-y-2.5">
                    <div className="flex items-center justify-between gap-3">
                      <Label
                        htmlFor="preset-save-tpl"
                        className="cursor-pointer font-medium"
                      >
                        {presetI18n("saveAsTemplateLabel")}
                      </Label>
                      <Switch
                        id="preset-save-tpl"
                        checked={saveAsTemplate}
                        onCheckedChange={setSaveAsTemplate}
                      />
                    </div>
                    {saveAsTemplate && (
                      <div className="grid gap-3 sm:grid-cols-2">
                        <div className="space-y-1.5">
                          <Label htmlFor="preset-tpl-name">
                            {presetI18n("templateNameLabel")}
                          </Label>
                          <Input
                            id="preset-tpl-name"
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            className="machine"
                            value={templateName}
                            onChange={(e) => setTemplateName(e.target.value)}
                            placeholder={presetI18n("templateNamePlaceholder")}
                          />
                        </div>
                        <div className="space-y-1.5">
                          <Label htmlFor="preset-tpl-desc">
                            {presetI18n("templateDescLabel")}
                          </Label>
                          <Input
                            id="preset-tpl-desc"
                            value={templateDesc}
                            onChange={(e) => setTemplateDesc(e.target.value)}
                            placeholder={presetI18n("templateDescPlaceholder")}
                          />
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <Label>{presetI18n("locationsLabel")}</Label>
                      {locationNames.length > 0 && (
                        <div className="flex items-center gap-2 text-xs">
                          <button
                            type="button"
                            className="cursor-pointer text-primary hover:underline"
                            onClick={() => setSelectedLocations(locationNames)}
                          >
                            {presetI18n("selectAll")}
                          </button>
                          <button
                            type="button"
                            className="cursor-pointer text-muted-foreground hover:underline"
                            onClick={() => setSelectedLocations([])}
                          >
                            {presetI18n("clearAll")}
                          </button>
                        </div>
                      )}
                    </div>
                    {locationNames.length === 0 ? (
                      <p className="text-xs text-muted-foreground">
                        {presetI18n("noLocations")}
                      </p>
                    ) : (
                      <div className="grid max-h-32 grid-cols-2 gap-1.5 overflow-y-auto overscroll-contain rounded-md border border-border p-2 sm:grid-cols-3">
                        {locationNames.map((loc) => (
                          <label
                            key={loc}
                            className="flex min-w-0 cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs hover:bg-accent/50"
                          >
                            <Checkbox
                              checked={selectedLocations.includes(loc)}
                              onCheckedChange={(checked) =>
                                toggleLocation(
                                  selectedLocations,
                                  setSelectedLocations,
                                  loc,
                                  checked === true,
                                )
                              }
                            />
                            <span
                              className="machine min-w-0 truncate"
                              title={loc}
                            >
                              {loc}
                            </span>
                          </label>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="rounded-md border border-border bg-muted/40 px-3 py-2.5">
                    <p className="mb-1.5 text-xs font-medium text-muted-foreground">
                      {presetI18n("previewPluginsLabel")}
                    </p>
                    <div className="flex flex-wrap gap-1.5">
                      {builtPlugins.map((item) => (
                        <Badge
                          key={item.name}
                          variant="secondary"
                          className="machine min-w-0 max-w-full font-normal"
                        >
                          <span
                            className="min-w-0 truncate"
                            title={`${item.name} (${String(item.config.category)})`}
                          >
                            {item.name} ({String(item.config.category)})
                          </span>
                        </Badge>
                      ))}
                    </div>
                  </div>

                  <DialogFooter>
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => handleOpenChange(false)}
                      disabled={submitting}
                    >
                      {commonI18n("cancel")}
                    </Button>
                    <Button type="submit" disabled={submitting || readOnly}>
                      {submitting && (
                        <LoaderCircle className="size-4 animate-spin" />
                      )}
                      {presetI18n("applySubmit")}
                    </Button>
                  </DialogFooter>
                </form>
              </TabsContent>

              <TabsContent value="saved" className="mt-4 space-y-4">
                {savedTemplates.length === 0 ? (
                  <div className="rounded-md border border-dashed border-border p-4 text-sm text-muted-foreground">
                    {presetI18n("savedEmpty")}
                  </div>
                ) : (
                  <div className="space-y-3">
                    <div className="max-h-48 space-y-2 overflow-y-auto overscroll-contain">
                      {savedTemplates.map((tpl) => {
                        const active = selectedTemplate?.name === tpl.name;
                        return (
                          <div
                            key={tpl.name}
                            className={`flex items-start justify-between gap-3 rounded-md border p-2.5 transition-colors ${
                              active
                                ? "border-primary bg-primary/5"
                                : "border-border hover:bg-accent/40"
                            }`}
                          >
                            <button
                              type="button"
                              aria-pressed={active}
                              className="min-w-0 flex-1 cursor-pointer text-left"
                              onClick={() => setSelectedTemplateName(tpl.name)}
                            >
                              <p className="min-w-0 break-words text-sm font-medium">
                                {tpl.name}
                              </p>
                              {tpl.description && (
                                <p className="mt-0.5 min-w-0 break-words text-xs text-muted-foreground">
                                  {tpl.description}
                                </p>
                              )}
                              <div className="mt-1.5 flex flex-wrap gap-1">
                                {tpl.plugin_names.map((p) => (
                                  <Badge
                                    key={p}
                                    variant="secondary"
                                    className="machine min-w-0 max-w-full text-[11px] font-normal"
                                  >
                                    <span
                                      className="min-w-0 truncate"
                                      title={p}
                                    >
                                      {p}
                                    </span>
                                  </Badge>
                                ))}
                              </div>
                            </button>
                            {!readOnly && (
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                disabled={submitting}
                                aria-label={`${commonI18n("remove")} ${tpl.name}`}
                                className="size-7 shrink-0 cursor-pointer text-muted-foreground hover:text-destructive"
                                onClick={() =>
                                  setDeleteTemplateTarget(tpl.name)
                                }
                              >
                                <Trash2 className="size-3.5" />
                              </Button>
                            )}
                          </div>
                        );
                      })}
                    </div>

                    {selectedTemplate && (
                      <div className="space-y-3 rounded-md border border-border p-3">
                        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                          <p className="min-w-0 break-words text-sm font-medium">
                            {presetI18n("mountTitle")}: {selectedTemplate.name}
                          </p>
                          <Select
                            value={mountPosition}
                            onValueChange={(v) =>
                              setMountPosition(v as "prepend" | "append")
                            }
                          >
                            <SelectTrigger className="h-9 w-full text-xs sm:h-8 sm:w-64 sm:shrink-0 sm:data-[size=default]:h-8">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value="prepend">
                                {presetI18n("positionPrepend")}
                              </SelectItem>
                              <SelectItem value="append">
                                {presetI18n("positionAppend")}
                              </SelectItem>
                            </SelectContent>
                          </Select>
                        </div>
                        {locationNames.length > 0 && (
                          <div className="grid max-h-28 grid-cols-2 gap-1.5 overflow-y-auto overscroll-contain rounded border border-border p-2 sm:grid-cols-3">
                            {locationNames.map((loc) => (
                              <label
                                key={loc}
                                className="flex min-w-0 cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs hover:bg-accent/50"
                              >
                                <Checkbox
                                  checked={mountLocations.includes(loc)}
                                  onCheckedChange={(checked) =>
                                    toggleLocation(
                                      mountLocations,
                                      setMountLocations,
                                      loc,
                                      checked === true,
                                    )
                                  }
                                />
                                <span
                                  className="machine min-w-0 truncate"
                                  title={loc}
                                >
                                  {loc}
                                </span>
                              </label>
                            ))}
                          </div>
                        )}
                        <div className="flex justify-end">
                          <Button
                            type="button"
                            disabled={
                              submitting ||
                              readOnly ||
                              mountLocations.length === 0
                            }
                            onClick={handleMountSaved}
                          >
                            {submitting && (
                              <LoaderCircle className="size-4 animate-spin" />
                            )}
                            {presetI18n("mountSubmit")}
                          </Button>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                <Separator />

                <form onSubmit={handleSaveFromExisting} className="space-y-3">
                  <div>
                    <p className="text-sm font-medium">
                      {presetI18n("createFromExistingTitle")}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {presetI18n("createFromExistingHint")}
                    </p>
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1.5">
                      <Label htmlFor="existing-tpl-name">
                        {presetI18n("templateNameLabel")}
                      </Label>
                      <Input
                        id="existing-tpl-name"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="machine"
                        value={newTplName}
                        onChange={(e) => setNewTplName(e.target.value)}
                        placeholder={presetI18n("templateNamePlaceholder")}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="existing-tpl-desc">
                        {presetI18n("templateDescLabel")}
                      </Label>
                      <Input
                        id="existing-tpl-desc"
                        value={newTplDesc}
                        onChange={(e) => setNewTplDesc(e.target.value)}
                        placeholder={presetI18n("templateDescPlaceholder")}
                      />
                    </div>
                  </div>
                  <div className="space-y-1.5">
                    <Label>{presetI18n("selectPluginsLabel")}</Label>
                    <div className="grid max-h-32 grid-cols-2 gap-1.5 overflow-y-auto overscroll-contain rounded-md border border-border p-2 sm:grid-cols-3">
                      {existingPluginNames.map((name) => (
                        <label
                          key={name}
                          className="flex min-w-0 cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs hover:bg-accent/50"
                        >
                          <Checkbox
                            checked={newTplPlugins.includes(name)}
                            onCheckedChange={(checked) =>
                              toggleLocation(
                                newTplPlugins,
                                setNewTplPlugins,
                                name,
                                checked === true,
                              )
                            }
                          />
                          <span
                            className="machine min-w-0 truncate"
                            title={name}
                          >
                            {name}
                          </span>
                        </label>
                      ))}
                    </div>
                  </div>
                  <DialogFooter>
                    <Button
                      type="submit"
                      variant="secondary"
                      disabled={submitting || readOnly}
                    >
                      {submitting && (
                        <LoaderCircle className="size-4 animate-spin" />
                      )}
                      {presetI18n("saveTemplateOnlySubmit")}
                    </Button>
                  </DialogFooter>
                </form>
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
