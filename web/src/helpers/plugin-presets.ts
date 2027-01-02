import type { PresetPluginDef } from "../states/config.ts";
import { parseBasicAuthAccountLine, splitCommaList } from "./quick-site.ts";

export { parseBasicAuthAccountLine };

export type BuiltinRecipe =
  | "access_list"
  | "hardening"
  | "api_guard"
  | "static_perf"
  | "auth_app"
  | "lan_allowlist";

export interface SavedPresetTemplate {
  name: string;
  description?: string;
  plugin_names: string[];
  plugins: PresetPluginDef[];
  created_at?: number;
}

export interface PresetDialogBaseline {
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

export const DEFAULT_PREFIX_BY_RECIPE: Record<BuiltinRecipe, string> = {
  access_list: "acl",
  hardening: "hardening",
  api_guard: "api-guard",
  static_perf: "static-opt",
  auth_app: "auth-app",
  lan_allowlist: "lan-only",
};

export const DEFAULT_PRESET_ALLOW_IPS =
  "127.0.0.1, 10.0.0.0/8, 192.168.0.0/16";

export const LAN_ALLOWLIST_DEFAULT_IPS =
  "127.0.0.1, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16";

function sameStringList(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((item, idx) => item === b[idx]);
}

export function parseSavedTemplates(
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

export function buildPresetBaseline(
  defaultLocations: string[],
): PresetDialogBaseline {
  return {
    recipe: "access_list",
    prefix: "acl",
    allowIpsInput: DEFAULT_PRESET_ALLOW_IPS,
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

export function isPresetDialogDirty(
  current: PresetDialogBaseline,
  baseline: PresetDialogBaseline,
): boolean {
  return (
    current.recipe !== baseline.recipe ||
    current.prefix !== baseline.prefix ||
    current.allowIpsInput !== baseline.allowIpsInput ||
    current.basicAuthInput !== baseline.basicAuthInput ||
    current.enableUriBlock !== baseline.enableUriBlock ||
    current.uriBlockDryRun !== baseline.uriBlockDryRun ||
    current.enableSecurityHeaders !== baseline.enableSecurityHeaders ||
    current.rateMax !== baseline.rateMax ||
    current.corsOrigin !== baseline.corsOrigin ||
    current.authKind !== baseline.authKind ||
    current.forwardAuthUrl !== baseline.forwardAuthUrl ||
    current.enableAutoBan !== baseline.enableAutoBan ||
    current.overwritePlugins !== baseline.overwritePlugins ||
    current.saveAsTemplate !== baseline.saveAsTemplate ||
    current.templateName !== baseline.templateName ||
    current.templateDesc !== baseline.templateDesc ||
    !sameStringList(current.selectedLocations, baseline.selectedLocations) ||
    current.position !== baseline.position ||
    !sameStringList(current.mountLocations, baseline.mountLocations) ||
    current.mountPosition !== baseline.mountPosition ||
    current.newTplName !== baseline.newTplName ||
    current.newTplDesc !== baseline.newTplDesc ||
    !sameStringList(current.newTplPlugins, baseline.newTplPlugins)
  );
}

export function applyPresetRecipeDefaults(
  next: BuiltinRecipe,
  prefixTouched: boolean,
): {
  recipe: BuiltinRecipe;
  prefix?: string;
  enableUriBlock?: boolean;
  allowIpsInput?: string;
} {
  return {
    recipe: next,
    ...(!prefixTouched ? { prefix: DEFAULT_PREFIX_BY_RECIPE[next] } : {}),
    ...(next === "hardening" ? { enableUriBlock: true } : {}),
    ...(next === "lan_allowlist"
      ? { allowIpsInput: LAN_ALLOWLIST_DEFAULT_IPS }
      : {}),
  };
}

export function buildPresetRecipePlugins(input: {
  recipe: BuiltinRecipe;
  prefix: string;
  templateName?: string;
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
}): PresetPluginDef[] {
  const defs: PresetPluginDef[] = [];
  const pfx =
    input.prefix.trim() ||
    input.templateName?.trim() ||
    DEFAULT_PREFIX_BY_RECIPE[input.recipe];

  if (input.recipe === "access_list") {
    if (input.enableUriBlock) {
      defs.push({
        name: `${pfx}-uri-block`,
        config: {
          category: "uri_block",
          presets: ["common"],
          status: 404,
          message: "Not Found",
          dry_run: input.uriBlockDryRun,
        },
      });
    }
    const ips = splitCommaList(input.allowIpsInput);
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
    const auths = input.basicAuthInput
      .split(/\n+/)
      .map(parseBasicAuthAccountLine)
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
    if (input.enableSecurityHeaders) {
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

  if (input.recipe === "lan_allowlist") {
    const ips = splitCommaList(input.allowIpsInput);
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
    if (input.enableSecurityHeaders) {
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

  if (input.recipe === "auth_app") {
    if (input.authKind === "basic_auth") {
      const auths = input.basicAuthInput
        .split(/\n+/)
        .map(parseBasicAuthAccountLine)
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
    } else if (input.forwardAuthUrl.trim()) {
      defs.push({
        name: `${pfx}-forward-auth`,
        config: {
          category: "forward_auth",
          auth_url: input.forwardAuthUrl.trim(),
        },
      });
    }
    if (input.enableSecurityHeaders) {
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

  if (input.recipe === "hardening") {
    defs.push({
      name: `${pfx}-uri-block`,
      config: {
        category: "uri_block",
        presets: ["common"],
        status: 404,
        message: "Not Found",
        dry_run: input.uriBlockDryRun,
      },
    });
    if (input.enableAutoBan) {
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
          dry_run: input.uriBlockDryRun,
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
        max: Math.max(1, Number(input.rateMax) || 120),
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

  if (input.recipe === "api_guard") {
    defs.push({
      name: `${pfx}-rate-limit`,
      config: {
        category: "limit",
        type: "rate",
        mode: "exact",
        tag: "ip",
        max: Math.max(1, Number(input.rateMax) || 120),
        interval: "1m",
      },
    });
    defs.push({
      name: `${pfx}-cors`,
      config: {
        category: "cors",
        allow_origin: input.corsOrigin.trim() || "*",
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
}

export type PresetValidationErrorKey =
  | "prefixRequired"
  | "templateNameRequired"
  | "lanAllowIpsRequired"
  | "authBasicRequired"
  | "authBasicInvalid"
  | "authForwardUrlRequired"
  | "accessListEmpty";

export function validateBuiltinPresetSubmission(input: {
  prefix: string;
  saveAsTemplate: boolean;
  templateName: string;
  recipe: BuiltinRecipe;
  allowIpsInput: string;
  authKind: "basic_auth" | "forward_auth";
  basicAuthInput: string;
  forwardAuthUrl: string;
  builtPluginsCount: number;
}): PresetValidationErrorKey | null {
  if (!input.prefix.trim() && (!input.saveAsTemplate || !input.templateName.trim())) {
    return "prefixRequired";
  }
  if (input.saveAsTemplate && !input.templateName.trim()) {
    return "templateNameRequired";
  }
  if (
    input.recipe === "lan_allowlist" &&
    splitCommaList(input.allowIpsInput).length === 0
  ) {
    return "lanAllowIpsRequired";
  }
  if (input.recipe === "auth_app") {
    if (input.authKind === "basic_auth") {
      const rawLines = input.basicAuthInput
        .split(/\n+/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0);
      if (rawLines.length === 0) {
        return "authBasicRequired";
      }
      if (rawLines.some((line) => !parseBasicAuthAccountLine(line))) {
        return "authBasicInvalid";
      }
    } else if (!input.forwardAuthUrl.trim()) {
      return "authForwardUrlRequired";
    }
  }
  if (input.recipe === "access_list") {
    const rawLines = input.basicAuthInput
      .split(/\n+/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    if (rawLines.some((line) => !parseBasicAuthAccountLine(line))) {
      return "authBasicInvalid";
    }
  }
  if (input.builtPluginsCount === 0) {
    return "accessListEmpty";
  }
  return null;
}
