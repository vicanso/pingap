import {
  encodeBasicAuthCredential,
  normalizeUpstreamAddressInput,
} from "./config-relations.ts";
import type {
  BatchUpsertOp,
  ConfigDiffResult,
  QuickSitePayload,
  Server,
} from "../states/config.ts";
import type { ConfigData } from "./sites.ts";

export type QuickSiteScenario =
  | "proxy"
  | "static"
  | "spa_api"
  | "auth_app"
  | "docker"
  | "ws_grpc"
  | "lan_only"
  | "local_dev";

export type QuickSiteTlsMode = "none" | "acme" | "local_ca" | "custom";

export interface WizardFormBaseline {
  scenario: QuickSiteScenario;
  name: string;
  domainsInput: string;
  upstreamsInput: string;
  dirPath: string;
  spaFallback: boolean;
  autoIndex: boolean;
  apiPath: string;
  stripApiPrefix: boolean;
  authType: "basic_auth" | "forward_auth";
  basicAuthAccounts: string;
  forwardAuthUrl: string;
  realtimeMode: "websocket" | "grpc_web";
  lanAllowIps: string;
  path: string;
  serverMode: "new" | "existing";
  existingServer: string;
  addr: string;
  tlsMode: QuickSiteTlsMode;
  tlsCert: string;
  tlsKey: string;
  enableProxyHeaders: boolean;
  enableCompression: boolean;
  enableSecurityHeaders: boolean;
}

export const DEFAULT_LAN_ALLOW_IPS =
  "127.0.0.1, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16";

export function splitCommaList(value: string): string[] {
  return value
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

export function suggestSiteName(domainsInput: string): string {
  const first = splitCommaList(domainsInput)[0] || "";
  if (!first) {
    return "";
  }
  const stripped = first.replace(/^\*\./, "").replace(/^www\./i, "");
  const firstLabel = stripped.split(".")[0] || stripped;
  return firstLabel
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

export function normalizeUpstreamsList(raw: string): {
  items: string[];
  cleaned: boolean;
} {
  let cleaned = false;
  const items = splitCommaList(raw)
    .map((entry) => {
      const result = normalizeUpstreamAddressInput(entry);
      if (result.cleanedScheme) {
        cleaned = true;
      }
      return result.addr;
    })
    .filter((entry) => entry.length > 0);
  return { items, cleaned };
}

export function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function decodeBase64Utf8Pure(encoded: string): string {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

export function parseBasicAuthAccountLine(raw: string): string | null {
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
    const decoded = decodeBase64Utf8Pure(trimmed);
    return encodeBasicAuthCredential(decoded) ? trimmed : null;
  } catch {
    return null;
  }
}

export function toDiagnosticsTestPath(rawPath: string): string {
  const trimmed = rawPath.trim() || "/";
  if (trimmed.startsWith("=")) {
    return trimmed.slice(1).trim() || "/";
  }
  if (trimmed.startsWith("~")) {
    return "/";
  }
  return trimmed;
}

export function buildWizardBaseline(overrides?: {
  name?: string;
  upstreams?: string;
  domains?: string;
  scenario?: QuickSiteScenario;
  defaultScenario?: QuickSiteScenario;
  existingServers?: string[];
}): WizardFormBaseline {
  const effectiveScenario =
    overrides?.scenario ?? overrides?.defaultScenario ?? "proxy";
  const isLocalDev = effectiveScenario === "local_dev";
  return {
    scenario: effectiveScenario,
    name: overrides?.name ?? (isLocalDev ? "app" : ""),
    domainsInput: overrides?.domains ?? (isLocalDev ? "app.localhost" : ""),
    upstreamsInput:
      overrides?.upstreams ?? (isLocalDev ? "127.0.0.1:5173" : ""),
    dirPath: "",
    spaFallback: true,
    autoIndex: false,
    apiPath: "/api/",
    stripApiPrefix: false,
    authType: "basic_auth",
    basicAuthAccounts: "",
    forwardAuthUrl: "",
    realtimeMode: "websocket",
    lanAllowIps: DEFAULT_LAN_ALLOW_IPS,
    path: "/",
    serverMode: "new",
    existingServer: overrides?.existingServers?.[0] || "",
    addr: isLocalDev ? "127.0.0.1:8443" : "",
    tlsMode: isLocalDev ? "local_ca" : "none",
    tlsCert: "",
    tlsKey: "",
    enableProxyHeaders: true,
    enableCompression: !isLocalDev,
    enableSecurityHeaders: true,
  };
}

export interface WizardScenarioTransitionPatch {
  scenario: QuickSiteScenario;
  domainsInput?: string;
  name?: string;
  upstreamsInput?: string;
  addr?: string;
  tlsMode?: QuickSiteTlsMode;
  clearPreflight?: boolean;
  enableCompression?: boolean;
  enableProxyHeaders?: boolean;
}

export function applyWizardScenarioTransition(
  current: {
    scenario: QuickSiteScenario;
    domainsInput: string;
    name: string;
    nameTouched: boolean;
    upstreamsInput: string;
    addr: string;
    tlsMode: QuickSiteTlsMode;
  },
  nextId: QuickSiteScenario,
  defaults?: {
    initialName?: string;
    initialUpstreams?: string;
    initialDomains?: string;
  },
): WizardScenarioTransitionPatch {
  const patch: WizardScenarioTransitionPatch = { scenario: nextId };
  if (nextId === "local_dev") {
    if (!current.domainsInput.trim()) {
      patch.domainsInput = "app.localhost";
      if (!current.nameTouched && !current.name.trim()) {
        patch.name = "app";
      }
    }
    if (!current.upstreamsInput.trim()) {
      patch.upstreamsInput = "127.0.0.1:5173";
    }
    const trimmedAddr = current.addr.trim();
    if (
      !trimmedAddr ||
      trimmedAddr === "0.0.0.0:80" ||
      trimmedAddr === "0.0.0.0:443"
    ) {
      patch.addr = "127.0.0.1:8443";
    }
    patch.tlsMode = "local_ca";
    patch.clearPreflight = true;
    patch.enableCompression = false;
    patch.enableProxyHeaders = true;
    return patch;
  }

  if (current.scenario === "local_dev") {
    const domainUntouched = current.domainsInput.trim() === "app.localhost";
    if (domainUntouched) {
      patch.domainsInput = defaults?.initialDomains ?? "";
    }
    if (
      !current.nameTouched &&
      current.name.trim() === "app" &&
      (domainUntouched || !current.domainsInput.trim())
    ) {
      patch.name = defaults?.initialName ?? "";
    }
    if (current.upstreamsInput.trim() === "127.0.0.1:5173") {
      patch.upstreamsInput = defaults?.initialUpstreams ?? "";
    }
    if (current.addr.trim() === "127.0.0.1:8443") {
      patch.addr = "";
    }
    if (current.tlsMode === "local_ca") {
      patch.tlsMode = "none";
      patch.clearPreflight = true;
    }
    patch.enableCompression = true;
  }
  return patch;
}

export function isWizardFormDirty(
  current: WizardFormBaseline,
  baseline: WizardFormBaseline,
  hasSavedInfo: boolean,
): boolean {
  if (hasSavedInfo) {
    return false;
  }
  return (
    current.scenario !== baseline.scenario ||
    current.name !== baseline.name ||
    current.domainsInput !== baseline.domainsInput ||
    current.upstreamsInput !== baseline.upstreamsInput ||
    current.dirPath !== baseline.dirPath ||
    current.spaFallback !== baseline.spaFallback ||
    current.autoIndex !== baseline.autoIndex ||
    current.apiPath !== baseline.apiPath ||
    current.stripApiPrefix !== baseline.stripApiPrefix ||
    current.authType !== baseline.authType ||
    current.basicAuthAccounts !== baseline.basicAuthAccounts ||
    current.forwardAuthUrl !== baseline.forwardAuthUrl ||
    current.realtimeMode !== baseline.realtimeMode ||
    current.lanAllowIps !== baseline.lanAllowIps ||
    current.path !== baseline.path ||
    current.serverMode !== baseline.serverMode ||
    (current.serverMode === "existing" &&
      current.existingServer !== baseline.existingServer) ||
    current.addr !== baseline.addr ||
    current.tlsMode !== baseline.tlsMode ||
    current.tlsCert !== baseline.tlsCert ||
    current.tlsKey !== baseline.tlsKey ||
    current.enableProxyHeaders !== baseline.enableProxyHeaders ||
    current.enableCompression !== baseline.enableCompression ||
    current.enableSecurityHeaders !== baseline.enableSecurityHeaders
  );
}

export function resolveEffectiveWizardAddr(
  addr: string,
  tlsMode: QuickSiteTlsMode,
  scenario: QuickSiteScenario,
): string {
  const trimmed = addr.trim();
  if (trimmed) {
    return trimmed;
  }
  if (tlsMode === "none") {
    return "0.0.0.0:80";
  }
  return scenario === "local_dev" ? "127.0.0.1:8443" : "0.0.0.0:443";
}

export function resolveBatchRestartState(
  batchResult: Pick<ConfigDiffResult, "restart_required" | "left_for_restart">,
  createdServer: string,
  isNewServer: boolean,
): {
  restartRequired: boolean;
  restartItems: string[];
  shouldMarkPendingRestart: boolean;
} {
  const items = (batchResult.left_for_restart || [])
    .map((item) => item.trim())
    .filter(Boolean);
  const fallbackItems =
    items.length > 0
      ? items
      : isNewServer && createdServer
        ? [`server:${createdServer}`]
        : [];
  const restartRequired =
    Boolean(batchResult.restart_required) ||
    fallbackItems.length > 0 ||
    isNewServer;
  const shouldMarkPendingRestart =
    restartRequired &&
    !batchResult.restart_required &&
    (batchResult.left_for_restart?.length ?? 0) === 0;
  return {
    restartRequired,
    restartItems: fallbackItems,
    shouldMarkPendingRestart,
  };
}

export function checkQuickSiteNameCollisions(
  config: Pick<
    ConfigData,
    "locations" | "plugins" | "upstreams" | "certificates" | "servers"
  >,
  params: {
    trimmedName: string;
    scenario: QuickSiteScenario;
    tlsMode: QuickSiteTlsMode;
    serverMode: "new" | "existing";
    existingServer?: string;
    enableCompression: boolean;
    enableSecurityHeaders: boolean;
  },
): boolean {
  const { trimmedName, scenario } = params;
  const needsDirectory = scenario === "static" || scenario === "spa_api";
  return [
    Boolean(config.locations?.[trimmedName]),
    needsDirectory && Boolean(config.plugins?.[`${trimmedName}-static`]),
    scenario === "spa_api" &&
      (Boolean(config.locations?.[`${trimmedName}-api`]) ||
        Boolean(config.upstreams?.[`${trimmedName}-api`])),
    scenario !== "static" &&
      scenario !== "spa_api" &&
      Boolean(config.upstreams?.[trimmedName]),
    scenario === "auth_app" && Boolean(config.plugins?.[`${trimmedName}-auth`]),
    scenario === "lan_only" &&
      Boolean(config.plugins?.[`${trimmedName}-lan-allow`]),
    params.enableCompression &&
      Boolean(config.plugins?.[`${trimmedName}-compression`]),
    params.enableSecurityHeaders &&
      Boolean(config.plugins?.[`${trimmedName}-security-headers`]),
    params.tlsMode !== "none" && Boolean(config.certificates?.[trimmedName]),
    (params.serverMode !== "existing" || !params.existingServer) &&
      Boolean(config.servers?.[trimmedName]),
  ].some(Boolean);
}

export function buildQuickSitePreviewItems(params: {
  scenario: QuickSiteScenario;
  effectiveName: string;
  effectiveAddr: string;
  authType: "basic_auth" | "forward_auth";
  tlsMode: QuickSiteTlsMode;
  enableCompression: boolean;
  enableSecurityHeaders: boolean;
  serverMode: "new" | "existing";
  existingServer?: string;
  attachServerLabel?: string;
}): string[] {
  const { scenario, effectiveName, effectiveAddr } = params;
  const items: string[] = [];
  if (scenario === "static") {
    items.push(`Plugin: ${effectiveName}-static`);
    items.push(`Location: ${effectiveName}`);
  } else if (scenario === "spa_api") {
    items.push(`Plugin: ${effectiveName}-static`);
    items.push(`Location: ${effectiveName} (SPA)`);
    items.push(`Upstream: ${effectiveName}-api`);
    items.push(`Location: ${effectiveName}-api`);
  } else {
    items.push(`Upstream: ${effectiveName}`);
    items.push(`Location: ${effectiveName}`);
  }
  if (scenario === "auth_app") {
    items.push(`Plugin: ${effectiveName}-auth (${params.authType})`);
  }
  if (scenario === "lan_only") {
    items.push(`Plugin: ${effectiveName}-lan-allow (ip_restriction)`);
  }
  if (params.tlsMode === "local_ca") {
    items.push(`Certificate: ${effectiveName} (Local CA)`);
  } else if (params.tlsMode !== "none") {
    items.push(`Certificate: ${effectiveName}`);
  }
  if (params.enableCompression) {
    items.push(`Plugin: ${effectiveName}-compression`);
  }
  if (params.enableSecurityHeaders) {
    items.push(`Plugin: ${effectiveName}-security-headers`);
  }
  if (params.serverMode === "existing" && params.existingServer) {
    items.push(
      params.attachServerLabel ??
        `Server (attach): ${params.existingServer}`,
    );
  } else {
    items.push(`Server: ${effectiveName} (${effectiveAddr})`);
  }
  return items;
}

export function buildQuickSiteCommonPluginUpserts(
  trimmedName: string,
  options: { enableCompression: boolean; enableSecurityHeaders: boolean },
): { upserts: BatchUpsertOp[]; pluginNames: string[] } {
  const upserts: BatchUpsertOp[] = [];
  const pluginNames: string[] = [];
  if (options.enableCompression) {
    const compressionName = `${trimmedName}-compression`;
    upserts.push({
      category: "plugin",
      name: compressionName,
      config: {
        category: "compression",
        gzip_level: 6,
        br_level: 6,
        zstd_level: 3,
      },
    });
    pluginNames.push(compressionName);
  }
  if (options.enableSecurityHeaders) {
    const headersName = `${trimmedName}-security-headers`;
    upserts.push({
      category: "plugin",
      name: headersName,
      config: {
        category: "response_headers",
        preset: "security",
      },
    });
    pluginNames.push(headersName);
  }
  return { upserts, pluginNames };
}

export function buildQuickSiteTlsAndServerUpserts(params: {
  trimmedName: string;
  domains: string[];
  locationsToMount: string[];
  tlsMode: QuickSiteTlsMode;
  tlsCert?: string;
  tlsKey?: string;
  serverMode: "new" | "existing";
  existingServer?: string;
  existingServerConfig?: Partial<Server>;
  effectiveAddr: string;
}): { upserts: BatchUpsertOp[]; createdServer: string } {
  const ops: BatchUpsertOp[] = [];
  const hasTls = params.tlsMode !== "none";
  if (params.tlsMode === "acme") {
    ops.push({
      category: "certificate",
      name: params.trimmedName,
      config: {
        domains: params.domains.join(","),
        acme: "lets_encrypt",
      },
    });
  } else if (params.tlsMode === "local_ca") {
    ops.push({
      category: "certificate",
      name: params.trimmedName,
      config: {
        domains: params.domains.join(","),
        local_ca: true,
      },
    });
  } else if (params.tlsMode === "custom") {
    ops.push({
      category: "certificate",
      name: params.trimmedName,
      config: {
        ...(params.domains.length > 0
          ? { domains: params.domains.join(",") }
          : {}),
        tls_cert: (params.tlsCert || "").trim(),
        tls_key: (params.tlsKey || "").trim(),
      },
    });
  }

  let createdServer = params.trimmedName;
  if (params.serverMode === "existing" && params.existingServer) {
    createdServer = params.existingServer;
    const existingSrv = params.existingServerConfig || {};
    ops.push({
      category: "server",
      name: params.existingServer,
      config: {
        ...existingSrv,
        locations: Array.from(
          new Set([
            ...(existingSrv.locations || []),
            ...params.locationsToMount,
          ]),
        ),
        ...(hasTls && existingSrv.global_certificates === undefined
          ? { global_certificates: true }
          : {}),
        ...(hasTls && existingSrv.enabled_h2 === undefined
          ? { enabled_h2: true }
          : {}),
      },
    });
  } else {
    ops.push({
      category: "server",
      name: params.trimmedName,
      config: {
        addr: params.effectiveAddr,
        access_log: "combined",
        locations: params.locationsToMount,
        ...(hasTls ? { global_certificates: true, enabled_h2: true } : {}),
      },
    });
  }
  return { upserts: ops, createdServer };
}

export function buildQuickSiteProxyPayload(params: {
  trimmedName: string;
  domains: string[];
  upstreams: string[];
  path: string;
  tlsMode: QuickSiteTlsMode;
  tlsCert?: string;
  tlsKey?: string;
  serverMode: "new" | "existing";
  existingServer?: string;
  effectiveAddr: string;
  enableProxyHeaders: boolean;
  enableCompression: boolean;
  enableSecurityHeaders: boolean;
}): QuickSitePayload {
  const payload: QuickSitePayload = {
    name: params.trimmedName,
    domains: params.domains,
    upstreams: params.upstreams,
    path: params.path.trim() || "/",
    tls_mode: params.tlsMode,
    enable_reverse_proxy_headers: params.enableProxyHeaders,
    enable_compression: params.enableCompression,
    enable_security_headers: params.enableSecurityHeaders,
  };
  if (params.serverMode === "existing" && params.existingServer) {
    payload.existing_server = params.existingServer;
  } else if (params.effectiveAddr) {
    payload.addr = params.effectiveAddr;
  }
  if (params.tlsMode === "custom") {
    payload.tls_cert = (params.tlsCert || "").trim();
    payload.tls_key = (params.tlsKey || "").trim();
  }
  return payload;
}

export function buildQuickSiteScenarioPlan(params: {
  scenario: Exclude<QuickSiteScenario, "proxy" | "local_dev">;
  trimmedName: string;
  domains: string[];
  path: string;
  dirPath: string;
  spaFallback: boolean;
  autoIndex: boolean;
  apiPath: string;
  stripApiPrefix: boolean;
  upstreams: string[];
  authType: "basic_auth" | "forward_auth";
  encodedBasicAuths: string[];
  forwardAuthUrl: string;
  realtimeMode: "websocket" | "grpc_web";
  allowIps: string[];
  tlsMode: QuickSiteTlsMode;
  tlsCert?: string;
  tlsKey?: string;
  serverMode: "new" | "existing";
  existingServer?: string;
  existingServerConfig?: Partial<Server>;
  effectiveAddr: string;
  enableProxyHeaders: boolean;
  enableCompression: boolean;
  enableSecurityHeaders: boolean;
}): {
  upserts: BatchUpsertOp[];
  createdServer: string;
  location: string;
  upstream: string;
  isStatic: boolean;
} {
  const { trimmedName, domains, scenario } = params;
  const { upserts: commonPluginUpserts, pluginNames: commonPlugins } =
    buildQuickSiteCommonPluginUpserts(trimmedName, {
      enableCompression: params.enableCompression,
      enableSecurityHeaders: params.enableSecurityHeaders,
    });
  const upserts: BatchUpsertOp[] = [...commonPluginUpserts];
  const hostField = domains.length > 0 ? { host: domains.join(",") } : {};
  const trimmedDirPath = params.dirPath.trim();

  if (scenario === "static") {
    const staticPluginName = `${trimmedName}-static`;
    upserts.push({
      category: "plugin",
      name: staticPluginName,
      config: {
        category: "directory",
        path: trimmedDirPath,
        index: "/index.html",
        autoindex: params.autoIndex,
        ...(params.spaFallback ? { fallback: "index.html" } : {}),
      },
    });
    upserts.push({
      category: "location",
      name: trimmedName,
      config: {
        path: params.path.trim() || "/",
        ...hostField,
        plugins: [...commonPlugins, staticPluginName],
      },
    });
    const { upserts: tlsAndServerOps, createdServer } =
      buildQuickSiteTlsAndServerUpserts({
        trimmedName,
        domains,
        locationsToMount: [trimmedName],
        tlsMode: params.tlsMode,
        tlsCert: params.tlsCert,
        tlsKey: params.tlsKey,
        serverMode: params.serverMode,
        existingServer: params.existingServer,
        existingServerConfig: params.existingServerConfig,
        effectiveAddr: params.effectiveAddr,
      });
    upserts.push(...tlsAndServerOps);
    return {
      upserts,
      createdServer,
      location: trimmedName,
      upstream: staticPluginName,
      isStatic: true,
    };
  }

  if (scenario === "spa_api") {
    const staticPluginName = `${trimmedName}-static`;
    const apiName = `${trimmedName}-api`;
    const effectiveApiPath = params.apiPath.trim() || "/api/";
    upserts.push({
      category: "plugin",
      name: staticPluginName,
      config: {
        category: "directory",
        path: trimmedDirPath,
        index: "/index.html",
        autoindex: params.autoIndex,
        ...(params.spaFallback ? { fallback: "index.html" } : {}),
      },
    });
    upserts.push({
      category: "upstream",
      name: apiName,
      config: {
        addrs: params.upstreams,
      },
    });
    upserts.push({
      category: "location",
      name: apiName,
      config: {
        path: effectiveApiPath,
        ...hostField,
        upstream: apiName,
        enable_reverse_proxy_headers: params.enableProxyHeaders,
        ...(params.stripApiPrefix
          ? {
              rewrite: `^${escapeRegExp(effectiveApiPath.replace(/\/$/, ""))}/(.*) /$1`,
            }
          : {}),
        ...(commonPlugins.length > 0 ? { plugins: commonPlugins } : {}),
      },
    });
    upserts.push({
      category: "location",
      name: trimmedName,
      config: {
        path: params.path.trim() || "/",
        ...hostField,
        plugins: [...commonPlugins, staticPluginName],
      },
    });
    const { upserts: tlsAndServerOps, createdServer } =
      buildQuickSiteTlsAndServerUpserts({
        trimmedName,
        domains,
        locationsToMount: [apiName, trimmedName],
        tlsMode: params.tlsMode,
        tlsCert: params.tlsCert,
        tlsKey: params.tlsKey,
        serverMode: params.serverMode,
        existingServer: params.existingServer,
        existingServerConfig: params.existingServerConfig,
        effectiveAddr: params.effectiveAddr,
      });
    upserts.push(...tlsAndServerOps);
    return {
      upserts,
      createdServer,
      location: trimmedName,
      upstream: apiName,
      isStatic: false,
    };
  }

  const upstreamPayload: Record<string, unknown> = {
    addrs: params.upstreams,
  };
  if (scenario === "docker") {
    upstreamPayload.discovery = "docker";
  } else if (scenario === "ws_grpc") {
    if (params.realtimeMode === "websocket") {
      upstreamPayload.h1_upgrade = "websocket_only";
      upstreamPayload.read_timeout = "5m";
      upstreamPayload.idle_timeout = "5m";
    } else {
      upstreamPayload.alpn = "H2";
    }
  }
  upserts.push({
    category: "upstream",
    name: trimmedName,
    config: upstreamPayload,
  });

  const locationPlugins: string[] = [];
  if (scenario === "auth_app") {
    const authPluginName = `${trimmedName}-auth`;
    if (params.authType === "basic_auth") {
      upserts.push({
        category: "plugin",
        name: authPluginName,
        config: {
          category: "basic_auth",
          authorizations: params.encodedBasicAuths,
          hide_credentials: true,
        },
      });
    } else {
      upserts.push({
        category: "plugin",
        name: authPluginName,
        config: {
          category: "forward_auth",
          auth_url: params.forwardAuthUrl.trim(),
        },
      });
    }
    locationPlugins.push(authPluginName);
  } else if (scenario === "lan_only") {
    const lanPluginName = `${trimmedName}-lan-allow`;
    upserts.push({
      category: "plugin",
      name: lanPluginName,
      config: {
        category: "ip_restriction",
        type: "allow",
        ip_list: params.allowIps,
      },
    });
    locationPlugins.push(lanPluginName);
  }
  locationPlugins.push(...commonPlugins);

  upserts.push({
    category: "location",
    name: trimmedName,
    config: {
      path: params.path.trim() || "/",
      ...hostField,
      upstream: trimmedName,
      enable_reverse_proxy_headers: params.enableProxyHeaders,
      ...(scenario === "ws_grpc" && params.realtimeMode === "grpc_web"
        ? { grpc_web: true }
        : {}),
      ...(locationPlugins.length > 0 ? { plugins: locationPlugins } : {}),
    },
  });

  const { upserts: tlsAndServerOps, createdServer } =
    buildQuickSiteTlsAndServerUpserts({
      trimmedName,
      domains,
      locationsToMount: [trimmedName],
      tlsMode: params.tlsMode,
      tlsCert: params.tlsCert,
      tlsKey: params.tlsKey,
      serverMode: params.serverMode,
      existingServer: params.existingServer,
      existingServerConfig: params.existingServerConfig,
      effectiveAddr: params.effectiveAddr,
    });
  upserts.push(...tlsAndServerOps);

  return {
    upserts,
    createdServer,
    location: trimmedName,
    upstream: trimmedName,
    isStatic: false,
  };
}
