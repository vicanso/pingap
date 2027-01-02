import {
  CERTIFICATES,
  HOME,
  LOCATIONS,
  PLUGINS,
  SERVERS,
  STORAGES,
  STREAMS,
  UPSTREAMS,
} from "../route-paths.ts";
import { getLocationMountedServers } from "./config-relations.ts";
import type {
  CertificateInfo,
  Location,
  Server,
} from "../states/config.ts";
import type { BasicInfoData } from "./onboarding.ts";
import type {
  ConfigData,
  DerivedSite,
  SiteEditDefaults,
  SiteTlsMode,
} from "./sites.ts";

// ---------- Locations helpers ----------

export function samplePathFromLocation(rawPath?: string): string {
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

export function filterLocationNames(
  config: Pick<ConfigData, "servers" | "locations">,
  allLocations: string[],
  query: string,
  serverFilter: string | null,
): string[] {
  const effectiveServerFilter =
    serverFilter && config.servers?.[serverFilter] ? serverFilter : null;
  const normalizedQuery = query.trim().toLowerCase();
  return allLocations.filter((name) => {
    const loc = config.locations?.[name];
    const mounted = getLocationMountedServers(config as ConfigData, name);
    if (effectiveServerFilter && !mounted.includes(effectiveServerFilter)) {
      return false;
    }
    if (!normalizedQuery) {
      return true;
    }
    return [
      name,
      loc?.host || "",
      loc?.path || "",
      loc?.upstream || "",
      mounted.join(" "),
      (loc?.plugins || []).join(" "),
    ]
      .join(" ")
      .toLowerCase()
      .includes(normalizedQuery);
  });
}

export function resolveActiveLocationName({
  isCompact,
  currentLocation,
  newLocation,
  filteredLocations,
}: {
  isCompact: boolean;
  currentLocation: string;
  newLocation: string;
  filteredLocations: string[];
}): string {
  if (isCompact) {
    return currentLocation;
  }
  if (currentLocation === newLocation) {
    return newLocation;
  }
  if (currentLocation && filteredLocations.includes(currentLocation)) {
    return currentLocation;
  }
  return filteredLocations[0] || "";
}

// ---------- Upstreams helpers ----------

export function hasPort443(addrs?: string[]): boolean {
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

export function deriveSniFromUpstream(addrs?: string[], host?: string): string {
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

// ---------- Sites UI helpers ----------

export interface SiteEditDraft {
  key: string;
  targetLocation: string;
  domainsInput: string;
  path: string;
  upstreamAddrsInput: string;
  cleanedUrls: boolean;
  tlsMode: SiteTlsMode;
  existingCertName: string;
  tlsCert: string;
  tlsKey: string;
  enableCompression: boolean;
  enableSecurityHeaders: boolean;
  enableAutoBan: boolean;
  dirty?: boolean;
}

export function siteNeedsAttention(
  site: DerivedSite,
  nowMs = Date.now(),
): boolean {
  if (site.healthTone === "down" || site.healthTone === "degraded") {
    return true;
  }
  if (site.certificate) {
    if (!site.certificate.valid) {
      return true;
    }
    if (typeof site.certificate.notAfter === "number") {
      const days = Math.floor(
        (site.certificate.notAfter - nowMs / 1000) / 86400,
      );
      if (days <= 30) {
        return true;
      }
    }
  }
  if (site.servers.some((s) => s.tls) && !site.certificate) {
    return true;
  }
  return false;
}

export function siteMatchesKeyword(
  site: DerivedSite,
  keyword: string,
  config: Pick<ConfigData, "plugins">,
): boolean {
  if (!keyword) {
    return true;
  }
  const normalized = keyword.trim().toLowerCase();
  if (!normalized) {
    return true;
  }
  const haystack: string[] = [
    site.id,
    ...site.domains,
    ...site.servers.flatMap((s) => [s.name, s.addr]),
    ...site.locations.flatMap((l) => [
      l.name,
      l.path,
      l.upstream,
      ...l.plugins,
    ]),
    ...site.upstreams.flatMap((u) => [u.name, ...u.addrs]),
  ];
  if (site.certificate) {
    haystack.push(site.certificate.name, site.certificate.mode);
  }
  for (const loc of site.locations) {
    for (const pluginName of loc.plugins) {
      const pluginConf = config.plugins?.[pluginName];
      if (pluginConf && typeof pluginConf.category === "string") {
        haystack.push(pluginConf.category);
      }
      if (pluginConf && typeof pluginConf.path === "string") {
        haystack.push(pluginConf.path);
      }
    }
  }
  return haystack.some((item) => item.toLowerCase().includes(normalized));
}

export function resolveNextFocusedSiteName(
  focusedName: string,
  savedDomains?: string[],
  editingSite?: Pick<DerivedSite, "isCatchAll" | "id"> | null,
): { action: "keep" | "clear" | "set"; nextName?: string } {
  if (!focusedName || !savedDomains) {
    return { action: "keep" };
  }
  const focusedLower = focusedName.toLowerCase();
  if (savedDomains.length === 0) {
    if (
      !(
        editingSite?.isCatchAll &&
        editingSite.id.toLowerCase() === focusedLower
      )
    ) {
      return { action: "clear" };
    }
    return { action: "keep" };
  }
  const nextIdLower = [...savedDomains].sort().join(",").toLowerCase();
  const stillMatches =
    nextIdLower === focusedLower ||
    savedDomains.some((d) => d.toLowerCase() === focusedLower);
  if (!stillMatches) {
    return { action: "set", nextName: savedDomains[0] };
  }
  return { action: "keep" };
}

export function buildSiteEditDraft(
  key: string,
  defaults: SiteEditDefaults,
  existingCertNames: string[],
): SiteEditDraft {
  return {
    key,
    targetLocation: defaults.targetLocation,
    domainsInput: defaults.domains.join(", "),
    path: defaults.path,
    upstreamAddrsInput: defaults.upstreamAddrs.join(", "),
    cleanedUrls: false,
    tlsMode: defaults.tlsMode,
    existingCertName: defaults.existingCertName || existingCertNames[0] || "",
    tlsCert: defaults.tlsCert,
    tlsKey: defaults.tlsKey,
    enableCompression: defaults.enableCompression,
    enableSecurityHeaders: defaults.enableSecurityHeaders,
    enableAutoBan: defaults.enableAutoBan,
    dirty: false,
  };
}

export function isSiteDraftDirty(
  draft: Pick<
    SiteEditDraft,
    | "domainsInput"
    | "path"
    | "upstreamAddrsInput"
    | "tlsMode"
    | "existingCertName"
    | "tlsCert"
    | "tlsKey"
    | "enableCompression"
    | "enableSecurityHeaders"
    | "enableAutoBan"
  >,
  baselineDefaults: SiteEditDefaults,
  existingCertNames: string[],
): boolean {
  const baselineDomains = baselineDefaults.domains.join(", ");
  const baselineUpstreams = baselineDefaults.upstreamAddrs.join(", ");
  const baselineExistingCert =
    baselineDefaults.existingCertName || existingCertNames[0] || "";
  return (
    draft.domainsInput.trim() !== baselineDomains.trim() ||
    draft.path.trim() !== baselineDefaults.path.trim() ||
    draft.upstreamAddrsInput.trim() !== baselineUpstreams.trim() ||
    draft.tlsMode !== baselineDefaults.tlsMode ||
    (draft.tlsMode === "existing" &&
      draft.existingCertName !== baselineExistingCert) ||
    (draft.tlsMode === "custom" &&
      (draft.tlsCert.trim() !== baselineDefaults.tlsCert.trim() ||
        draft.tlsKey.trim() !== baselineDefaults.tlsKey.trim())) ||
    draft.enableCompression !== baselineDefaults.enableCompression ||
    draft.enableSecurityHeaders !== baselineDefaults.enableSecurityHeaders ||
    draft.enableAutoBan !== baselineDefaults.enableAutoBan
  );
}

export function areSiteDraftsEqual(
  a: SiteEditDraft,
  b: SiteEditDraft,
): boolean {
  return (
    a.key === b.key &&
    a.targetLocation === b.targetLocation &&
    a.domainsInput === b.domainsInput &&
    a.path === b.path &&
    a.upstreamAddrsInput === b.upstreamAddrsInput &&
    a.cleanedUrls === b.cleanedUrls &&
    a.tlsMode === b.tlsMode &&
    a.existingCertName === b.existingCertName &&
    a.tlsCert === b.tlsCert &&
    a.tlsKey === b.tlsKey &&
    a.enableCompression === b.enableCompression &&
    a.enableSecurityHeaders === b.enableSecurityHeaders &&
    a.enableAutoBan === b.enableAutoBan &&
    Boolean(a.dirty) === Boolean(b.dirty)
  );
}

// ---------- Home dashboard helpers ----------

export function isSafePortalUrl(raw: string): boolean {
  const trimmed = raw.trim();
  return (
    trimmed.startsWith("https://") ||
    trimmed.startsWith("http://") ||
    (trimmed.startsWith("/") && !trimmed.startsWith("//"))
  );
}

export interface HomeSummaryEntry {
  name: string;
  value: string;
  link: string;
  nameClass?: string;
  valueTone?: "warn" | "down";
  valueTitle?: string;
}

export type HomeEntityStatusTone = "ok" | "warn" | "down" | "neutral";

export interface HomeCoreEntityRow {
  key: string;
  name: string;
  type: string;
  summary: string;
  statusText: string;
  statusTone: HomeEntityStatusTone;
  link: string;
}

export interface HomeAlertItem {
  key: string;
  tone: "warn" | "down";
  name: string;
  message: string;
  to: string;
  title?: string;
}

export interface HomeStageSummary {
  key: "listen" | "route" | "pool" | "origin";
  label: string;
  value: string;
  unit: string;
  detail: string;
  detailTone?: "ok" | "warn" | "down" | "muted";
  to: string;
}

export interface HomePathHealth {
  up: number;
  total: number;
  ticks: boolean[];
}

export interface HomeDashboardLabels {
  stageListen: string;
  stageListenUnit: string;
  stageListenWithStreams: (servers: number, streams: number) => string;
  stageRoute: string;
  stageRouteUnit: string;
  stagePool: string;
  stagePoolUnit: string;
  stageOrigin: string;
  stageOriginUnit: string;
  stageOriginUnitPlain: string;
  stageOriginAllUp: string;
  stageEmpty: string;
  poolsDegraded: (count: number) => string;
  poolsHealthy: string;
  noHealthChecks: string;
  backendsDown: (count: number) => string;
  expiresOn: (date: string) => string;
  certExpired: (days: number) => string;
  certExpiresToday: string;
  certExpiring: (days: number) => string;
  upstreamAllDown: (total: number) => string;
  upstreamDegraded: (healthy: number, total: number) => string;
  abnormalExitUnknown: string;
  abnormalExitPanic: (pid: number, started: string, panic: string) => string;
  abnormalExit: (pid: number, started: string) => string;
  entityStatusListening: string;
  entityStatusEnabled: string;
  entityStatusUnmounted: string;
  entityStatusHealthy: (healthy: number, total: number) => string;
  entityStatusValid: string;
  entityStatusReady: string;
}

const utf8Encoder = new TextEncoder();

function locationWeight(location: Location): number {
  if (location.weight !== undefined && location.weight !== null) {
    return location.weight;
  }
  let weight = 0;
  const path = location.path || "";
  const pathBytes = utf8Encoder.encode(path).length;
  if (pathBytes > 1) {
    if (path.startsWith("=")) {
      weight += 1024;
    } else if (path.startsWith("~")) {
      weight += 256;
    } else {
      weight += 512;
    }
    weight += Math.min(pathBytes, 64);
  }
  if (location.host) {
    const existsRegex = location.host
      .split(",")
      .some((host) => host.startsWith("~"));
    if (!existsRegex) {
      weight += 128;
    } else {
      weight += utf8Encoder.encode(location.host).length;
    }
  }
  return weight;
}

function locationPredicateCount(location: Location): number {
  const hasItems = (items?: string[]) =>
    Array.isArray(items) && items.some((item) => item.trim().length > 0);
  return (
    Number(hasItems(location.match_methods)) +
    Number(hasItems(location.match_headers)) +
    Number(hasItems(location.match_query)) +
    Number(hasItems(location.match_cookies))
  );
}

function compareLocationPriority(a?: Location, b?: Location): number {
  const weightDiff =
    (b ? locationWeight(b) : -1) - (a ? locationWeight(a) : -1);
  if (weightDiff !== 0) {
    return weightDiff;
  }
  return (
    (b ? locationPredicateCount(b) : 0) - (a ? locationPredicateCount(a) : 0)
  );
}

function formatUtcOrLocalDate(valueSec: number): string {
  const date = new Date(valueSec * 1000);
  const pad = (n: number) => n.toString().padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

export function deriveHomeDashboardStagesAndAlerts({
  config,
  basicInfo,
  certificateInfos,
  uiMode,
  labels,
  nowMs = Date.now(),
}: {
  config: ConfigData;
  basicInfo: Pick<
    BasicInfoData,
    "upstream_healthy_status" | "abnormal_exit"
  >;
  certificateInfos: Record<string, CertificateInfo>;
  uiMode: "simple" | "pro";
  labels: HomeDashboardLabels;
  nowMs?: number;
}): {
  serverSummary: HomeSummaryEntry[];
  streamSummary: HomeSummaryEntry[];
  locationSummary: HomeSummaryEntry[];
  upstreamSummary: HomeSummaryEntry[];
  pluginSummary: HomeSummaryEntry[];
  certificateSummary: HomeSummaryEntry[];
  storageSummary: HomeSummaryEntry[];
  stages: HomeStageSummary[];
  health: HomePathHealth;
  alerts: HomeAlertItem[];
  hasMonitoredEntities: boolean;
  onlyAbnormalExit: boolean;
  coreEntities: HomeCoreEntityRow[];
  listenerBadges: string[];
} {
  const serverSummary: HomeSummaryEntry[] = Object.entries(
    config.servers || {},
  )
    .map(([name, value]) => ({
      name,
      link: `${SERVERS}?name=${encodeURIComponent(name)}`,
      value: (value as Server).addr,
    }))
    .sort((a, b) => a.name.localeCompare(b.name));

  const streamSummary: HomeSummaryEntry[] = Object.entries(
    config.streams || {},
  )
    .map(([name, value]) => ({
      name,
      link: `${STREAMS}?name=${encodeURIComponent(name)}`,
      value: value?.addr || "—",
    }))
    .sort((a, b) => a.name.localeCompare(b.name));

  const locationsMap = config.locations || {};
  const locationSummary: HomeSummaryEntry[] = Object.entries(locationsMap)
    .map(([name, value]) => ({
      name,
      link: `${LOCATIONS}?name=${encodeURIComponent(name)}`,
      value: [value.host, value.path || "/"].filter(Boolean).join(" "),
    }))
    .sort((a, b) =>
      compareLocationPriority(locationsMap[a.name], locationsMap[b.name]),
    );

  const upstreamSummary: HomeSummaryEntry[] = Object.entries(
    config.upstreams || {},
  )
    .map(([name, value]) => {
      const status = basicInfo.upstream_healthy_status?.[name];
      let nameClass = "";
      if (status) {
        if (status.healthy === 0) {
          nameClass = "text-down";
        } else if (status.healthy < status.total) {
          nameClass = "text-warn";
        }
      }
      return {
        name,
        nameClass,
        link: `${UPSTREAMS}?name=${encodeURIComponent(name)}`,
        value: value.addrs.map((addr) => addr.split(" ")[0]).join(", "),
      };
    })
    .sort((a, b) => a.name.localeCompare(b.name));

  const pluginSummary: HomeSummaryEntry[] = Object.entries(
    config.plugins || {},
  )
    .map(([name, value]) => ({
      name,
      link: `${PLUGINS}?name=${encodeURIComponent(name)}`,
      value: String(value.category || ""),
    }))
    .sort((a, b) => a.name.localeCompare(b.name));

  const certificateState = (notAfter: number) => {
    const days = Math.floor((notAfter - nowMs / 1000) / 86400);
    if (days > 30) {
      return undefined;
    }
    return {
      tone: (days <= 7 ? "down" : "warn") as "down" | "warn",
      message:
        days < 0
          ? labels.certExpired(Math.abs(days))
          : days === 0
            ? labels.certExpiresToday
            : labels.certExpiring(days),
    };
  };

  const certificateSummary: HomeSummaryEntry[] = Object.entries(
    config.certificates || {},
  )
    .map(([name, value]) => {
      const info = certificateInfos[name];
      const hasExpiry = Boolean(info?.not_after);
      const state = hasExpiry ? certificateState(info.not_after) : undefined;
      return {
        name,
        link: `${CERTIFICATES}?name=${encodeURIComponent(name)}`,
        value: hasExpiry
          ? labels.expiresOn(formatUtcOrLocalDate(info.not_after))
          : value.domains || info?.domains?.join(", ") || "",
        valueTone: state?.tone,
        valueTitle: state?.message,
      };
    })
    .sort((a, b) => a.name.localeCompare(b.name));

  const storageSummary: HomeSummaryEntry[] = Object.entries(
    config.storages || {},
  )
    .map(([name, value]) => ({
      name,
      link: `${STORAGES}?name=${encodeURIComponent(name)}`,
      value: value.category,
    }))
    .sort((a, b) => a.name.localeCompare(b.name));

  const statuses = Object.entries(
    basicInfo.upstream_healthy_status || {},
  ).sort(([a], [b]) => a.localeCompare(b));
  const health: HomePathHealth = { up: 0, total: 0, ticks: [] };
  let degradedPools = 0;
  statuses.forEach(([, status]) => {
    health.up += status.healthy;
    health.total += status.total;
    for (let i = 0; i < status.total; i += 1) {
      health.ticks.push(i < status.healthy);
    }
    if (status.healthy < status.total) {
      degradedPools += 1;
    }
  });
  const hasHealthChecks = statuses.length > 0;
  const backendsDown = health.total - health.up;
  const configuredBackends = upstreamSummary.length
    ? Object.values(config.upstreams || {}).reduce(
        (total, upstream) => total + upstream.addrs.length,
        0,
      )
    : 0;

  const ports = Array.from(
    new Set(
      [...serverSummary, ...streamSummary].flatMap((listener) =>
        listener.value
          .split(",")
          .map((addr) => addr.trim())
          .filter((addr) => addr && addr !== "—")
          .map((addr) =>
            addr.startsWith("unix:")
              ? "unix"
              : `:${addr.slice(addr.lastIndexOf(":") + 1)}`,
          ),
      ),
    ),
  );

  const hosts = Array.from(
    new Set(
      Object.values(locationsMap).flatMap((location) =>
        (location.host || "")
          .split(",")
          .map((host) => host.trim())
          .filter(Boolean),
      ),
    ),
  );
  const routeDetail = hosts.length
    ? hosts.slice(0, 2).join("  ") +
      (hosts.length > 2 ? `  +${hosts.length - 2}` : "")
    : locationSummary[0]?.value || labels.stageEmpty;

  const stages: HomeStageSummary[] = [
    {
      key: "listen",
      label: labels.stageListen,
      value: (serverSummary.length + streamSummary.length).toString(),
      unit:
        streamSummary.length > 0
          ? labels.stageListenWithStreams(
              serverSummary.length,
              streamSummary.length,
            )
          : labels.stageListenUnit,
      detail: ports.length ? ports.join(" ") : labels.stageEmpty,
      to:
        serverSummary.length === 0 && streamSummary.length > 0
          ? STREAMS
          : SERVERS,
    },
    {
      key: "route",
      label: labels.stageRoute,
      value: locationSummary.length.toString(),
      unit: labels.stageRouteUnit,
      detail: routeDetail,
      to: LOCATIONS,
    },
    {
      key: "pool",
      label: labels.stagePool,
      value: upstreamSummary.length.toString(),
      unit: labels.stagePoolUnit,
      detail: !upstreamSummary.length
        ? labels.stageEmpty
        : degradedPools > 0
          ? labels.poolsDegraded(degradedPools)
          : hasHealthChecks
            ? labels.poolsHealthy
            : labels.noHealthChecks,
      detailTone:
        degradedPools > 0
          ? "warn"
          : upstreamSummary.length > 0 && hasHealthChecks
            ? "ok"
            : "muted",
      to: UPSTREAMS,
    },
    {
      key: "origin",
      label: labels.stageOrigin,
      value: hasHealthChecks
        ? `${health.up}/${health.total}`
        : configuredBackends.toString(),
      unit: hasHealthChecks
        ? labels.stageOriginUnit
        : labels.stageOriginUnitPlain,
      detail: !hasHealthChecks
        ? labels.noHealthChecks
        : backendsDown > 0
          ? labels.backendsDown(backendsDown)
          : labels.stageOriginAllUp,
      detailTone:
        backendsDown > 0 ? "down" : hasHealthChecks ? "ok" : "muted",
      to: UPSTREAMS,
    },
  ];

  const alerts: HomeAlertItem[] = [];
  statuses.forEach(([name, status]) => {
    if (status.healthy >= status.total) {
      return;
    }
    alerts.push({
      key: `upstream-${name}`,
      tone: status.healthy === 0 ? "down" : "warn",
      name,
      message:
        status.healthy === 0
          ? labels.upstreamAllDown(status.total)
          : labels.upstreamDegraded(status.healthy, status.total),
      to: `${UPSTREAMS}?name=${encodeURIComponent(name)}`,
    });
  });
  Object.keys(certificateInfos).forEach((name) => {
    const notAfter = certificateInfos[name]?.not_after;
    if (!notAfter) {
      return;
    }
    const state = certificateState(notAfter);
    if (!state) {
      return;
    }
    alerts.push({
      key: `certificate-${name}`,
      tone: state.tone,
      name,
      message: state.message,
      to: `${CERTIFICATES}?name=${encodeURIComponent(name)}`,
    });
  });

  const abnormalExit = basicInfo.abnormal_exit;
  if (abnormalExit) {
    const started = new Date(abnormalExit.started * 1000).toLocaleString();
    const message = !abnormalExit.pid
      ? labels.abnormalExitUnknown
      : abnormalExit.panic
        ? labels.abnormalExitPanic(abnormalExit.pid, started, abnormalExit.panic)
        : labels.abnormalExit(abnormalExit.pid, started);
    alerts.push({
      key: "abnormal-exit",
      tone: "down",
      name: "pingap",
      message,
      title: message,
      to: HOME,
    });
  }
  alerts.sort((a, b) => (a.tone === b.tone ? 0 : a.tone === "down" ? -1 : 1));
  const hasMonitoredEntities =
    upstreamSummary.length > 0 || certificateSummary.length > 0;
  const onlyAbnormalExit =
    alerts.length === 1 &&
    alerts[0].key === "abnormal-exit" &&
    hasMonitoredEntities;

  const coreEntities: HomeCoreEntityRow[] = [
    ...serverSummary.map((entry) => ({
      key: `server:${entry.name}`,
      name: entry.name,
      type: "Server",
      summary: entry.value || "—",
      statusText: labels.entityStatusListening,
      statusTone: "ok" as HomeEntityStatusTone,
      link: entry.link,
    })),
    ...(uiMode === "pro" || streamSummary.length > 0
      ? streamSummary.map((entry) => ({
          key: `stream:${entry.name}`,
          name: entry.name,
          type: "Stream",
          summary: entry.value || "—",
          statusText: labels.entityStatusListening,
          statusTone: "ok" as HomeEntityStatusTone,
          link: entry.link,
        }))
      : []),
    ...locationSummary.map((entry) => {
      const mounted = getLocationMountedServers(config, entry.name);
      return {
        key: `location:${entry.name}`,
        name: entry.name,
        type: "Location",
        summary: entry.value || "/",
        statusText:
          mounted.length > 0
            ? labels.entityStatusEnabled
            : labels.entityStatusUnmounted,
        statusTone: (mounted.length > 0
          ? "ok"
          : "warn") as HomeEntityStatusTone,
        link: entry.link,
      };
    }),
    ...upstreamSummary.map((entry) => {
      const st = basicInfo.upstream_healthy_status?.[entry.name];
      const statusText = st
        ? labels.entityStatusHealthy(st.healthy, st.total)
        : labels.entityStatusEnabled;
      const statusTone: HomeEntityStatusTone = !st
        ? "neutral"
        : st.healthy === 0
          ? "down"
          : st.healthy < st.total
            ? "warn"
            : "ok";
      return {
        key: `upstream:${entry.name}`,
        name: entry.name,
        type: "Upstream",
        summary: entry.value || "—",
        statusText,
        statusTone,
        link: entry.link,
      };
    }),
    ...pluginSummary.map((entry) => ({
      key: `plugin:${entry.name}`,
      name: entry.name,
      type: "Plugin",
      summary: entry.value || "—",
      statusText: labels.entityStatusEnabled,
      statusTone: "neutral" as HomeEntityStatusTone,
      link: entry.link,
    })),
    ...certificateSummary.map((entry) => ({
      key: `certificate:${entry.name}`,
      name: entry.name,
      type: "Certificate",
      summary: entry.value || "—",
      statusText: entry.valueTitle || labels.entityStatusValid,
      statusTone: (entry.valueTone ?? "ok") as HomeEntityStatusTone,
      link: entry.link,
    })),
    ...(uiMode === "pro" || storageSummary.length > 0
      ? storageSummary.map((entry) => ({
          key: `storage:${entry.name}`,
          name: entry.name,
          type: "Storage",
          summary: entry.value || "—",
          statusText: labels.entityStatusReady,
          statusTone: "neutral" as HomeEntityStatusTone,
          link: entry.link,
        }))
      : []),
  ];

  const listenerBadges = [...serverSummary, ...streamSummary]
    .map((item) => item.value)
    .filter((v) => v && v !== "—")
    .slice(0, 2);

  return {
    serverSummary,
    streamSummary,
    locationSummary,
    upstreamSummary,
    pluginSummary,
    certificateSummary,
    storageSummary,
    stages,
    health,
    alerts,
    hasMonitoredEntities,
    onlyAbnormalExit,
    coreEntities,
    listenerBadges,
  };
}
