import {
  BASIC,
  LOCATIONS,
  PLUGINS,
  SERVERS,
  STORAGES,
  STREAMS,
  UPSTREAMS,
} from "../route-paths.ts";
import type useConfigState from "@/states/config";

type ConfigData = ReturnType<typeof useConfigState.getState>["data"];

export interface EntityReference {
  category:
    | "server"
    | "stream"
    | "location"
    | "upstream"
    | "plugin"
    | "storage"
    | "basic";
  name: string;
  to: string;
}

function entityRoute(base: string, name: string): string {
  return `${base}?name=${encodeURIComponent(name)}`;
}

/** Sorted Server names whose `locations` list mounts `locationName`. */
export function getLocationMountedServers(
  config: ConfigData,
  locationName: string,
): string[] {
  if (!locationName) {
    return [];
  }
  return Object.entries(config.servers || {})
    .filter(([, srv]) => (srv?.locations || []).includes(locationName))
    .map(([name]) => name)
    .sort();
}

/** Sorted Location names whose `plugins` list mounts `pluginName`. */
export function getPluginMountedLocations(
  config: ConfigData,
  pluginName: string,
): string[] {
  if (!pluginName) {
    return [];
  }
  return Object.entries(config.locations || {})
    .filter(([, loc]) => (loc?.plugins || []).includes(pluginName))
    .map(([name]) => name)
    .sort();
}

/** Sorted entities (locations, streams, plugins) referencing `upstreamName`. */
export function getUpstreamReferencingEntities(
  config: ConfigData,
  upstreamName: string,
): EntityReference[] {
  if (!upstreamName) {
    return [];
  }
  const refs: EntityReference[] = [];
  for (const [name, loc] of Object.entries(config.locations || {}).sort(
    ([a], [b]) => a.localeCompare(b),
  )) {
    if (
      loc?.upstream === upstreamName ||
      loc?.fallback_upstream === upstreamName
    ) {
      refs.push({
        category: "location",
        name,
        to: entityRoute(LOCATIONS, name),
      });
    }
  }
  for (const [name, stream] of Object.entries(config.streams || {}).sort(
    ([a], [b]) => a.localeCompare(b),
  )) {
    const sniMatch = Object.values(stream?.sni_routes || {}).includes(
      upstreamName,
    );
    if (
      stream?.upstream === upstreamName ||
      stream?.fallback_upstream === upstreamName ||
      sniMatch
    ) {
      refs.push({
        category: "stream",
        name,
        to: entityRoute(STREAMS, name),
      });
    }
  }
  for (const [name, plugin] of Object.entries(config.plugins || {}).sort(
    ([a], [b]) => a.localeCompare(b),
  )) {
    const cat = plugin?.category as string | undefined;
    const matchTrafficSplit =
      cat === "traffic_splitting" && plugin?.upstream === upstreamName;
    const matchMirror = cat === "mirror" && plugin?.target === upstreamName;
    const matchHealth =
      cat === "health" &&
      Array.isArray(plugin?.upstreams) &&
      plugin.upstreams.includes(upstreamName);
    const asStringList = (val: unknown): string[] =>
      typeof val === "string"
        ? [val]
        : Array.isArray(val)
          ? val.filter((v): v is string => typeof v === "string")
          : [];
    const matchLlmRouter =
      cat === "llm_router" &&
      (plugin?.default_upstream === upstreamName ||
        asStringList(plugin?.rules).some((rule) => {
          const arrow = rule.indexOf("->");
          if (arrow === -1) return false;
          const rhs = rule.slice(arrow + 2);
          const eq = rhs.indexOf("=");
          const target = (eq === -1 ? rhs : rhs.slice(0, eq)).trim();
          return target === upstreamName;
        }) ||
        asStringList(plugin?.fallback_models).some((entry) => {
          const eq = entry.indexOf("=");
          if (eq === -1) return false;
          return entry.slice(0, eq).trim() === upstreamName;
        }));
    const matchCredentialPool =
      cat === "credential_pool" &&
      asStringList(plugin?.upstreams).some((up) => up.trim() === upstreamName);
    if (
      matchTrafficSplit ||
      matchMirror ||
      matchHealth ||
      matchLlmRouter ||
      matchCredentialPool
    ) {
      refs.push({
        category: "plugin",
        name,
        to: entityRoute(PLUGINS, name),
      });
    }
  }
  return refs;
}

/** Sorted entities referencing `storageName` via `includes`. */
export function getStorageReferencingEntities(
  config: ConfigData,
  storageName: string,
): EntityReference[] {
  if (!storageName) {
    return [];
  }
  const refs: EntityReference[] = [];
  const check = (
    category: EntityReference["category"],
    base: string,
    map?: Record<string, { includes?: string[] }>,
  ) => {
    for (const [name, entry] of Object.entries(map || {}).sort(([a], [b]) =>
      a.localeCompare(b),
    )) {
      if ((entry?.includes || []).includes(storageName)) {
        refs.push({
          category,
          name,
          to: entityRoute(base, name),
        });
      }
    }
  };
  check("server", SERVERS, config.servers);
  check("stream", STREAMS, config.streams);
  check("location", LOCATIONS, config.locations);
  check("upstream", UPSTREAMS, config.upstreams);
  return refs;
}

/**
 * Pre-flight delete blockers mirroring `PingapConfig::check_removable`.
 * Showing these before deletion avoids blind 400 errors and gives direct links.
 */
export function getDeleteBlockers(
  config: ConfigData,
  category: "upstream" | "location" | "plugin" | "storage",
  name: string,
): EntityReference[] {
  if (!name) {
    return [];
  }
  switch (category) {
    case "upstream":
      return getUpstreamReferencingEntities(config, name);
    case "location":
      return getLocationMountedServers(config, name).map((serverName) => ({
        category: "server",
        name: serverName,
        to: entityRoute(SERVERS, serverName),
      }));
    case "plugin":
      return getPluginMountedLocations(config, name).map((locName) => ({
        category: "location",
        name: locName,
        to: entityRoute(LOCATIONS, locName),
      }));
    case "storage":
      return getStorageReferencingEntities(config, name);
  }
}

/** Checks if a server listens on `:443` without global_certificates or tls_cert. */
export function serverHasPort443WithoutTls(
  addr?: string,
  globalCertificates?: boolean | null,
  tlsCert?: string | null,
): boolean {
  if (!addr || globalCertificates || (tlsCert && tlsCert.trim().length > 0)) {
    return false;
  }
  return addr
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0 && !part.startsWith("unix:"))
    .some((part) => {
      if (part.startsWith("[")) {
        const idx = part.indexOf("]:");
        return idx !== -1 && part.slice(idx + 2).trim() === "443";
      }
      const lastColon = part.lastIndexOf(":");
      return lastColon !== -1 && part.slice(lastColon + 1).trim() === "443";
    });
}

const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/** Checks if static discovery has a DNS hostname (resolved only once on load). */
export function upstreamHasHostnameWithStaticDiscovery(
  addrs?: string[],
  discovery?: string | null,
): boolean {
  if (discovery && discovery !== "static") {
    return false;
  }
  return (addrs || []).some((entry) => {
    const token = entry.trim().split(/\s+/)[0] || "";
    if (!token || token.startsWith("unix:")) {
      return false;
    }
    let host = token;
    if (token.startsWith("[")) {
      const end = token.indexOf("]");
      if (end !== -1) {
        host = token.slice(0, end + 1);
      }
    } else {
      const firstColon = token.indexOf(":");
      const lastColon = token.lastIndexOf(":");
      if (firstColon !== -1 && firstColon === lastColon) {
        host = token.slice(0, lastColon);
      } else if (
        firstColon !== -1 &&
        firstColon !== lastColon &&
        /^[0-9a-fA-F:]+$/.test(token)
      ) {
        return false;
      }
    }
    if (!host || host === "localhost") {
      return false;
    }
    if (IPV4_RE.test(host) || (host.startsWith("[") && host.endsWith("]"))) {
      return false;
    }
    return true;
  });
}

/**
 * Strips accidental `http://` or `https://` schemes and trailing path segments
 * from an upstream address input while preserving optional ` weight`.
 */
export function normalizeUpstreamAddressInput(raw: string): {
  addr: string;
  cleanedScheme: "http" | "https" | null;
} {
  const trimmed = raw.trim();
  const match = /^(https?):\/\/(.*)$/i.exec(trimmed);
  if (!match) {
    return { addr: trimmed, cleanedScheme: null };
  }
  const scheme = match[1].toLowerCase() as "http" | "https";
  const rest = match[2].trim();
  const parts = rest.split(/\s+/);
  const urlPart = parts[0] || "";
  const weightSuffix = parts.slice(1).join(" ");
  const cutIdx = urlPart.search(/[/?#]/);
  let hostPort = cutIdx >= 0 ? urlPart.slice(0, cutIdx) : urlPart;
  if (hostPort) {
    const hasPort = hostPort.startsWith("[")
      ? /\]:\d+$/.test(hostPort)
      : /:\d+$/.test(hostPort);
    if (!hasPort) {
      hostPort = `${hostPort}:${scheme === "https" ? "443" : "80"}`;
    }
  }
  const addr = weightSuffix ? `${hostPort} ${weightSuffix}` : hostPort;
  return { addr, cleanedScheme: scheme };
}

/** Encodes `user:password` as UTF-8 Base64 for Pingap `basic_auth` / `admin`. */
export function encodeBasicAuthCredential(raw: string): string | null {
  const trimmed = raw.trim();
  const idx = trimmed.indexOf(":");
  if (idx <= 0 || idx === trimmed.length - 1) {
    return null;
  }
  const bytes = new TextEncoder().encode(trimmed);
  let binary = "";
  bytes.forEach((b) => {
    binary += String.fromCharCode(b);
  });
  return btoa(binary);
}

/** Summarizes storages/entities that include a given storage name in `includes`. */
export function getStorageLabel(name: string): string {
  return `${STORAGES}?name=${encodeURIComponent(name)}`;
}

/** References to `serverName` from basic config fields such as `docker_labels_server`. */
export function findServerReferences(
  config: ConfigData,
  serverName: string,
): EntityReference[] {
  if (!serverName) {
    return [];
  }
  const refs: EntityReference[] = [];
  if (config.basic?.docker_labels_server === serverName) {
    refs.push({
      category: "basic",
      name: "docker_labels_server",
      to: BASIC,
    });
  }
  if (config.basic?.docker_labels_tls_server === serverName) {
    refs.push({
      category: "basic",
      name: "docker_labels_tls_server",
      to: BASIC,
    });
  }
  return refs;
}

function matchCertificateDomainPattern(
  certPattern: string,
  domain: string,
): boolean {
  const pattern = certPattern.trim().toLowerCase();
  const target = domain.trim().toLowerCase();
  if (!pattern || !target || target.startsWith("~")) {
    return false;
  }
  if (pattern === target) {
    return true;
  }
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(1);
    if (target.length > suffix.length && target.endsWith(suffix)) {
      const label = target.slice(0, target.length - suffix.length);
      return label.length > 0 && !label.includes(".");
    }
  }
  return false;
}

/**
 * Sorted configured site/route domains (from locations' `host` and stream SNI
 * routes) matched by certificate `certName`'s `domains` patterns.
 */
export function findCertificateMatchedDomains(
  config: ConfigData,
  certName: string,
): string[] {
  if (!certName) {
    return [];
  }
  const cert = config.certificates?.[certName];
  if (!cert?.domains) {
    return [];
  }
  const patterns = cert.domains
    .split(/[\n,]+/)
    .map((item) => item.trim().toLowerCase())
    .filter((item) => item.length > 0 && !item.startsWith("~"));
  if (patterns.length === 0) {
    return [];
  }

  const candidateDomains = new Set<string>();
  for (const loc of Object.values(config.locations || {})) {
    if (!loc?.host) {
      continue;
    }
    for (const host of loc.host.split(/[\n,]+/)) {
      const trimmed = host.trim();
      if (trimmed && !trimmed.startsWith("~")) {
        candidateDomains.add(trimmed.toLowerCase());
      }
    }
  }
  for (const stream of Object.values(config.streams || {})) {
    for (const sniHost of Object.keys(stream?.sni_routes || {})) {
      const trimmed = sniHost.trim();
      if (trimmed && !trimmed.startsWith("~")) {
        candidateDomains.add(trimmed.toLowerCase());
      }
    }
  }

  const matched: string[] = [];
  for (const domain of candidateDomains) {
    if (
      patterns.some((pattern) => matchCertificateDomainPattern(pattern, domain))
    ) {
      matched.push(domain);
    }
  }
  return matched.sort();
}
