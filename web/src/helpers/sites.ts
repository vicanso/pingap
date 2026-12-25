import {
  getUpstreamReferencingEntities,
  normalizeUpstreamAddressInput,
} from "./config-relations.ts";
import type useConfigState from "@/states/config";
import type {
  Certificate,
  CertificateInfo,
  Location,
  Server,
  Upstream,
} from "@/states/config";

export type ConfigData = ReturnType<typeof useConfigState.getState>["data"];

export interface UpstreamHealthSummary {
  healthy: number;
  total: number;
  unhealthy_backends?: string[];
}

export interface DerivedSiteServer {
  name: string;
  addr: string;
  tls: boolean;
}

export interface DerivedSiteLocation {
  name: string;
  path: string;
  weight: number;
  upstream: string;
  plugins: string[];
}

export interface DerivedSiteUpstream {
  name: string;
  addrs: string[];
  healthy?: number;
  total?: number;
}

export type DerivedCertificateMode = "acme" | "local_ca" | "custom";

export interface DerivedSiteCertificate {
  name: string;
  mode: DerivedCertificateMode;
  notAfter?: number;
  valid: boolean;
  domains: string[];
  isDefault?: boolean;
}

export type SiteHealthTone = "healthy" | "degraded" | "down" | "static";

export interface DerivedSite {
  id: string;
  domains: string[];
  isCatchAll: boolean;
  servers: DerivedSiteServer[];
  locations: DerivedSiteLocation[];
  upstreams: DerivedSiteUpstream[];
  certificate: DerivedSiteCertificate | null;
  healthTone: SiteHealthTone;
}

export interface SiteServerUpdatePlan {
  name: string;
  remainingLocations: string[];
  removedLocations: string[];
}

export interface SitePreservedEntity {
  category: "server" | "location" | "upstream" | "plugin" | "certificate";
  name: string;
}

export interface SiteDeletePlan {
  serversToUpdate: SiteServerUpdatePlan[];
  serversToDelete: string[];
  locationsToDelete: string[];
  pluginsToDelete: string[];
  upstreamsToDelete: string[];
  certificatesToDelete: string[];
  preserved: SitePreservedEntity[];
}

export type SiteTlsMode = "none" | "acme" | "local_ca" | "existing" | "custom";

export interface SiteEditInput {
  domains: string[];
  targetLocation: string;
  path: string;
  upstreamAddrs: string[];
  tlsMode: SiteTlsMode;
  existingCertName?: string;
  tlsCert?: string;
  tlsKey?: string;
  enableCompression: boolean;
  enableSecurityHeaders: boolean;
  enableAutoBan: boolean;
}

export interface SiteEditDefaults {
  domains: string[];
  targetLocation: string;
  path: string;
  upstreamName: string;
  upstreamAddrs: string[];
  tlsMode: SiteTlsMode;
  existingCertName: string;
  tlsCert: string;
  tlsKey: string;
  enableCompression: boolean;
  enableSecurityHeaders: boolean;
  enableAutoBan: boolean;
  isStaticSite: boolean;
}

export interface SiteConfigWriteOperation {
  action: "update" | "remove";
  category: "server" | "location" | "upstream" | "plugin" | "certificate";
  name: string;
  data?: Record<string, unknown>;
}

export interface ConfigMutationClient {
  update: (
    category: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<void>;
  remove: (category: string, name: string) => Promise<void>;
}

function normalizeHostToken(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    return "";
  }
  return trimmed.startsWith("~") ? trimmed : trimmed.toLowerCase();
}

export function splitDomainList(raw: string): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const part of raw.split(/[\n,]+/)) {
    const normalized = normalizeHostToken(part);
    if (normalized && !seen.has(normalized)) {
      seen.add(normalized);
      result.push(normalized);
    }
  }
  return result;
}

export function computeLocationWeight(location: Location): number {
  if (location.weight) {
    return location.weight;
  }
  let weight = 0;
  const path = location.path || "";
  if (path.length > 1) {
    if (path.startsWith("=")) {
      weight += 1024;
    } else if (path.startsWith("~")) {
      weight += 256;
    } else {
      weight += 512;
    }
  }
  weight += path.length;
  if (location.host) {
    let existsRegex = false;
    location.host.split(",").forEach((host) => {
      if (host.startsWith("~")) {
        existsRegex = true;
      }
    });
    if (!existsRegex) {
      weight += 128;
    } else {
      weight += location.host.length;
    }
  }
  return weight;
}

function getLocationPredicateCount(location: Location): number {
  const hasItems = (items?: string[]) =>
    Array.isArray(items) && items.some((item) => item.trim().length > 0);
  return (
    Number(hasItems(location.match_methods)) +
    Number(hasItems(location.match_headers)) +
    Number(hasItems(location.match_query)) +
    Number(hasItems(location.match_cookies))
  );
}

function serverHasTls(server?: Server): boolean {
  if (!server) {
    return false;
  }
  return Boolean(
    server.global_certificates ||
    server.tls_cert?.trim() ||
    server.lets_encrypt?.trim() ||
    server.certificate_file?.trim(),
  );
}

function serverHasPort443(addr?: string): boolean {
  if (!addr) {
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

function matchCertPattern(certPattern: string, siteDomain: string): 0 | 1 | 2 {
  const pattern = normalizeHostToken(certPattern);
  const target = normalizeHostToken(siteDomain);
  if (!pattern || !target || target.startsWith("~")) {
    return 0;
  }
  if (pattern === target) {
    return 2;
  }
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(1); // ".example.com"
    if (target.length > suffix.length && target.endsWith(suffix)) {
      const label = target.slice(0, target.length - suffix.length);
      if (label.length > 0 && !label.includes(".")) {
        return 1;
      }
    }
  }
  return 0;
}

function classifyCertificateMode(
  certConfig?: Certificate,
  certInfo?: CertificateInfo,
): DerivedCertificateMode {
  if (certConfig?.local_ca) {
    return "local_ca";
  }
  if (certConfig?.acme?.trim() || certInfo?.acme?.trim()) {
    return "acme";
  }
  return "custom";
}

function evaluateCertificateValidity(
  mode: DerivedCertificateMode,
  certConfig?: Certificate,
  certInfo?: CertificateInfo,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  if (typeof certInfo?.not_after === "number") {
    const notBeforeOk =
      typeof certInfo.not_before !== "number" || certInfo.not_before <= nowSec;
    return certInfo.not_after > nowSec && notBeforeOk;
  }
  if (mode === "acme" || mode === "local_ca") {
    return true;
  }
  return Boolean(
    certConfig?.tls_cert?.trim() || certConfig?.certificate_file?.trim(),
  );
}

function collectCertificateDomains(
  certConfig?: Certificate,
  certInfo?: CertificateInfo,
): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  const add = (raw: string) => {
    const normalized = normalizeHostToken(raw);
    if (normalized && !seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
    }
  };
  if (certConfig?.domains) {
    for (const item of certConfig.domains.split(",")) {
      add(item);
    }
  }
  for (const item of certInfo?.domains || []) {
    add(item);
  }
  return out;
}

export function matchSiteCertificate(
  domains: string[],
  isCatchAll: boolean,
  hasTlsListener: boolean,
  certificates: Record<string, Certificate> | undefined,
  certificateInfos: Record<string, CertificateInfo> | undefined,
  nowSec = Math.floor(Date.now() / 1000),
): DerivedSiteCertificate | null {
  const certNames = Array.from(
    new Set([
      ...Object.keys(certificates || {}),
      ...Object.keys(certificateInfos || {}),
    ]),
  ).sort();
  if (certNames.length === 0) {
    return null;
  }

  interface Candidate {
    cert: DerivedSiteCertificate;
    bestMatch: 0 | 1 | 2;
    exactCount: number;
    wildcardCount: number;
  }

  const candidates: Candidate[] = [];

  for (const name of certNames) {
    const certConfig = certificates?.[name];
    const certInfo = certificateInfos?.[name];
    const certDomains = collectCertificateDomains(certConfig, certInfo);
    const mode = classifyCertificateMode(certConfig, certInfo);
    const notAfter =
      typeof certInfo?.not_after === "number" ? certInfo.not_after : undefined;
    const valid = evaluateCertificateValidity(
      mode,
      certConfig,
      certInfo,
      nowSec,
    );
    const isDefault = Boolean(certConfig?.is_default);

    if (isCatchAll) {
      if (hasTlsListener && isDefault) {
        candidates.push({
          cert: {
            name,
            mode,
            notAfter,
            valid,
            domains: certDomains,
            isDefault,
          },
          bestMatch: 1,
          exactCount: 0,
          wildcardCount: 0,
        });
      }
      continue;
    }

    let bestMatch: 0 | 1 | 2 = 0;
    let exactCount = 0;
    let wildcardCount = 0;

    for (const domain of domains) {
      let domainBest: 0 | 1 | 2 = 0;
      for (const pattern of certDomains) {
        const m = matchCertPattern(pattern, domain);
        if (m > domainBest) {
          domainBest = m;
        }
      }
      if (domainBest === 2) {
        exactCount += 1;
      } else if (domainBest === 1) {
        wildcardCount += 1;
      }
      if (domainBest > bestMatch) {
        bestMatch = domainBest;
      }
    }

    if (bestMatch > 0) {
      candidates.push({
        cert: {
          name,
          mode,
          notAfter,
          valid,
          domains: certDomains,
          isDefault,
        },
        bestMatch,
        exactCount,
        wildcardCount,
      });
    }
  }

  if (candidates.length === 0) {
    return null;
  }

  candidates.sort((a, b) => {
    if (b.bestMatch !== a.bestMatch) {
      return b.bestMatch - a.bestMatch;
    }
    if (b.exactCount !== a.exactCount) {
      return b.exactCount - a.exactCount;
    }
    if (b.wildcardCount !== a.wildcardCount) {
      return b.wildcardCount - a.wildcardCount;
    }
    if (a.cert.valid !== b.cert.valid) {
      return a.cert.valid ? -1 : 1;
    }
    const notAfterA = a.cert.notAfter ?? Number.POSITIVE_INFINITY;
    const notAfterB = b.cert.notAfter ?? Number.POSITIVE_INFINITY;
    if (notAfterB !== notAfterA) {
      return notAfterB - notAfterA;
    }
    return a.cert.name.localeCompare(b.cert.name);
  });

  return candidates[0].cert;
}

function computeHealthTone(upstreams: DerivedSiteUpstream[]): SiteHealthTone {
  if (upstreams.length === 0) {
    return "static";
  }
  const monitored = upstreams.filter(
    (up) => typeof up.total === "number" && up.total > 0,
  );
  if (monitored.length === 0) {
    return "healthy";
  }
  const anyHealthy = monitored.some((up) => (up.healthy ?? 0) > 0);
  if (!anyHealthy) {
    return "down";
  }
  const anyDegraded = monitored.some(
    (up) => (up.healthy ?? 0) < (up.total ?? 0),
  );
  return anyDegraded ? "degraded" : "healthy";
}

export function deriveSitesFromConfig(
  config: ConfigData,
  certificateInfos: Record<string, CertificateInfo> = {},
  upstreamHealth: Record<string, UpstreamHealthSummary> = {},
  nowSec = Math.floor(Date.now() / 1000),
): DerivedSite[] {
  const serversMap = config.servers || {};
  const locationsMap = config.locations || {};
  const upstreamsMap = config.upstreams || {};

  interface GroupAccumulator {
    id: string;
    domains: string[];
    domainSet: Set<string>;
    isCatchAll: boolean;
    serverMap: Map<string, DerivedSiteServer>;
    locationMap: Map<string, Location & { _name: string }>;
  }

  const groups = new Map<string, GroupAccumulator>();

  for (const [serverName, server] of Object.entries(serversMap).sort(
    ([a], [b]) => a.localeCompare(b),
  )) {
    if (!server) {
      continue;
    }
    const tls = serverHasTls(server);
    for (const locName of server.locations || []) {
      const loc = locationsMap[locName];
      if (!loc) {
        continue;
      }
      const hosts = splitDomainList(loc.host || "");
      const isCatchAll = hosts.length === 0;
      const id = isCatchAll
        ? `@server:${serverName}`
        : [...hosts].sort().join(",");

      let group = groups.get(id);
      if (!group) {
        group = {
          id,
          domains: isCatchAll ? [] : [...hosts],
          domainSet: new Set(hosts),
          isCatchAll,
          serverMap: new Map(),
          locationMap: new Map(),
        };
        groups.set(id, group);
      } else if (!isCatchAll) {
        for (const h of hosts) {
          if (!group.domainSet.has(h)) {
            group.domainSet.add(h);
            group.domains.push(h);
          }
        }
      }

      if (!group.serverMap.has(serverName)) {
        group.serverMap.set(serverName, {
          name: serverName,
          addr: server.addr || "",
          tls,
        });
      }

      if (!group.locationMap.has(locName)) {
        group.locationMap.set(locName, { ...loc, _name: locName });
      }
    }
  }

  const sites: DerivedSite[] = [];

  for (const group of groups.values()) {
    const servers = Array.from(group.serverMap.values()).sort((a, b) =>
      a.name.localeCompare(b.name),
    );

    const rawLocations = Array.from(group.locationMap.values()).sort((a, b) => {
      const weightDiff = computeLocationWeight(b) - computeLocationWeight(a);
      if (weightDiff !== 0) {
        return weightDiff;
      }
      const predDiff =
        getLocationPredicateCount(b) - getLocationPredicateCount(a);
      if (predDiff !== 0) {
        return predDiff;
      }
      return a._name.localeCompare(b._name);
    });

    const locations: DerivedSiteLocation[] = rawLocations.map((loc) => ({
      name: loc._name,
      path: loc.path || "/",
      weight: computeLocationWeight(loc),
      upstream: loc.upstream || "",
      plugins: [...(loc.plugins || [])],
    }));

    const upstreamNames = new Set<string>();
    const upstreams: DerivedSiteUpstream[] = [];
    for (const loc of locations) {
      if (!loc.upstream || upstreamNames.has(loc.upstream)) {
        continue;
      }
      upstreamNames.add(loc.upstream);
      const up = upstreamsMap[loc.upstream];
      const status = upstreamHealth[loc.upstream];
      upstreams.push({
        name: loc.upstream,
        addrs: up?.addrs ? [...up.addrs] : [],
        ...(status ? { healthy: status.healthy, total: status.total } : {}),
      });
    }
    upstreams.sort((a, b) => a.name.localeCompare(b.name));

    const hasTlsListener = servers.some((s) => s.tls);
    const certificate = matchSiteCertificate(
      group.domains,
      group.isCatchAll,
      hasTlsListener,
      config.certificates,
      certificateInfos,
      nowSec,
    );

    const healthTone = computeHealthTone(upstreams);

    sites.push({
      id: group.id,
      domains: group.domains,
      isCatchAll: group.isCatchAll,
      servers,
      locations,
      upstreams,
      certificate,
      healthTone,
    });
  }

  sites.sort((a, b) => {
    if (a.isCatchAll !== b.isCatchAll) {
      return a.isCatchAll ? 1 : -1;
    }
    return a.id.localeCompare(b.id);
  });

  return sites;
}

export function getUnmountedLocationNames(config: ConfigData): string[] {
  const mounted = new Set<string>();
  for (const srv of Object.values(config.servers || {})) {
    for (const locName of srv?.locations || []) {
      mounted.add(locName);
    }
  }
  return Object.keys(config.locations || {})
    .filter((name) => !mounted.has(name))
    .sort();
}

export function computeSiteDeletePlan(
  config: ConfigData,
  site: DerivedSite,
  certificateInfos: Record<string, CertificateInfo> = {},
): SiteDeletePlan {
  const siteLocationNames = new Set(site.locations.map((l) => l.name));
  const siteServerNames = new Set(site.servers.map((s) => s.name));

  const serversToUpdate: SiteServerUpdatePlan[] = [];
  const serversToDelete: string[] = [];
  const remainingServers: Record<string, Server> = {};

  for (const [srvName, srv] of Object.entries(config.servers || {}).sort(
    ([a], [b]) => a.localeCompare(b),
  )) {
    if (!srv) {
      continue;
    }
    if (!siteServerNames.has(srvName)) {
      remainingServers[srvName] = { ...srv };
      continue;
    }
    const currentLocs = srv.locations || [];
    const removedLocations = currentLocs.filter((loc) =>
      siteLocationNames.has(loc),
    );
    const remainingLocations = currentLocs.filter(
      (loc) => !siteLocationNames.has(loc),
    );
    if (removedLocations.length === 0) {
      remainingServers[srvName] = { ...srv };
      continue;
    }
    if (remainingLocations.length === 0) {
      serversToDelete.push(srvName);
    } else {
      serversToUpdate.push({
        name: srvName,
        remainingLocations,
        removedLocations,
      });
      remainingServers[srvName] = {
        ...srv,
        locations: remainingLocations,
      };
    }
  }

  // Only delete a location if no remaining server still mounts it (important
  // when deleting one server's @server:<name> view of a shared catch-all location).
  const stillMountedLocations = new Set<string>();
  for (const srv of Object.values(remainingServers)) {
    for (const locName of srv.locations || []) {
      stillMountedLocations.add(locName);
    }
  }

  const locationsToDelete = Array.from(siteLocationNames)
    .filter(
      (locName) =>
        Boolean(config.locations?.[locName]) &&
        !stillMountedLocations.has(locName),
    )
    .sort();
  const deletedLocationSet = new Set(locationsToDelete);

  const remainingLocations: Record<string, Location> = {};
  for (const [locName, loc] of Object.entries(config.locations || {})) {
    if (!deletedLocationSet.has(locName) && loc) {
      remainingLocations[locName] = loc;
    }
  }

  // Plugins referenced by deleted locations: delete only if unused by any remaining location.
  const candidatePlugins = new Set<string>();
  const candidateUpstreams = new Set<string>();
  for (const locName of locationsToDelete) {
    const loc = config.locations?.[locName];
    if (!loc) {
      continue;
    }
    for (const p of loc.plugins || []) {
      if (config.plugins?.[p]) {
        candidatePlugins.add(p);
      }
    }
    if (loc.upstream && config.upstreams?.[loc.upstream]) {
      candidateUpstreams.add(loc.upstream);
    }
    if (loc.fallback_upstream && config.upstreams?.[loc.fallback_upstream]) {
      candidateUpstreams.add(loc.fallback_upstream);
    }
  }

  const stillReferencedPlugins = new Set<string>();
  for (const loc of Object.values(remainingLocations)) {
    for (const p of loc.plugins || []) {
      stillReferencedPlugins.add(p);
    }
  }

  const pluginsToDelete = Array.from(candidatePlugins)
    .filter((pluginName) => !stillReferencedPlugins.has(pluginName))
    .sort();
  const deletedPluginSet = new Set(pluginsToDelete);

  const remainingPlugins: Record<string, Record<string, unknown>> = {};
  for (const [pluginName, pluginConf] of Object.entries(config.plugins || {})) {
    if (!deletedPluginSet.has(pluginName) && pluginConf) {
      remainingPlugins[pluginName] = pluginConf;
    }
  }

  const simulatedRemainingConfig: ConfigData = {
    ...config,
    servers: remainingServers,
    locations: remainingLocations,
    plugins: remainingPlugins,
  };

  // Upstreams referenced by deleted locations: delete only if no remaining
  // location, stream, or remaining plugin still references them.
  const upstreamsToDelete = Array.from(candidateUpstreams)
    .filter(
      (upstreamName) =>
        getUpstreamReferencingEntities(simulatedRemainingConfig, upstreamName)
          .length === 0,
    )
    .sort();
  const deletedUpstreamSet = new Set(upstreamsToDelete);

  const remainingUpstreams: Record<string, Upstream> = {};
  for (const [upName, upConf] of Object.entries(config.upstreams || {})) {
    if (!deletedUpstreamSet.has(upName) && upConf) {
      remainingUpstreams[upName] = upConf;
    }
  }
  simulatedRemainingConfig.upstreams = remainingUpstreams;

  // Certificates: delete site's matched certificate only if no remaining site
  // (or remaining unmounted location / TLS default listener) still needs it.
  const certificatesToDelete: string[] = [];
  if (site.certificate && config.certificates?.[site.certificate.name]) {
    const certName = site.certificate.name;
    const certConf = config.certificates[certName];
    const remainingSites = deriveSitesFromConfig(
      simulatedRemainingConfig,
      certificateInfos,
    );
    const usedByRemainingSite = remainingSites.some(
      (rem) => rem.certificate?.name === certName,
    );
    const anyRemainingTlsListener =
      Object.values(remainingServers).some((srv) => serverHasTls(srv)) ||
      Object.values(config.streams || {}).some((st) =>
        Boolean(st?.global_certificates),
      );
    const usedAsDefaultCert =
      Boolean(certConf?.is_default) && anyRemainingTlsListener;
    const usedByUnmountedLocation = Object.values(remainingLocations).some(
      (loc) => {
        const hosts = splitDomainList(loc.host || "");
        if (hosts.length === 0) {
          return false;
        }
        const matched = matchSiteCertificate(
          hosts,
          false,
          true,
          config.certificates,
          certificateInfos,
        );
        return matched?.name === certName;
      },
    );
    if (
      !usedByRemainingSite &&
      !usedAsDefaultCert &&
      !usedByUnmountedLocation
    ) {
      certificatesToDelete.push(certName);
    }
  }

  // Preserved shared entities visible to the operator before confirming.
  const preserved: SitePreservedEntity[] = [];
  for (const srvUpdate of serversToUpdate) {
    preserved.push({ category: "server", name: srvUpdate.name });
  }
  for (const loc of site.locations) {
    if (!deletedLocationSet.has(loc.name)) {
      preserved.push({ category: "location", name: loc.name });
    }
  }
  for (const up of site.upstreams) {
    if (config.upstreams?.[up.name] && !deletedUpstreamSet.has(up.name)) {
      preserved.push({ category: "upstream", name: up.name });
    }
  }
  const sitePlugins = new Set<string>();
  for (const loc of site.locations) {
    for (const p of loc.plugins) {
      if (config.plugins?.[p]) {
        sitePlugins.add(p);
      }
    }
  }
  for (const p of Array.from(sitePlugins).sort()) {
    if (!deletedPluginSet.has(p)) {
      preserved.push({ category: "plugin", name: p });
    }
  }
  if (
    site.certificate &&
    config.certificates?.[site.certificate.name] &&
    !certificatesToDelete.includes(site.certificate.name)
  ) {
    preserved.push({ category: "certificate", name: site.certificate.name });
  }

  return {
    serversToUpdate,
    serversToDelete,
    locationsToDelete,
    pluginsToDelete,
    upstreamsToDelete,
    certificatesToDelete,
    preserved,
  };
}

export async function executeSiteDeletePlan(
  plan: SiteDeletePlan,
  client: ConfigMutationClient,
  getCurrentConfig: () => ConfigData,
): Promise<void> {
  // 1. Unmount locations from shared servers or delete exclusive servers first.
  for (const srvUpdate of plan.serversToUpdate) {
    const currentSrv = getCurrentConfig().servers?.[srvUpdate.name];
    if (!currentSrv) {
      continue;
    }
    const removeSet = new Set(srvUpdate.removedLocations);
    const nextLocations = (currentSrv.locations || []).filter(
      (loc) => !removeSet.has(loc),
    );
    if (nextLocations.length === (currentSrv.locations || []).length) {
      continue;
    }
    await client.update("server", srvUpdate.name, {
      ...currentSrv,
      locations: nextLocations,
    });
  }
  for (const srvName of plan.serversToDelete) {
    if (!getCurrentConfig().servers?.[srvName]) {
      continue;
    }
    await client.remove("server", srvName);
  }
  // 2. Delete unmounted locations.
  for (const locName of plan.locationsToDelete) {
    if (!getCurrentConfig().locations?.[locName]) {
      continue;
    }
    await client.remove("location", locName);
  }
  // 3. Delete now-unreferenced plugins, upstreams, and certificates.
  for (const pluginName of plan.pluginsToDelete) {
    if (!getCurrentConfig().plugins?.[pluginName]) {
      continue;
    }
    await client.remove("plugin", pluginName);
  }
  for (const upName of plan.upstreamsToDelete) {
    if (!getCurrentConfig().upstreams?.[upName]) {
      continue;
    }
    await client.remove("upstream", upName);
  }
  for (const certName of plan.certificatesToDelete) {
    if (!getCurrentConfig().certificates?.[certName]) {
      continue;
    }
    await client.remove("certificate", certName);
  }
}

export function isPluginMatchingFeature(
  pluginConf: Record<string, unknown> | undefined,
  feature: "compression" | "security_headers" | "auto_ban",
): boolean {
  if (!pluginConf) {
    return false;
  }
  const cat = pluginConf.category;
  switch (feature) {
    case "compression":
      return cat === "compression";
    case "security_headers":
      return cat === "response_headers" && pluginConf.preset === "security";
    case "auto_ban":
      return cat === "auto_ban";
  }
}

export function inspectSiteEditDefaults(
  config: ConfigData,
  site: DerivedSite,
  targetLocationName?: string,
): SiteEditDefaults {
  const chosenLocName =
    (targetLocationName &&
      site.locations.some((l) => l.name === targetLocationName) &&
      targetLocationName) ||
    site.locations[0]?.name ||
    "";
  const loc = config.locations?.[chosenLocName];
  const upstreamName = loc?.upstream || "";
  const upstream = upstreamName ? config.upstreams?.[upstreamName] : undefined;
  const plugins = loc?.plugins || [];
  const pluginsMap = config.plugins || {};

  const enableCompression = plugins.some((name) =>
    isPluginMatchingFeature(pluginsMap[name], "compression"),
  );
  const enableSecurityHeaders = plugins.some((name) =>
    isPluginMatchingFeature(pluginsMap[name], "security_headers"),
  );
  const enableAutoBan = plugins.some((name) =>
    isPluginMatchingFeature(pluginsMap[name], "auto_ban"),
  );

  const hasTls = site.servers.some((s) => s.tls);
  let tlsMode: SiteTlsMode = "none";
  let existingCertName = "";
  let tlsCert = "";
  let tlsKey = "";

  if (site.certificate) {
    const certConfig = config.certificates?.[site.certificate.name];
    if (hasTls) {
      tlsMode = site.certificate.mode;
      existingCertName = site.certificate.name;
      tlsCert = certConfig?.tls_cert || "";
      tlsKey = certConfig?.tls_key || "";
    }
  } else if (hasTls) {
    const inlineServer = site.servers
      .map((s) => config.servers?.[s.name])
      .find((srv) => Boolean(srv?.tls_cert?.trim()));
    if (inlineServer) {
      tlsMode = "custom";
      tlsCert = inlineServer.tls_cert || "";
      tlsKey = inlineServer.tls_key || "";
    }
  }

  return {
    domains: [...site.domains],
    targetLocation: chosenLocName,
    path: loc?.path || "/",
    upstreamName,
    upstreamAddrs: upstream?.addrs ? [...upstream.addrs] : [],
    tlsMode,
    existingCertName,
    tlsCert,
    tlsKey,
    enableCompression,
    enableSecurityHeaders,
    enableAutoBan,
    isStaticSite: !upstreamName,
  };
}

export function computeServersToEnableTls(
  config: ConfigData,
  site: DerivedSite,
): string[] {
  const siteServers = site.servers
    .map((s) => ({ meta: s, conf: config.servers?.[s.name] }))
    .filter((item): item is { meta: DerivedSiteServer; conf: Server } =>
      Boolean(item.conf),
    );

  if (siteServers.length === 0) {
    return [];
  }

  const tlsServers = siteServers.filter((item) => item.meta.tls);
  if (tlsServers.length > 0) {
    // Ensure any TLS server relying on inline cert or missing explicit flag has global_certificates = true.
    return tlsServers
      .filter((item) => !item.conf.global_certificates)
      .map((item) => item.meta.name);
  }

  const port443Servers = siteServers.filter((item) =>
    serverHasPort443(item.conf.addr),
  );
  if (port443Servers.length > 0) {
    return port443Servers.map((item) => item.meta.name);
  }

  return siteServers.map((item) => item.meta.name);
}

function allocateUniquePluginName(
  baseName: string,
  expectedFeature: "compression" | "security_headers" | "auto_ban",
  pluginsMap: Record<string, Record<string, unknown>>,
): { name: string; existsCompatible: boolean } {
  if (!pluginsMap[baseName]) {
    return { name: baseName, existsCompatible: false };
  }
  if (isPluginMatchingFeature(pluginsMap[baseName], expectedFeature)) {
    return { name: baseName, existsCompatible: true };
  }
  let idx = 2;
  while (pluginsMap[`${baseName}-${idx}`]) {
    if (
      isPluginMatchingFeature(pluginsMap[`${baseName}-${idx}`], expectedFeature)
    ) {
      return { name: `${baseName}-${idx}`, existsCompatible: true };
    }
    idx += 1;
  }
  return { name: `${baseName}-${idx}`, existsCompatible: false };
}

function allocateCertName(
  site: DerivedSite,
  domains: string[],
  targetLocation: string,
  certificatesMap: Record<string, Certificate>,
): string {
  const first = domains[0] || targetLocation || "site";
  const cleaned = first
    .replace(/^\*\./, "")
    .replace(/^www\./i, "")
    .replace(/[^a-zA-Z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .toLowerCase();
  const base = cleaned || targetLocation || "site-cert";
  if (!certificatesMap[base]) {
    return base;
  }
  if (site.certificate?.name === base) {
    return base;
  }
  let idx = 2;
  while (certificatesMap[`${base}-${idx}`]) {
    idx += 1;
  }
  return `${base}-${idx}`;
}

function isCertificateSharedWithOtherSites(
  config: ConfigData,
  site: DerivedSite,
  certName: string,
  certificateInfos: Record<string, CertificateInfo> = {},
): boolean {
  const allSites = deriveSitesFromConfig(config, certificateInfos);
  return allSites.some(
    (other) => other.id !== site.id && other.certificate?.name === certName,
  );
}

export function normalizeUpstreamAddressesList(rawList: string[]): {
  addrs: string[];
  cleanedScheme: boolean;
} {
  let cleanedScheme = false;
  const addrs: string[] = [];
  for (const entry of rawList) {
    const trimmed = entry.trim();
    if (!trimmed) {
      continue;
    }
    const res = normalizeUpstreamAddressInput(trimmed);
    if (res.cleanedScheme) {
      cleanedScheme = true;
    }
    if (res.addr) {
      addrs.push(res.addr);
    }
  }
  return { addrs, cleanedScheme };
}

function sameCertObject(
  a: Record<string, unknown> | undefined,
  b: Record<string, unknown>,
): boolean {
  if (!a) {
    return false;
  }
  const keysA = Object.keys(a).filter((k) => a[k] !== undefined);
  const keysB = Object.keys(b).filter((k) => b[k] !== undefined);
  if (keysA.length !== keysB.length) {
    return false;
  }
  return keysA.every((k) => a[k] === b[k]);
}

function buildPreservedCertFields(
  existingCert: Certificate | undefined,
  keepModeFields: "acme" | "local_ca" | "custom",
): Record<string, unknown> {
  if (!existingCert) {
    return {};
  }
  const omitted = new Set<string>([
    "domains",
    "acme",
    "local_ca",
    "tls_cert",
    "tls_key",
    "certificate_file",
  ]);
  if (keepModeFields !== "acme") {
    omitted.add("dns_challenge");
    omitted.add("tls_alpn_challenge");
    omitted.add("dns_provider");
    omitted.add("dns_service_url");
    omitted.add("acme_directory");
    omitted.add("acme_ca");
    omitted.add("acme_eab_kid");
    omitted.add("acme_eab_hmac");
    omitted.add("acme_contact");
    omitted.add("acme_key_type");
  }
  const preserved: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(existingCert)) {
    if (!omitted.has(key) && val !== undefined) {
      preserved[key] = val;
    }
  }
  return preserved;
}

export function buildSiteEditOperations(
  config: ConfigData,
  site: DerivedSite,
  input: SiteEditInput,
  certificateInfos: Record<string, CertificateInfo> = {},
): SiteConfigWriteOperation[] {
  const ops: SiteConfigWriteOperation[] = [];
  const pluginsMap = config.plugins || {};
  const certificatesMap = config.certificates || {};
  const domains = splitDomainList(input.domains.join(","));
  const hostValue = domains.join(",");
  const targetLocName = input.targetLocation || site.locations[0]?.name || "";
  const targetLoc = config.locations?.[targetLocName];

  // 1. Update upstream addresses if target location uses an upstream.
  if (targetLoc?.upstream) {
    const { addrs } = normalizeUpstreamAddressesList(input.upstreamAddrs);
    const existingUpstream = config.upstreams?.[targetLoc.upstream];
    if (existingUpstream && addrs.length > 0) {
      const sameAddrs =
        existingUpstream.addrs.length === addrs.length &&
        existingUpstream.addrs.every((val, idx) => val === addrs[idx]);
      if (!sameAddrs) {
        ops.push({
          action: "update",
          category: "upstream",
          name: targetLoc.upstream,
          data: {
            ...existingUpstream,
            addrs,
          },
        });
      }
    }
  }

  // 2. Create/remove common plugins for the target location.
  const pluginsToRemove: string[] = [];
  if (targetLoc) {
    const currentPlugins = [...(targetLoc.plugins || [])];
    let nextPlugins = [...currentPlugins];
    const autoPluginNames = new Set([
      `${targetLocName}-compression`,
      `${targetLocName}-security-headers`,
      `${targetLocName}-auto-ban`,
    ]);

    const isReferencedByOtherLocation = (pluginName: string) =>
      Object.entries(config.locations || {}).some(
        ([locName, locConf]) =>
          locName !== targetLocName &&
          (locConf?.plugins || []).includes(pluginName),
      );

    const ensureFeature = (
      feature: "compression" | "security_headers" | "auto_ban",
      enabled: boolean,
      suffix: string,
      defaultConfig: Record<string, unknown>,
    ) => {
      const currentlyEnabled = nextPlugins.some((p) =>
        isPluginMatchingFeature(pluginsMap[p], feature),
      );
      if (enabled && !currentlyEnabled) {
        const allocated = allocateUniquePluginName(
          `${targetLocName}-${suffix}`,
          feature,
          pluginsMap,
        );
        if (!allocated.existsCompatible) {
          ops.push({
            action: "update",
            category: "plugin",
            name: allocated.name,
            data: defaultConfig,
          });
        }
        nextPlugins.push(allocated.name);
      } else if (!enabled && currentlyEnabled) {
        const removedFromLoc = nextPlugins.filter((p) =>
          isPluginMatchingFeature(pluginsMap[p], feature),
        );
        nextPlugins = nextPlugins.filter(
          (p) => !isPluginMatchingFeature(pluginsMap[p], feature),
        );
        for (const pluginName of removedFromLoc) {
          if (
            autoPluginNames.has(pluginName) &&
            pluginsMap[pluginName] &&
            !isReferencedByOtherLocation(pluginName) &&
            !pluginsToRemove.includes(pluginName)
          ) {
            pluginsToRemove.push(pluginName);
          }
        }
      }
    };

    ensureFeature("compression", input.enableCompression, "compression", {
      category: "compression",
      gzip_level: 6,
      br_level: 6,
      zstd_level: 3,
    });
    ensureFeature(
      "security_headers",
      input.enableSecurityHeaders,
      "security-headers",
      {
        category: "response_headers",
        preset: "security",
        always: true,
      },
    );
    ensureFeature("auto_ban", input.enableAutoBan, "auto-ban", {
      category: "auto_ban",
      ban_duration: "15m",
      window: "1m",
      max_errors: 20,
      error_statuses: "401,403,404",
      block_path_threshold: 1,
      block_paths: ["/.env", "/wp-admin", "/.git"],
    });

    // Update target location (host, path, plugins) and sync host across
    // sibling locations in this site so the site remains unified.
    const originalHost = splitDomainList(targetLoc.host || "").join(",");
    const hostChanged = hostValue !== originalHost;

    for (const siteLoc of site.locations) {
      const existingLoc = config.locations?.[siteLoc.name];
      if (!existingLoc) {
        continue;
      }
      const isTarget = siteLoc.name === targetLocName;
      const nextLoc: Record<string, unknown> = { ...existingLoc };
      let dirty = false;

      if (hostChanged || isTarget) {
        const nextHost = hostValue;
        if ((existingLoc.host || "") !== nextHost) {
          if (nextHost) {
            nextLoc.host = nextHost;
          } else {
            delete nextLoc.host;
          }
          dirty = true;
        }
      }

      if (isTarget) {
        const nextPath = input.path.trim() || "/";
        if ((existingLoc.path || "/") !== nextPath) {
          nextLoc.path = nextPath;
          dirty = true;
        }
        const pluginsChanged =
          nextPlugins.length !== currentPlugins.length ||
          nextPlugins.some((p, i) => p !== currentPlugins[i]);
        if (pluginsChanged) {
          if (nextPlugins.length > 0) {
            nextLoc.plugins = nextPlugins;
          } else {
            delete nextLoc.plugins;
          }
          dirty = true;
        }
      }

      if (dirty) {
        ops.push({
          action: "update",
          category: "location",
          name: siteLoc.name,
          data: nextLoc,
        });
      }
    }

    for (const pluginName of pluginsToRemove) {
      ops.push({
        action: "remove",
        category: "plugin",
        name: pluginName,
      });
    }
  }

  // 3. Certificate and server TLS updates.
  if (input.tlsMode === "none") {
    // Only disable global_certificates on servers exclusively owned by this site
    // and remove certificate if exclusively owned and non-default.
    const siteLocationNames = new Set(site.locations.map((l) => l.name));
    for (const srvMeta of site.servers) {
      const srv = config.servers?.[srvMeta.name];
      if (!srv || !srv.global_certificates) {
        continue;
      }
      const otherLocations = (srv.locations || []).filter(
        (locName) => !siteLocationNames.has(locName),
      );
      if (otherLocations.length === 0) {
        const nextSrv: Record<string, unknown> = { ...srv };
        nextSrv.global_certificates = false;
        ops.push({
          action: "update",
          category: "server",
          name: srvMeta.name,
          data: nextSrv,
        });
      }
    }
    if (
      site.certificate &&
      certificatesMap[site.certificate.name] &&
      !certificatesMap[site.certificate.name]?.is_default &&
      !isCertificateSharedWithOtherSites(
        config,
        site,
        site.certificate.name,
        certificateInfos,
      )
    ) {
      ops.push({
        action: "remove",
        category: "certificate",
        name: site.certificate.name,
      });
    }
  } else {
    // Ensure server global_certificates = true when TLS is enabled.
    const serversToEnable = computeServersToEnableTls(config, site);
    for (const srvName of serversToEnable) {
      const srv = config.servers?.[srvName];
      if (srv) {
        ops.push({
          action: "update",
          category: "server",
          name: srvName,
          data: {
            ...srv,
            global_certificates: true,
          },
        });
      }
    }

    if (input.tlsMode === "existing") {
      const existingCertName = input.existingCertName?.trim() || "";
      const existingCert = existingCertName
        ? certificatesMap[existingCertName]
        : undefined;
      if (existingCert) {
        if (domains.length === 0) {
          if (!existingCert.is_default) {
            ops.push({
              action: "update",
              category: "certificate",
              name: existingCertName,
              data: {
                ...existingCert,
                is_default: true,
              },
            });
          }
        } else {
          const certDomains = collectCertificateDomains(
            existingCert,
            certificateInfos[existingCertName],
          );
          const missingDomains = domains.filter(
            (domain) =>
              !certDomains.some(
                (pattern) => matchCertPattern(pattern, domain) > 0,
              ),
          );
          if (missingDomains.length > 0) {
            const configuredDomains = splitDomainList(
              existingCert.domains || "",
            );
            const mergedDomains = Array.from(
              new Set([...configuredDomains, ...missingDomains]),
            );
            ops.push({
              action: "update",
              category: "certificate",
              name: existingCertName,
              data: {
                ...existingCert,
                domains: mergedDomains.join(","),
              },
            });
          }
        }
      }
    } else {
      const matchedName = site.certificate?.name;
      const canReuseMatched =
        Boolean(matchedName && certificatesMap[matchedName]) &&
        !isCertificateSharedWithOtherSites(
          config,
          site,
          matchedName!,
          certificateInfos,
        );
      const certName = canReuseMatched
        ? matchedName!
        : allocateCertName(site, domains, targetLocName, certificatesMap);
      const existingCert = canReuseMatched
        ? certificatesMap[certName]
        : undefined;

      if (input.tlsMode === "acme") {
        const nextCert: Record<string, unknown> = {
          ...buildPreservedCertFields(existingCert, "acme"),
          domains: hostValue,
          acme: existingCert?.acme?.trim() || "lets_encrypt",
        };
        if (
          !sameCertObject(
            existingCert as Record<string, unknown> | undefined,
            nextCert,
          )
        ) {
          ops.push({
            action: "update",
            category: "certificate",
            name: certName,
            data: nextCert,
          });
        }
      } else if (input.tlsMode === "local_ca") {
        const nextCert: Record<string, unknown> = {
          ...buildPreservedCertFields(existingCert, "local_ca"),
          domains: hostValue,
          local_ca: true,
        };
        if (
          !sameCertObject(
            existingCert as Record<string, unknown> | undefined,
            nextCert,
          )
        ) {
          ops.push({
            action: "update",
            category: "certificate",
            name: certName,
            data: nextCert,
          });
        }
      } else if (input.tlsMode === "custom") {
        const nextCert: Record<string, unknown> = {
          ...buildPreservedCertFields(existingCert, "custom"),
          ...(hostValue ? { domains: hostValue } : {}),
          tls_cert: (input.tlsCert || "").trim(),
          tls_key: (input.tlsKey || "").trim(),
        };
        if (
          !sameCertObject(
            existingCert as Record<string, unknown> | undefined,
            nextCert,
          )
        ) {
          ops.push({
            action: "update",
            category: "certificate",
            name: certName,
            data: nextCert,
          });
        }
      }
    }
  }

  return ops;
}

function entryExistsInConfig(
  config: ConfigData,
  category: SiteConfigWriteOperation["category"],
  name: string,
): boolean {
  switch (category) {
    case "server":
      return Boolean(config.servers?.[name]);
    case "location":
      return Boolean(config.locations?.[name]);
    case "upstream":
      return Boolean(config.upstreams?.[name]);
    case "plugin":
      return Boolean(config.plugins?.[name]);
    case "certificate":
      return Boolean(config.certificates?.[name]);
  }
}

export async function applySiteEditOperations(
  ops: SiteConfigWriteOperation[],
  client: ConfigMutationClient,
  getCurrentConfig?: () => ConfigData,
): Promise<void> {
  for (const op of ops) {
    if (op.action === "update" && op.data) {
      await client.update(op.category, op.name, op.data);
    } else if (op.action === "remove") {
      if (
        getCurrentConfig &&
        !entryExistsInConfig(getCurrentConfig(), op.category, op.name)
      ) {
        continue;
      }
      await client.remove(op.category, op.name);
    }
  }
}

export function suggestSiteTestRouteParams(site: DerivedSite): {
  server: string;
  host: string;
  path: string;
} {
  const tlsServer = site.servers.find((s) => s.tls);
  const server = tlsServer?.name || site.servers[0]?.name || "";
  const rawHost = site.domains[0] || "";
  let host = rawHost;
  if (rawHost.startsWith("*.")) {
    host = `www.${rawHost.slice(2)}`;
  } else if (rawHost.startsWith("~")) {
    host = "";
  }
  const rawPath = site.locations[0]?.path || "/";
  const path = rawPath.startsWith("=")
    ? rawPath.slice(1).trim() || "/"
    : rawPath.startsWith("~")
      ? "/"
      : rawPath;
  return { server, host, path };
}
