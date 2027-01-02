import HTTPError from "@/helpers/http-error";
import request from "@/helpers/request";
import { random } from "@/helpers/util";
import { create } from "zustand";

export interface CertificateInfo {
  domains?: string[];
  acme?: string | null;
  not_after: number;
  not_before: number;
  issuer?: string;
  issuer_cn?: string;
  is_ca?: boolean;
  ocsp_stapling?: boolean;
  ocsp_stapled?: boolean;
  chain_count?: number;
  renewal_days?: number;
}

export interface ConfigDiffResult {
  valid: boolean;
  updated_categories: string[];
  diff: string[];
  restart_required?: boolean;
  left_for_restart?: string[];
  restart_unsupported: string;
}

export interface BackupRestoreResult {
  dry_run?: boolean;
  applied?: boolean;
  categories_changed?: string[] | number;
  restart_required?: boolean;
  left_for_restart?: string[];
}

const RESTART_SENSITIVE_BACKUP_CATEGORIES = new Set([
  "basic",
  "server",
  "stream",
]);

export function normalizeRestartItems(items?: string[]): string[] {
  if (!items || items.length === 0) {
    return [];
  }
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const raw of items) {
    const trimmed = raw.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      normalized.push(trimmed);
    }
  }
  return normalized;
}

export function mergePendingRestartItems(
  existing: string[],
  incoming?: string[],
): string[] {
  return normalizeRestartItems([...existing, ...(incoming || [])]);
}

export function hasDiffRestartRequired(
  result?: Pick<
    ConfigDiffResult,
    "restart_required" | "left_for_restart"
  > | null,
): boolean {
  if (!result) {
    return false;
  }
  return (
    Boolean(result.restart_required) ||
    normalizeRestartItems(result.left_for_restart).length > 0
  );
}

export function getBackupRestartState(summary?: BackupRestoreResult | null): {
  restartRequired: boolean;
  items: string[];
} {
  if (!summary) {
    return { restartRequired: false, items: [] };
  }
  const explicitItems = normalizeRestartItems(summary.left_for_restart);
  if (Boolean(summary.restart_required) || explicitItems.length > 0) {
    return { restartRequired: true, items: explicitItems };
  }
  const changedCategories = Array.isArray(summary.categories_changed)
    ? normalizeRestartItems(summary.categories_changed).filter((cat) =>
        RESTART_SENSITIVE_BACKUP_CATEGORIES.has(cat),
      )
    : [];
  if (changedCategories.length > 0) {
    return { restartRequired: true, items: changedCategories };
  }
  return { restartRequired: false, items: [] };
}

export interface ConfigDigests {
  basic?: string;
  servers?: Record<string, string>;
  streams?: Record<string, string>;
  locations?: Record<string, string>;
  upstreams?: Record<string, string>;
  plugins?: Record<string, string>;
  certificates?: Record<string, string>;
  storages?: Record<string, string>;
}

export interface ConfigConflictDetail {
  code: string;
  message: string;
  category: string;
  name: string;
  expected_digest: string;
  current_digest?: string | null;
  current_config?: Record<string, unknown> | null;
}

export function isConfigConflictError(
  err: unknown,
): err is HTTPError & { data: ConfigConflictDetail } {
  if (!(err instanceof HTTPError) || err.status !== 409) {
    return false;
  }
  const data = err.data as Partial<ConfigConflictDetail> | undefined;
  return Boolean(data && data.code === "conflict" && data.category);
}

export interface ConfigSnapshotItem {
  id: string;
  created_at: number;
  source: string;
  remark: string;
  hash: string;
  lines: number;
  toml: string;
}

class DryRunCaptured extends Error {
  result: ConfigDiffResult;

  constructor(result: ConfigDiffResult) {
    super("dry_run_captured");
    this.result = result;
  }
}

interface MutationScope {
  dryRun: boolean;
  forceWrite: boolean;
  createOnly: boolean;
  createOnlyCategory: string | null;
}

interface AsyncLocalStorageLike<T> {
  getStore(): T | undefined;
  run<R>(store: T, callback: () => R): R;
}

function createScopeStorage(): AsyncLocalStorageLike<MutationScope> | null {
  try {
    const proc = (
      globalThis as {
        process?: {
          getBuiltinModule?: (name: string) => {
            AsyncLocalStorage?: new <T>() => AsyncLocalStorageLike<T>;
          };
        };
      }
    ).process;
    const mod = proc?.getBuiltinModule?.("node:async_hooks");
    if (mod?.AsyncLocalStorage) {
      return new mod.AsyncLocalStorage<MutationScope>();
    }
  } catch {
    // Browser runtimes have no node:async_hooks; fall back to scoped tokens.
  }
  return null;
}

const scopeStorage = createScopeStorage();
const dryRunTokens = new Set<symbol>();
const forceWriteTokens = new Set<symbol>();
const createOnlyStack: Array<{ token: symbol; category: string | null }> = [];
let scopeQueue: Promise<void> = Promise.resolve();
let syncScopeDepth = 0;

function getCurrentScope(): MutationScope {
  if (scopeStorage) {
    return (
      scopeStorage.getStore() ?? {
        dryRun: false,
        forceWrite: false,
        createOnly: false,
        createOnlyCategory: null,
      }
    );
  }
  return {
    dryRun: dryRunTokens.size > 0,
    forceWrite: forceWriteTokens.size > 0,
    createOnly: createOnlyStack.length > 0,
    createOnlyCategory:
      createOnlyStack.length > 0
        ? createOnlyStack[createOnlyStack.length - 1].category
        : null,
  };
}

async function withSerializedScope<T>(fn: () => Promise<T>): Promise<T> {
  if (syncScopeDepth > 0) {
    return await fn();
  }
  const prev = scopeQueue;
  let release!: () => void;
  scopeQueue = new Promise<void>((resolve) => {
    release = resolve;
  });
  await prev;
  try {
    return await fn();
  } finally {
    release();
  }
}

function invokeInSyncScope(fn: () => Promise<void>): Promise<void> {
  syncScopeDepth += 1;
  let pending: Promise<void>;
  try {
    pending = fn();
  } finally {
    syncScopeDepth -= 1;
  }
  return pending;
}

export interface Upstream {
  addrs: string[];
  discovery?: string;
  update_frequency?: string;
  dns_server?: string;
  dns_domain?: string;
  dns_search?: string;
  algo?: string;
  fail_open?: boolean;
  slow_start?: string;
  host?: string;
  sni?: string;
  alpn?: string;
  max_h2_streams?: number;
  strip_hop_by_hop?: boolean;
  strip_connection_nominated?: boolean;
  reject_malformed_connection_nominations?: boolean;
  h1_upgrade?: string;
  ca?: string;
  client_cert?: string;
  client_key?: string;
  h2_stream_window_size?: string;
  h2_connection_window_size?: string;
  h2_ping_interval?: string;
  health_check?: string;
  ipv4_only?: boolean;
  enable_tracer?: boolean;
  enable_backend_stats?: boolean;
  backend_failure_status_code?: string;
  circuit_break_max_consecutive_failures?: number;
  circuit_break_max_failure_percent?: number;
  circuit_break_min_requests_threshold?: number;
  circuit_break_half_open_consecutive_success_threshold?: number;
  circuit_break_open_duration?: string;
  backend_stats_interval?: string;
  backend_slow_threshold?: string;
  connection_timeout?: string;
  total_connection_timeout?: string;
  read_timeout?: string;
  idle_timeout?: string;
  write_timeout?: string;
  verify_cert?: boolean;
  tcp_idle?: string;
  tcp_interval?: string;
  tcp_user_timeout?: string;
  tcp_probe_count?: number;
  tcp_recv_buf?: string;
  tcp_fast_open?: boolean;
  send_proxy_protocol?: string;
  includes?: string[];
  remark?: string;
}

export interface Location {
  upstream: string;
  fallback_upstream?: string;
  path?: string;
  host?: string;
  weight?: number;
  proxy_set_headers?: string[];
  proxy_add_headers?: string[];
  max_retries?: number;
  max_retry_window?: string;
  retry_status_codes?: string;
  retry_non_idempotent?: boolean;
  fallback_on_status?: boolean;
  connection_timeout?: string;
  read_timeout?: string;
  write_timeout?: string;
  enable_reverse_proxy_headers?: boolean;
  rewrite?: string;
  client_max_body_size?: string;
  max_processing?: number;
  plugins?: string[];
  includes?: string[];
  grpc_web?: boolean;
  remark?: string;
  match_methods?: string[];
  match_headers?: string[];
  match_query?: string[];
  match_cookies?: string[];
  portal_show?: boolean;
  portal_name?: string;
  portal_description?: string;
  portal_icon?: string;
  portal_url?: string;
}

const utf8Encoder = new TextEncoder();

export function getLocationWeight(location: Location) {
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

export function getLocationPredicateCount(location: Location) {
  const hasItems = (items?: string[]) =>
    Array.isArray(items) && items.some((item) => item.trim().length > 0);
  return (
    Number(hasItems(location.match_methods)) +
    Number(hasItems(location.match_headers)) +
    Number(hasItems(location.match_query)) +
    Number(hasItems(location.match_cookies))
  );
}

export function compareLocationsByPriority(a?: Location, b?: Location) {
  const weightDiff =
    (b ? getLocationWeight(b) : -1) - (a ? getLocationWeight(a) : -1);
  if (weightDiff !== 0) {
    return weightDiff;
  }
  const countA = a ? getLocationPredicateCount(a) : 0;
  const countB = b ? getLocationPredicateCount(b) : 0;
  return countB - countA;
}

export interface Server {
  addr: string;
  access_log?: string;
  locations?: string[];
  threads?: number;
  tls_cert?: string;
  tls_key?: string;
  lets_encrypt?: string;
  certificate_file?: string;
  enabled_h2?: boolean;
  h2_max_concurrent_streams?: number;
  h2_max_header_list_size?: string;
  h2_initial_window_size?: string;
  h2_initial_connection_window_size?: string;
  h2_idle_timeout?: string;
  h1_pipelining?: boolean;
  keepalive_request_limit?: number;
  enable_server_timing?: boolean;
  global_certificates?: boolean;
  strict_sni?: boolean;
  ja4?: boolean;
  proxy_protocol?: boolean;
  downstream_read_timeout?: string;
  downstream_write_timeout?: string;
  min_send_rate?: string;
  total_drain_timeout?: string;
  allow_ips?: string[];
  deny_ips?: string[];
  reuse_port?: boolean;
  tls_cipher_list?: string;
  tls_ciphersuites?: string;
  tls_min_version?: string;
  tls_max_version?: string;
  tls_client_ca?: string;
  tls_client_crl?: string;
  tls_client_auth?: string;
  tcp_idle?: string;
  tcp_user_timeout?: string;
  tcp_interval?: string;
  tcp_probe_count?: number;
  tcp_fastopen?: number;
  prometheus_metrics?: string;
  otlp_exporter?: string;
  includes?: string[];
  modules?: string[];
  remark?: string;
}

export interface Certificate {
  domains?: string;
  tls_cert?: string;
  tls_key?: string;
  certificate_file?: string;
  tls_client_ca?: string;
  tls_client_auth?: string;
  tls_client_crl?: string;
  acme?: string;
  is_default?: boolean;
  dns_challenge?: boolean;
  tls_alpn_challenge?: boolean;
  dns_provider?: string;
  dns_service_url?: string;
  is_ca?: boolean;
  local_ca?: boolean;
  buffer_days?: number;
  acme_directory?: string;
  acme_ca?: string;
  acme_eab_kid?: string;
  acme_eab_hmac?: string;
  acme_contact?: string;
  acme_key_type?: string;
  ocsp_stapling?: boolean;
  remark?: string;
}

export interface Storage {
  category: string;
  secret?: string;
  value: string;
  remark?: string;
  created_at?: number;
}

export interface Stream {
  addr: string;
  protocol?: string;
  upstream?: string;
  fallback_upstream?: string;
  sni_routes?: Record<string, string>;
  proxy_protocol?: boolean;
  send_proxy_protocol?: string;
  access_log?: string;
  global_certificates?: boolean;
  tls_cipher_list?: string;
  tls_ciphersuites?: string;
  tls_min_version?: string;
  tls_max_version?: string;
  tls_client_ca?: string;
  tls_client_crl?: string;
  tls_client_auth?: string;
  connect_timeout?: string;
  idle_timeout?: string;
  sni_read_timeout?: string;
  max_connections?: number;
  udp_responses?: number;
  allow_ips?: string[];
  deny_ips?: string[];
  threads?: number;
  reuse_port?: boolean;
  tcp_fastopen?: number;
  tcp_idle?: string;
  tcp_interval?: string;
  tcp_user_timeout?: string;
  tcp_probe_count?: number;
  includes?: string[];
  remark?: string;
}

export interface Basic {
  error_template?: string;
  name?: string;
  labels?: string[];
  pid_file?: string;
  error_log?: string;
  upgrade_sock?: string;
  working_directory?: string;
  restart_ready_timeout?: string;
  user?: string;
  group?: string;
  threads?: number;
  max_blocking_threads?: number;
  work_stealing?: boolean;
  listener_tasks_per_fd?: number;
  downstream_tls_offload_threadpools?: number;
  downstream_tls_offload_thread_per_pool?: number;
  upstream_connect_offload_threadpools?: number;
  upstream_connect_offload_thread_per_pool?: number;
  grace_period?: string;
  graceful_shutdown_timeout?: string;
  shutdown_drain_delay?: string;
  upstream_keepalive_pool_size?: number;
  log_buffered_size?: string;
  log_format_json?: boolean;
  log_compress_algorithm?: string;
  log_compress_level?: number;
  log_compress_days_ago?: number;
  log_compress_time_point_hour?: number;
  log_level?: string;
  auto_restart_check_interval?: string;
  sentry?: string;
  pyroscope?: string;
  webhook?: string;
  webhook_type?: string;
  webhook_notifications?: string[];
  trusted_proxies?: string[];
  webhook_batch_window?: string;
  webhook_batch_max_events?: number;
  webhook_min_level?: string;
  webhook_headers?: string[];
  webhook_secret?: string;
  webhook_template?: string;
  webhook_retries?: number;
  docker_labels_enabled?: boolean;
  docker_labels_server?: string;
  docker_labels_tls_server?: string;
  traffic_enabled?: boolean;
  traffic_file?: string;
  auto_backup_interval?: string;
  auto_backup_dir?: string;
  auto_backup_max_count?: number;
  auto_backup_passphrase?: string;
}

interface Config {
  basic: Basic;
  upstreams?: Record<string, Upstream>;
  locations?: Record<string, Location>;
  servers?: Record<string, Server>;
  streams?: Record<string, Stream>;
  plugins?: Record<string, Record<string, unknown>>;
  certificates?: Record<string, Certificate>;
  storages?: Record<string, Storage>;
}

export interface History {
  created_at: number;
  data: Record<string, unknown>;
}

export interface QuickSitePayload {
  name: string;
  domains: string[];
  upstreams: string[];
  path?: string;
  addr?: string;
  existing_server?: string;
  tls_mode: "none" | "acme" | "local_ca" | "custom";
  tls_cert?: string;
  tls_key?: string;
  enable_reverse_proxy_headers?: boolean;
  enable_compression?: boolean;
  enable_security_headers?: boolean;
}

export interface QuickSiteResult {
  server: string;
  server_created: boolean;
  location: string;
  upstream: string;
  certificate?: string;
  plugins: string[];
}

export interface PresetPluginDef {
  name: string;
  config: Record<string, unknown>;
}

export interface ApplyPluginPresetPayload {
  save_preset_name?: string;
  save_preset_description?: string;
  plugins?: PresetPluginDef[];
  plugin_names?: string[];
  locations?: string[];
  position?: "prepend" | "append";
  overwrite_plugins?: boolean;
}

export interface ApplyPluginPresetResult {
  created_plugins: string[];
  reused_plugins: string[];
  updated_locations: string[];
  saved_preset?: string;
}

export interface BatchUpsertOp {
  category: string;
  name: string;
  config: Record<string, unknown>;
  expected_digest?: string;
}

export interface BatchDeleteOp {
  category: string;
  name: string;
  expected_digest?: string;
}

export interface BatchConfigParams {
  upserts?: BatchUpsertOp[];
  deletes?: BatchDeleteOp[];
  remark?: string;
}

interface ConfigState {
  data: Config;
  digests: ConfigDigests;
  certificateInfos: Record<string, CertificateInfo>;
  certificateInfosInitialized: boolean;
  originalToml: string;
  fullToml: string;
  hcl: string;
  kdl: string;
  initialized: boolean;
  version: string;
  pendingRestartItems: string[];
  pendingRestart: boolean;
  recordDiffResult: (
    result?: Pick<
      ConfigDiffResult,
      "restart_required" | "left_for_restart"
    > | null,
  ) => boolean;
  markPendingRestart: (items?: string[]) => void;
  clearPendingRestart: () => void;
  fetch: () => Promise<Config>;
  reloadLatest: () => Promise<Config>;
  getEntryDigest: (category: string, name: string) => string | undefined;
  fetchFullConfig: () => Promise<void>;
  update: (
    category: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<void>;
  batchUpdate: (params: BatchConfigParams) => Promise<ConfigDiffResult>;
  runForceWrite: (runSave: () => Promise<void>) => Promise<void>;
  runCreateOnly: (
    runSave: () => Promise<void>,
    onlyCategory?: string,
  ) => Promise<void>;
  captureDryRun: (
    runSave: () => Promise<void>,
  ) => Promise<ConfigDiffResult | null>;
  previewImportDiff: (
    data: string,
    format?: "toml" | "hcl" | "kdl",
  ) => Promise<ConfigDiffResult>;
  importToml: (data: string, format?: "toml" | "hcl" | "kdl") => Promise<void>;
  getSnapshots: () => Promise<ConfigSnapshotItem[]>;
  createSnapshot: (remark?: string) => Promise<ConfigSnapshotItem>;
  createQuickSite: (payload: QuickSitePayload) => Promise<QuickSiteResult>;
  applyPluginPreset: (
    payload: ApplyPluginPresetPayload,
  ) => Promise<ApplyPluginPresetResult>;
  remove: (category: string, name: string) => Promise<void>;
  getIncludeOptions: (category?: string) => string[];
  getCertificateInfos: () => Promise<Record<string, CertificateInfo>>;
  getHistory: (category: string, name: string) => Promise<History[]>;
}

function lookupEntryDigest(
  digests: ConfigDigests,
  category: string,
  name: string,
): string | undefined {
  switch (category) {
    case "basic":
    case "pingap":
      return digests.basic;
    case "server":
      return digests.servers?.[name];
    case "stream":
      return digests.streams?.[name];
    case "location":
      return digests.locations?.[name];
    case "upstream":
      return digests.upstreams?.[name];
    case "plugin":
      return digests.plugins?.[name];
    case "certificate":
      return digests.certificates?.[name];
    case "storage":
      return digests.storages?.[name];
    default:
      return undefined;
  }
}

const useConfigState = create<ConfigState>()((set, get) => ({
  data: {
    basic: {} as Basic,
  },
  digests: {},
  certificateInfos: {},
  certificateInfosInitialized: false,
  fullToml: "",
  originalToml: "",
  hcl: "",
  kdl: "",
  version: random(),
  initialized: false,
  pendingRestartItems: [],
  pendingRestart: false,
  markPendingRestart: (items?: string[]) => {
    set((state) => ({
      pendingRestart: true,
      pendingRestartItems: mergePendingRestartItems(
        state.pendingRestartItems,
        items,
      ),
    }));
  },
  clearPendingRestart: () => {
    set({
      pendingRestart: false,
      pendingRestartItems: [],
    });
  },
  recordDiffResult: (result) => {
    if (!hasDiffRestartRequired(result)) {
      return false;
    }
    get().markPendingRestart(result?.left_for_restart);
    return true;
  },
  fetch: async () => {
    const { data } = await request.get<Config & { digests?: ConfigDigests }>(
      "/configs",
    );
    const { digests, ...configData } = data;
    set({
      initialized: true,
      data: configData as Config,
      digests: digests || {},
    });
    return configData as Config;
  },
  reloadLatest: async () => {
    const configData = await get().fetch();
    set({
      version: random(),
    });
    return configData;
  },
  getEntryDigest: (category: string, name: string) => {
    return lookupEntryDigest(get().digests, category, name);
  },
  fetchFullConfig: async () => {
    const { data } = await request.get<{
      full: string;
      hcl: string;
      kdl: string;
      original: string;
    }>("/configs/full");
    set({
      fullToml: data.full || "",
      originalToml: data.original || "",
      hcl: data.hcl || "",
      kdl: data.kdl || "",
    });
    return;
  },
  update: async (
    category: string,
    name: string,
    data: Record<string, unknown>,
  ) => {
    const scope = getCurrentScope();
    const updateData: Record<string, unknown> = {};
    Object.keys(data).forEach((key) => {
      if (data[key] == null) {
        return;
      }
      updateData[key] = data[key];
    });
    const encodedCategory = encodeURIComponent(category);
    const encodedName = encodeURIComponent(name);
    const headers: Record<string, string> = {};
    if (!scope.forceWrite && get().initialized) {
      if (
        scope.createOnly &&
        (!scope.createOnlyCategory || scope.createOnlyCategory === category) &&
        category !== "basic" &&
        category !== "pingap"
      ) {
        headers["If-None-Match"] = "*";
      } else {
        const digest = get().getEntryDigest(category, name);
        if (digest) {
          headers["If-Match"] = `"${digest}"`;
        } else if (category !== "basic" && category !== "pingap") {
          headers["If-None-Match"] = "*";
        }
      }
    }
    if (scope.dryRun) {
      const { data: diffResult } = await request.post<ConfigDiffResult>(
        `/configs/${encodedCategory}/${encodedName}?dry_run=1`,
        updateData,
        { headers },
      );
      throw new DryRunCaptured(diffResult);
    }
    await request.post(
      `/configs/${encodedCategory}/${encodedName}`,
      updateData,
      { headers },
    );
    await get().fetch();
    set({
      version: random(),
    });
  },
  batchUpdate: async (params: BatchConfigParams) => {
    const scope = getCurrentScope();
    const initialized = get().initialized;

    const resolveUpsertDigest = (
      category: string,
      name: string,
      explicit?: string,
    ): string | undefined => {
      if (scope.forceWrite) {
        return undefined;
      }
      if (explicit !== undefined) {
        return explicit;
      }
      if (!initialized) {
        return undefined;
      }
      if (
        scope.createOnly &&
        (!scope.createOnlyCategory || scope.createOnlyCategory === category) &&
        category !== "basic" &&
        category !== "pingap"
      ) {
        return "";
      }
      const digest = get().getEntryDigest(category, name);
      if (digest) {
        return digest;
      }
      if (category !== "basic" && category !== "pingap") {
        return "";
      }
      return undefined;
    };

    const resolveDeleteDigest = (
      category: string,
      name: string,
      explicit?: string,
    ): string | undefined => {
      if (scope.forceWrite) {
        return undefined;
      }
      if (explicit !== undefined) {
        return explicit;
      }
      if (!initialized) {
        return undefined;
      }
      return get().getEntryDigest(category, name);
    };

    const upserts = (params.upserts || []).map((op) => {
      const cleanedConfig: Record<string, unknown> = {};
      Object.keys(op.config).forEach((key) => {
        if (op.config[key] == null) {
          return;
        }
        cleanedConfig[key] = op.config[key];
      });
      const expectedDigest = resolveUpsertDigest(
        op.category,
        op.name,
        op.expected_digest,
      );
      return {
        category: op.category,
        name: op.name,
        config: cleanedConfig,
        ...(expectedDigest !== undefined
          ? { expected_digest: expectedDigest }
          : {}),
      };
    });

    const deletes = (params.deletes || []).map((op) => {
      const expectedDigest = resolveDeleteDigest(
        op.category,
        op.name,
        op.expected_digest,
      );
      return {
        category: op.category,
        name: op.name,
        ...(expectedDigest !== undefined
          ? { expected_digest: expectedDigest }
          : {}),
      };
    });

    const body: BatchConfigParams = {
      ...(params.upserts !== undefined ? { upserts } : {}),
      ...(params.deletes !== undefined ? { deletes } : {}),
      ...(params.remark ? { remark: params.remark } : {}),
    };

    if (scope.dryRun) {
      const { data: diffResult } = await request.post<ConfigDiffResult>(
        "/configs/batch?dry_run=1",
        body,
      );
      throw new DryRunCaptured(diffResult);
    }

    const { data: diffResult } = await request.post<ConfigDiffResult>(
      "/configs/batch",
      body,
    );
    await get().fetch();
    get().recordDiffResult(diffResult);
    set({
      version: random(),
    });
    return diffResult;
  },
  runForceWrite: async (runSave: () => Promise<void>) => {
    if (scopeStorage) {
      const parent = scopeStorage.getStore();
      await scopeStorage.run(
        {
          dryRun: parent?.dryRun ?? false,
          forceWrite: true,
          createOnly: parent?.createOnly ?? false,
          createOnlyCategory: parent?.createOnlyCategory ?? null,
        },
        runSave,
      );
      return;
    }
    await withSerializedScope(async () => {
      const token = Symbol("forceWrite");
      forceWriteTokens.add(token);
      try {
        await invokeInSyncScope(runSave);
      } finally {
        forceWriteTokens.delete(token);
      }
    });
  },
  runCreateOnly: async (
    runSave: () => Promise<void>,
    onlyCategory?: string,
  ) => {
    const nextCategory = onlyCategory || null;
    if (scopeStorage) {
      const parent = scopeStorage.getStore();
      await scopeStorage.run(
        {
          dryRun: parent?.dryRun ?? false,
          forceWrite: parent?.forceWrite ?? false,
          createOnly: true,
          createOnlyCategory: nextCategory,
        },
        runSave,
      );
      return;
    }
    await withSerializedScope(async () => {
      const token = Symbol("createOnly");
      createOnlyStack.push({ token, category: nextCategory });
      try {
        await invokeInSyncScope(runSave);
      } finally {
        const idx = createOnlyStack.findIndex((item) => item.token === token);
        if (idx !== -1) {
          createOnlyStack.splice(idx, 1);
        }
      }
    });
  },
  captureDryRun: async (runSave: () => Promise<void>) => {
    if (scopeStorage) {
      const parent = scopeStorage.getStore();
      try {
        await scopeStorage.run(
          {
            dryRun: true,
            forceWrite: parent?.forceWrite ?? false,
            createOnly: parent?.createOnly ?? false,
            createOnlyCategory: parent?.createOnlyCategory ?? null,
          },
          runSave,
        );
        return null;
      } catch (err) {
        if (err instanceof DryRunCaptured) {
          return err.result;
        }
        throw err;
      }
    }
    return await withSerializedScope(async () => {
      const token = Symbol("dryRun");
      dryRunTokens.add(token);
      try {
        await invokeInSyncScope(runSave);
        return null;
      } catch (err) {
        if (err instanceof DryRunCaptured) {
          return err.result;
        }
        throw err;
      } finally {
        dryRunTokens.delete(token);
      }
    });
  },
  previewImportDiff: async (data: string, format?: "toml" | "hcl" | "kdl") => {
    const url = format ? `/configs/diff?format=${format}` : "/configs/diff";
    const { data: diffResult } = await request.post<ConfigDiffResult>(
      url,
      data,
    );
    return diffResult;
  },
  importToml: async (data: string, format?: "toml" | "hcl" | "kdl") => {
    const url = format ? `/configs/import?format=${format}` : "/configs/import";
    await request.post(url, data);
    await get().fetch();
    set({
      version: random(),
    });
  },
  getSnapshots: async () => {
    const { data } = await request.get<{ snapshots?: ConfigSnapshotItem[] }>(
      "/configs/snapshots",
    );
    return data.snapshots || [];
  },
  createSnapshot: async (remark?: string) => {
    const { data } = await request.post<ConfigSnapshotItem>(
      "/configs/snapshots",
      { remark },
    );
    return data;
  },
  createQuickSite: async (payload: QuickSitePayload) => {
    const { data } = await request.post<QuickSiteResult>(
      `/configs/quick-site`,
      payload,
    );
    await get().fetch();
    try {
      await get().getCertificateInfos();
    } catch {
      // Certificate metadata refresh is best-effort.
    }
    if (data.server_created) {
      get().markPendingRestart(data.server ? [`server:${data.server}`] : []);
    }
    set({
      version: random(),
    });
    return data;
  },
  applyPluginPreset: async (payload: ApplyPluginPresetPayload) => {
    const { data } = await request.post<ApplyPluginPresetResult>(
      `/configs/apply-plugin-preset`,
      payload,
    );
    await get().fetch();
    set({
      version: random(),
    });
    return data;
  },
  remove: async (category: string, name: string) => {
    const scope = getCurrentScope();
    const headers: Record<string, string> = {};
    if (!scope.forceWrite && get().initialized) {
      const digest = get().getEntryDigest(category, name);
      if (digest) {
        headers["If-Match"] = `"${digest}"`;
      }
    }
    await request.delete(
      `/configs/${encodeURIComponent(category)}/${encodeURIComponent(name)}`,
      { headers },
    );
    await get().fetch();
    set({
      version: random(),
    });
  },
  getIncludeOptions: (category?: string) => {
    const storages = get().data.storages || {};
    const keys = Object.keys(storages);
    if (!category) {
      return keys.filter((key) => storages[key]?.category !== "plugin_preset");
    }
    const includes: string[] = [];
    keys.forEach((key) => {
      const storage = storages[key];
      if (storage.category === category) {
        includes.push(key);
      }
    });
    return includes;
  },
  getCertificateInfos: async () => {
    const { data } =
      await request.get<Record<string, CertificateInfo>>(`/certificates`);
    set({
      certificateInfos: data,
      certificateInfosInitialized: true,
    });
    return data;
  },
  getHistory: async (category: string, name: string) => {
    const { data } = await request.get<{ history: History[] }>(
      `/config-history/${encodeURIComponent(category)}/${encodeURIComponent(name)}`,
    );
    return data.history;
  },
}));

export default useConfigState;
