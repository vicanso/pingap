import HTTPError from "@/helpers/http-error";
import request from "@/helpers/request";
import { formatError } from "@/helpers/util";
import { create } from "zustand";

interface UpstreamHealthyStatus {
  healthy: number;
  total: number;
  unhealthy_backends: string[];
}

export interface BuiltinPluginInfo {
  name: string;
  category: string;
  step: string;
}

export interface BasicInfo {
  start_time: number;
  version: string;
  rustc_version: string;
  git_hash: string;
  memory: string;
  arch: string;
  kernel: string;
  config_hash: string;
  pid: string;
  user: string;
  group: string;
  threads: number;
  accepted: number;
  processing: number;
  cpus: number;
  physical_cpus: number;
  used_memory: string;
  total_memory: string;
  features: string[];
  fd_count: number;
  tcp_count: number;
  tcp6_count: number;
  supported_plugins: string[];
  builtin_plugins?: BuiltinPluginInfo[];
  support_history: boolean;
  // The account may look and not change: the page leaves out what it can
  // not do. The server refuses those requests whatever the page shows.
  read_only: boolean;
  // Why this process cannot be restarted from the page, where it cannot:
  // "container", "foreground" or "platform". Empty where it can.
  restart_unsupported: string;
  mcp_enabled?: boolean;
  totp_enabled?: boolean;
  admin_auth_enabled?: boolean;
  admin_insecure_http?: boolean;
  upstream_healthy_status: Record<string, UpstreamHealthyStatus>;
  // The run before this one, where it did not end cleanly: it crashed,
  // panicked or was killed, and was started again.
  abnormal_exit?: AbnormalExit | null;
}

export type Basic = BasicInfo;

const DEFAULT_BUILTIN_PROXY_PLUGINS: BuiltinPluginInfo[] = [
  {
    name: "pingap:compression",
    category: "compression",
    step: "early_request",
  },
  {
    name: "pingap:compressionUpstream",
    category: "compression",
    step: "early_request",
  },
  {
    name: "pingap:ping",
    category: "ping",
    step: "request",
  },
  {
    name: "pingap:stats",
    category: "stats",
    step: "request",
  },
  {
    name: "pingap:requestId",
    category: "request_id",
    step: "request",
  },
  {
    name: "pingap:acceptEncodingAdjustment",
    category: "accept_encoding",
    step: "early_request",
  },
];

export function getBuiltinProxyPlugins(
  info?: Partial<BasicInfo>,
): BuiltinPluginInfo[] {
  if (info?.builtin_plugins && info.builtin_plugins.length > 0) {
    return info.builtin_plugins;
  }
  return DEFAULT_BUILTIN_PROXY_PLUGINS;
}

interface AbnormalExit {
  pid: number;
  // When that process started, in seconds since the epoch.
  started: number;
  // What it panicked with, and where.
  panic?: string;
}

interface ConfigState {
  data: BasicInfo;
  initialized: boolean;
  offline: boolean;
  lastError: string;
  setOffline: (offline: boolean, lastError?: string) => void;
  fetch: (totpCode?: string, interactive?: boolean) => Promise<BasicInfo>;
  restart: () => Promise<void>;
}

const useBasicState = create<ConfigState>()((set) => ({
  data: {
    start_time: 0,
    version: "",
    rustc_version: "",
    git_hash: "",
    memory: "",
    arch: "",
    kernel: "",
    config_hash: "",
    pid: "",
    user: "",
    group: "",
    threads: 0,
    accepted: 0,
    processing: 0,
    cpus: 0,
    physical_cpus: 0,
    used_memory: "",
    total_memory: "",
    features: [],
    fd_count: 0,
    tcp_count: 0,
    tcp6_count: 0,
    supported_plugins: [],
    upstream_healthy_status: {},
    support_history: false,
    read_only: false,
    restart_unsupported: "",
  },
  initialized: false,
  offline: false,
  lastError: "",
  setOffline: (offline: boolean, lastError = "") => {
    set({
      offline,
      lastError: offline ? lastError : "",
    });
  },
  fetch: async (totpCode?: string, interactive?: boolean) => {
    const trimmedTotp = totpCode?.trim();
    const headers: Record<string, string> = {};
    if (trimmedTotp) {
      headers["X-Pingap-Totp"] = trimmedTotp;
    }
    if (interactive) {
      headers["X-Pingap-Totp-Interactive"] = "true";
    }
    try {
      const { data } = await request.get<BasicInfo>(
        "/basic",
        Object.keys(headers).length > 0 ? { headers } : undefined,
      );
      set({
        initialized: true,
        data,
        offline: false,
        lastError: "",
      });
      return data;
    } catch (err) {
      const status = (err as HTTPError | { status?: number })?.status;
      if (status !== 401) {
        set({
          offline: true,
          lastError: formatError(err),
        });
      }
      throw err;
    }
  },
  restart: async () => {
    // Answered when the new process has reported ready, or when it is
    // clear that it will not: up to `restart_ready_timeout`, a minute
    // unless configured. Cut off at the ten seconds every other request
    // gets, a restart that went through was told as one that failed.
    await request.post("/restart", undefined, { timeout: 0 });
  },
}));

export default useBasicState;
