import request from "@/helpers/request";
import { create } from "zustand";

interface UpstreamHealthyStatus {
  healthy: number;
  total: number;
  unhealthy_backends: string[];
}

interface Basic {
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

interface AbnormalExit {
  pid: number;
  // When that process started, in seconds since the epoch.
  started: number;
  // What it panicked with, and where.
  panic?: string;
}

interface ConfigState {
  data: Basic;
  initialized: boolean;
  fetch: (totpCode?: string, interactive?: boolean) => Promise<Basic>;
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
  fetch: async (totpCode?: string, interactive?: boolean) => {
    const trimmedTotp = totpCode?.trim();
    const headers: Record<string, string> = {};
    if (trimmedTotp) {
      headers["X-Pingap-Totp"] = trimmedTotp;
    }
    if (interactive) {
      headers["X-Pingap-Totp-Interactive"] = "true";
    }
    const { data } = await request.get<Basic>(
      "/basic",
      Object.keys(headers).length > 0 ? { headers } : undefined,
    );
    set({
      initialized: true,
      data,
    });
    return data;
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
