import type { Basic } from "../states/config.ts";

export type ImportSourceFormat = "toml" | "hcl" | "kdl" | "nginx" | "caddy";
export type ConfigTabValue =
  | "original"
  | "full"
  | "hcl"
  | "kdl"
  | "snapshots"
  | "import"
  | "backup";

export interface AutoBackupFileInfo {
  name: string;
  size: number;
  modified_at: number;
}

export interface AutoBackupStatus {
  enabled: boolean;
  interval: string | null;
  interval_secs: number | null;
  dir: string;
  max_count: number;
  encrypted: boolean;
  last_backup_at: number | null;
  last_backup_file: string | null;
  last_error: string | null;
  files: AutoBackupFileInfo[];
}

export interface BackupDryRunSummary {
  dry_run?: boolean;
  applied?: boolean;
  categories_changed: string[] | number;
  items_added: number;
  items_updated: number;
  items_removed?: number;
  items_unchanged: number;
  acme_files_count: number;
  local_ca_files_count?: number;
  has_traffic_snapshot: boolean;
  restart_required?: boolean;
  left_for_restart?: string[];
}

export const AUTO_BACKUP_PRESET_INTERVALS = ["12h", "24h", "7d"] as const;

export function formatBackupBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 1024) {
    return `${Math.max(0, Math.round(bytes))} B`;
  }
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(value >= 10 ? 1 : 2)} ${units[idx]}`;
}

export function normalizeAutoBackupIntervalSelect(
  interval?: string | null,
): string {
  const trimmed = (interval || "").trim();
  if (!trimmed || trimmed === "0" || trimmed === "0s") {
    return "off";
  }
  return trimmed;
}

export function isMaskedPassphrase(value?: string | null): boolean {
  if (!value) {
    return false;
  }
  return value === "******" || value.startsWith("crc32:");
}

export function buildAutoBackupBasicPayload(input: {
  basic: Basic;
  intervalValue: string;
  dirValue: string;
  maxCountValue: string;
  passphraseMode: "keep" | "set" | "clear";
  passphraseInput: string;
}): { payload: Record<string, unknown> } | { error: "invalid_max_count" } {
  const nextBasic: Record<string, unknown> = { ...input.basic };
  if (!input.intervalValue || input.intervalValue === "off") {
    delete nextBasic.auto_backup_interval;
  } else {
    nextBasic.auto_backup_interval = input.intervalValue;
  }

  const trimmedDir = input.dirValue.trim();
  if (!trimmedDir) {
    delete nextBasic.auto_backup_dir;
  } else {
    nextBasic.auto_backup_dir = trimmedDir;
  }

  const trimmedMax = input.maxCountValue.trim();
  if (!trimmedMax) {
    delete nextBasic.auto_backup_max_count;
  } else {
    const parsed = Number(trimmedMax);
    if (!Number.isInteger(parsed) || parsed < 1) {
      return { error: "invalid_max_count" };
    }
    nextBasic.auto_backup_max_count = parsed;
  }

  if (input.passphraseMode === "clear") {
    delete nextBasic.auto_backup_passphrase;
  } else if (
    input.passphraseMode === "set" &&
    input.passphraseInput.length > 0 &&
    !isMaskedPassphrase(input.passphraseInput)
  ) {
    nextBasic.auto_backup_passphrase = input.passphraseInput;
  } else if (input.basic.auto_backup_passphrase === "") {
    delete nextBasic.auto_backup_passphrase;
  }

  return { payload: nextBasic };
}

export function isAutoBackupDirty(input: {
  readOnly: boolean;
  basic: Basic;
  intervalValue: string;
  dirValue: string;
  maxCountValue: string;
  passphraseMode: "keep" | "set" | "clear";
  passphraseInput: string;
}): boolean {
  if (input.readOnly) {
    return false;
  }
  const baselineInterval = normalizeAutoBackupIntervalSelect(
    input.basic.auto_backup_interval,
  );
  const baselineDir = input.basic.auto_backup_dir || "";
  const baselineMaxCount =
    input.basic.auto_backup_max_count != null
      ? String(input.basic.auto_backup_max_count)
      : "";
  return (
    input.intervalValue !== baselineInterval ||
    input.dirValue.trim() !== baselineDir.trim() ||
    input.maxCountValue.trim() !== baselineMaxCount.trim() ||
    input.passphraseMode === "clear" ||
    (input.passphraseMode === "set" &&
      input.passphraseInput.length > 0 &&
      !isMaskedPassphrase(input.passphraseInput))
  );
}

const IGNORED_IMPORT_FILENAMES = new Set([
  "mime.types",
  "fastcgi_params",
  "fastcgi.conf",
  "uwsgi_params",
  "scgi_params",
  "koi-utf",
  "koi-win",
  "win-utf",
]);

const IGNORED_IMPORT_SUFFIXES = [
  "~",
  ".bak",
  ".old",
  ".orig",
  ".swp",
  ".swo",
  ".save",
  ".sample",
  ".default",
  ".pem",
  ".crt",
  ".cer",
  ".key",
  ".der",
  ".pfx",
  ".p12",
  ".csr",
  ".srl",
  ".crl",
  ".log",
  ".pid",
  ".sock",
  ".html",
  ".htm",
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".svg",
  ".woff",
  ".woff2",
];

export function isIgnoredImportPath(
  relPath: string,
  hasEnabledDirs: boolean,
): boolean {
  const normalized = relPath.replace(/\\/g, "/");
  const segments = normalized.split("/").filter(Boolean);
  const fileName = segments[segments.length - 1] || "";
  const lowerName = fileName.toLowerCase();
  if (!fileName) {
    return true;
  }
  if (
    hasEnabledDirs &&
    segments.some(
      (seg) => seg === "sites-available" || seg === "modules-available",
    )
  ) {
    return true;
  }
  if (segments.some((seg) => seg.startsWith(".") && seg !== ".htpasswd")) {
    return true;
  }
  if (IGNORED_IMPORT_FILENAMES.has(lowerName)) {
    return true;
  }
  return IGNORED_IMPORT_SUFFIXES.some((suffix) => lowerName.endsWith(suffix));
}

export function classifySingleImportFile(
  fileName: string,
  content: string,
  currentFormat: ImportSourceFormat,
): {
  format?: ImportSourceFormat;
  importText?: string;
  sourceText?: string;
  clearImportText?: boolean;
} {
  const lowerName = fileName.toLowerCase();
  if (lowerName.endsWith(".json")) {
    const parsed = JSON.parse(content) as {
      original_toml?: unknown;
      full_toml?: unknown;
      toml?: unknown;
    };
    const extracted =
      (typeof parsed.original_toml === "string" && parsed.original_toml) ||
      (typeof parsed.full_toml === "string" && parsed.full_toml) ||
      (typeof parsed.toml === "string" && parsed.toml) ||
      "";
    if (!extracted.trim()) {
      throw new Error(
        "JSON bundle does not contain original_toml, full_toml, or toml.",
      );
    }
    return {
      format: "toml",
      importText: extracted,
    };
  }
  if (lowerName.endsWith(".hcl")) {
    return { format: "hcl", importText: content };
  }
  if (lowerName.endsWith(".kdl")) {
    return { format: "kdl", importText: content };
  }
  if (lowerName.endsWith(".toml")) {
    return { format: "toml", importText: content };
  }
  if (lowerName.endsWith(".conf") || lowerName.includes("nginx")) {
    return { format: "nginx", sourceText: content, clearImportText: true };
  }
  if (lowerName.includes("caddy")) {
    return { format: "caddy", sourceText: content, clearImportText: true };
  }
  if (currentFormat === "nginx" || currentFormat === "caddy") {
    return { sourceText: content };
  }
  return { importText: content };
}

export function assembleFolderImportPlan(
  entries: Array<{ path: string; content: string }>,
): {
  filesMap: Record<string, string>;
  format: "nginx" | "caddy";
  sourceText: string;
} {
  const hasEnabledDirs = entries.some(
    (entry) =>
      entry.path.includes("sites-enabled/") ||
      entry.path.includes("modules-enabled/"),
  );
  const filesMap: Record<string, string> = {};
  for (const entry of entries) {
    if (!entry.path || isIgnoredImportPath(entry.path, hasEnabledDirs)) {
      continue;
    }
    filesMap[entry.path] = entry.content;
  }
  const keys = Object.keys(filesMap).sort();
  if (keys.length === 0) {
    throw new Error("No readable configuration files found.");
  }
  if (keys.includes("nginx.conf")) {
    return {
      filesMap,
      format: "nginx",
      sourceText: filesMap["nginx.conf"],
    };
  }
  if (keys.includes("Caddyfile")) {
    return {
      filesMap,
      format: "caddy",
      sourceText: filesMap["Caddyfile"],
    };
  }
  const hasCaddy = keys.some(
    (k) =>
      k.toLowerCase().includes("caddy") || k.toLowerCase().endsWith(".caddy"),
  );
  const combined = keys
    .filter((k) => !k.endsWith(".htpasswd") && !k.endsWith(".passwd"))
    .map((k) => `# --- ${k} ---\n${filesMap[k]}`)
    .join("\n\n");
  return {
    filesMap,
    format: hasCaddy ? "caddy" : "nginx",
    sourceText: combined,
  };
}

export function sanitizeBackupFilenamePrefix(name?: string | null): string {
  const cleaned = (name || "pingap")
    .trim()
    .replace(/[^a-zA-Z0-9._-]+/g, "-");
  return cleaned || "pingap";
}

export function resolveConfigTab(
  tabParam: string | null,
  readOnly: boolean,
): ConfigTabValue {
  const validTabs: ConfigTabValue[] = readOnly
    ? ["original", "full", "hcl", "kdl", "snapshots", "backup"]
    : ["original", "full", "hcl", "kdl", "snapshots", "import", "backup"];
  return tabParam && validTabs.includes(tabParam as ConfigTabValue)
    ? (tabParam as ConfigTabValue)
    : "original";
}

export function resolveImportFormat(
  formatParam: string | null,
): ImportSourceFormat {
  const validFormats: ImportSourceFormat[] = [
    "toml",
    "hcl",
    "kdl",
    "nginx",
    "caddy",
  ];
  return formatParam && validFormats.includes(formatParam as ImportSourceFormat)
    ? (formatParam as ImportSourceFormat)
    : "toml";
}
