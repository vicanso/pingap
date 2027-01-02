import { BASIC, CERTIFICATES, CONFIG, PLUGINS } from "../route-paths.ts";
import type useBasicState from "@/states/basic";
import type { ConfigData } from "./sites.ts";

export type BasicInfoData = ReturnType<typeof useBasicState.getState>["data"];

export const LAST_BACKUP_AT_STORAGE_KEY = "pingap.last_backup_at";
export const ONBOARDING_DISMISSED_STORAGE_KEY = "pingap.onboarding_dismissed";

export type OnboardingStepId =
  | "admin_auth"
  | "first_site"
  | "https"
  | "notifications"
  | "first_backup";

export interface OnboardingStep {
  id: OnboardingStepId;
  done: boolean;
  ctaTo?: string;
  ctaAction?: "open_quick_site";
  totpActive?: boolean;
}

export interface OnboardingChecklistInput {
  config: ConfigData;
  basicInfo: Partial<BasicInfoData>;
  lastBackupAt?: number | null;
}

export interface OnboardingChecklistResult {
  steps: OnboardingStep[];
  completedCount: number;
  totalCount: number;
  allDone: boolean;
}

function hasNonEmptyCredentialList(value: unknown): boolean {
  if (typeof value === "string") {
    return value.trim().length > 0;
  }
  if (!Array.isArray(value)) {
    return false;
  }
  return value.some(
    (entry) => typeof entry === "string" && entry.trim().length > 0,
  );
}

function findAdminPlugins(
  plugins?: Record<string, Record<string, unknown>>,
): Array<[string, Record<string, unknown>]> {
  return Object.entries(plugins || {})
    .filter(([, plugin]) => plugin?.category === "admin")
    .sort(([a], [b]) => a.localeCompare(b));
}

function adminPluginHasAuth(plugin: Record<string, unknown>): boolean {
  return (
    hasNonEmptyCredentialList(plugin.authorizations) ||
    hasNonEmptyCredentialList(plugin.tokens) ||
    hasNonEmptyCredentialList(plugin.readonly_authorizations) ||
    hasNonEmptyCredentialList(plugin.readonly_tokens) ||
    (typeof plugin.totp_secret === "string" &&
      plugin.totp_secret.trim().length > 0)
  );
}

export function evaluateOnboardingChecklist({
  config,
  basicInfo,
  lastBackupAt,
}: OnboardingChecklistInput): OnboardingChecklistResult {
  const adminPlugins = findAdminPlugins(config.plugins);
  const firstAdminPluginName = adminPlugins[0]?.[0];

  const adminAuthDone =
    Boolean(basicInfo.admin_auth_enabled || basicInfo.totp_enabled) ||
    adminPlugins.some(([, plugin]) => adminPluginHasAuth(plugin));

  const firstSiteDone = Object.values(config.servers || {}).some((server) =>
    Boolean(
      server &&
        Array.isArray(server.locations) &&
        server.locations.some(
          (loc) => typeof loc === "string" && loc.trim().length > 0,
        ),
    ),
  );

  const httpsDone =
    Object.keys(config.certificates || {}).length > 0 ||
    Object.values(config.servers || {}).some((server) =>
      Boolean(server?.tls_cert?.trim() || server?.global_certificates),
    );

  const notificationsDone = Boolean(config.basic?.webhook?.trim());

  const firstBackupDone = Number(lastBackupAt ?? 0) > 0;

  const steps: OnboardingStep[] = [
    {
      id: "admin_auth",
      done: adminAuthDone,
      ctaTo: firstAdminPluginName
        ? `${PLUGINS}?name=${encodeURIComponent(firstAdminPluginName)}`
        : `${PLUGINS}?name=*&category=admin`,
      totpActive: Boolean(basicInfo.totp_enabled),
    },
    {
      id: "first_site",
      done: firstSiteDone,
      ctaAction: "open_quick_site",
    },
    {
      id: "https",
      done: httpsDone,
      ctaTo: CERTIFICATES,
    },
    {
      id: "notifications",
      done: notificationsDone,
      ctaTo: `${BASIC}?section=notify`,
    },
    {
      id: "first_backup",
      done: firstBackupDone,
      ctaTo: `${CONFIG}?tab=backup`,
    },
  ];

  const completedCount = steps.filter((step) => step.done).length;
  const totalCount = steps.length;

  return {
    steps,
    completedCount,
    totalCount,
    allDone: completedCount === totalCount,
  };
}

export function readStoredLastBackupAt(): number | null {
  if (typeof window === "undefined") {
    return null;
  }
  try {
    const raw = window.localStorage.getItem(LAST_BACKUP_AT_STORAGE_KEY);
    if (!raw) {
      return null;
    }
    const parsed = Number(raw);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
  } catch {
    return null;
  }
}

export function recordStoredLastBackupAt(tsMs = Date.now()): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.setItem(LAST_BACKUP_AT_STORAGE_KEY, String(tsMs));
  } catch {
    // Ignore storage quota or disabled localStorage errors.
  }
}

export function readOnboardingDismissed(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  try {
    return window.localStorage.getItem(ONBOARDING_DISMISSED_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

export function writeOnboardingDismissed(dismissed: boolean): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    if (dismissed) {
      window.localStorage.setItem(ONBOARDING_DISMISSED_STORAGE_KEY, "1");
    } else {
      window.localStorage.removeItem(ONBOARDING_DISMISSED_STORAGE_KEY);
    }
  } catch {
    // Ignore localStorage access errors.
  }
}
