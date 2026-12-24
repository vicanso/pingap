import { create } from "zustand";
import {
  BASIC,
  CACHE,
  CERTIFICATES,
  DIAGNOSTICS,
  HOME,
  LOCATIONS,
  PLUGINS,
  SERVERS,
  SITES,
  STATS,
  STORAGES,
  STREAMS,
  UPSTREAMS,
} from "../route-paths.ts";
import type { ConfigData } from "../helpers/sites.ts";

export type UiMode = "simple" | "pro";

export const UI_MODE_STORAGE_KEY = "pingap.ui_mode";

export const SIMPLE_PLUGIN_CATEGORIES = [
  "redirect",
  "directory",
  "compression",
  "basic_auth",
  "key_auth",
  "auto_ban",
  "ip_restriction",
  "cors",
  "limit",
  "response_headers",
  "request_headers",
  "cache",
  "error_page",
  "maintenance",
  "status_page",
  "uri_block",
] as const;

const SIMPLE_PLUGIN_CATEGORY_SET = new Set<string>(SIMPLE_PLUGIN_CATEGORIES);

export function isSimplePluginCategory(category: string): boolean {
  return SIMPLE_PLUGIN_CATEGORY_SET.has(category);
}

export function partitionPluginCategories<T>(
  items: T[],
  getSlug: (item: T) => string,
  mode: UiMode,
  selectedSlug?: string,
): { primary: T[]; proExtras: T[] } {
  const simpleItems: T[] = [];
  const selectedProItems: T[] = [];
  const remainingProItems: T[] = [];

  for (const item of items) {
    const slug = getSlug(item);
    if (isSimplePluginCategory(slug)) {
      simpleItems.push(item);
    } else if (selectedSlug && slug === selectedSlug) {
      selectedProItems.push(item);
    } else {
      remainingProItems.push(item);
    }
  }

  if (mode === "pro") {
    return {
      primary: [...simpleItems, ...selectedProItems, ...remainingProItems],
      proExtras: [],
    };
  }

  return {
    primary: [...simpleItems, ...selectedProItems],
    proExtras: remainingProItems,
  };
}

export function readStoredUiMode(): UiMode | null {
  if (typeof window === "undefined") {
    return null;
  }
  try {
    const raw = window.localStorage.getItem(UI_MODE_STORAGE_KEY);
    if (raw === "simple" || raw === "pro") {
      return raw;
    }
    return null;
  } catch {
    return null;
  }
}

export function writeStoredUiMode(mode: UiMode | null): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    if (mode === null) {
      window.localStorage.removeItem(UI_MODE_STORAGE_KEY);
    } else {
      window.localStorage.setItem(UI_MODE_STORAGE_KEY, mode);
    }
  } catch {
    // Ignore storage access errors (private mode / disabled localStorage).
  }
}

export function hasProEntitiesConfigured(config: Partial<ConfigData>): boolean {
  return (
    Object.keys(config.streams || {}).length > 0 ||
    Object.keys(config.storages || {}).length > 0
  );
}

export function resolveEffectiveUiMode(
  explicitMode: UiMode | null,
  config: Partial<ConfigData>,
): UiMode {
  if (explicitMode === "simple" || explicitMode === "pro") {
    return explicitMode;
  }
  return hasProEntitiesConfigured(config) ? "pro" : "simple";
}

export function isNavVisibleInMode(
  path: string,
  mode: UiMode,
  config: Partial<ConfigData>,
): boolean {
  if (mode === "pro") {
    return true;
  }
  switch (path) {
    case STREAMS:
      return Object.keys(config.streams || {}).length > 0;
    case STORAGES:
      return Object.keys(config.storages || {}).length > 0;
    case CACHE:
      return Object.values(config.plugins || {}).some(
        (plugin) => plugin?.category === "cache",
      );
    case HOME:
    case STATS:
    case SITES:
    case SERVERS:
    case LOCATIONS:
    case UPSTREAMS:
    case PLUGINS:
    case CERTIFICATES:
    case BASIC:
    case DIAGNOSTICS:
    default:
      return true;
  }
}

interface UiModeState {
  explicitMode: UiMode | null;
  setMode: (mode: UiMode) => void;
  clearMode: () => void;
}

const useUiModeState = create<UiModeState>()((set) => ({
  explicitMode: readStoredUiMode(),
  setMode: (mode: UiMode) => {
    writeStoredUiMode(mode);
    set({ explicitMode: mode });
  },
  clearMode: () => {
    writeStoredUiMode(null);
    set({ explicitMode: null });
  },
}));

export default useUiModeState;
