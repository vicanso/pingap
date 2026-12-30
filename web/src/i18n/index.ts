import i18n, { type Callback, type TFunction, type TOptions } from "i18next";
import { initReactI18next, useTranslation } from "react-i18next";
import LanguageDetector from "i18next-browser-languagedetector";

import type zhSchema from "./zh.ts";
import type enSchema from "./en.ts";

// Both languages have the same keys: a text that is added to one and not
// to the other does not type-check, so `tsc -b` (and with it the build)
// fails instead of the page showing a bare key in one language.
export const sameKeys: [
  typeof zhSchema extends typeof enSchema ? true : never,
  typeof enSchema extends typeof zhSchema ? true : never,
] = [true, true];

export type LocaleCode = "en" | "zh";
export type LocaleBundle = typeof enSchema;

export interface LocaleDetectionSource {
  search?: string;
  hash?: string;
  localStorage?: Pick<Storage, "getItem"> | null;
  navigator?: {
    languages?: readonly string[];
    language?: string;
  } | null;
}

const SUPPORTED_LOCALE_RE = /^(zh|en)(?:[-_]|$)/i;

export function normalizeSupportedLocale(lng?: string): LocaleCode | null {
  const trimmed = lng?.trim();
  if (!trimmed || !SUPPORTED_LOCALE_RE.test(trimmed)) {
    return null;
  }
  return trimmed.toLowerCase().startsWith("zh") ? "zh" : "en";
}

export function normalizeLocale(lng?: string): LocaleCode {
  return normalizeSupportedLocale(lng) ?? "en";
}

function readQuerystringLocale(search?: string, hash?: string): string | null {
  if (search) {
    const lng = new URLSearchParams(search).get("lng");
    if (lng) {
      return lng;
    }
  }
  if (hash) {
    const qIdx = hash.indexOf("?");
    if (qIdx !== -1) {
      const lng = new URLSearchParams(hash.slice(qIdx)).get("lng");
      if (lng) {
        return lng;
      }
    }
  }
  return null;
}

export function detectInitialLocale(source?: LocaleDetectionSource): LocaleCode {
  const hasExplicitSource = source !== undefined;
  const win =
    !hasExplicitSource && typeof window !== "undefined" ? window : undefined;

  if (!hasExplicitSource && !win) {
    return "en";
  }

  const search = hasExplicitSource ? source.search : win?.location?.search;
  const hash = hasExplicitSource ? source.hash : win?.location?.hash;

  const candidates: Array<string | null | undefined> = [];
  candidates.push(readQuerystringLocale(search, hash));

  try {
    const storage = hasExplicitSource ? source.localStorage : win?.localStorage;
    candidates.push(storage?.getItem("i18nextLng"));
  } catch {
    // Ignore storage access errors in restricted contexts.
  }

  const nav = hasExplicitSource
    ? source.navigator
    : win?.navigator ?? (typeof navigator !== "undefined" ? navigator : null);
  if (nav) {
    if (Array.isArray(nav.languages) && nav.languages.length > 0) {
      for (const lang of nav.languages) {
        candidates.push(lang);
      }
    } else if (nav.language) {
      candidates.push(nav.language);
    }
  }

  for (const candidate of candidates) {
    const matched = normalizeSupportedLocale(candidate ?? undefined);
    if (matched) {
      return matched;
    }
  }
  return "en";
}

export type LocaleBundleLoader = (locale: LocaleCode) => Promise<LocaleBundle>;

const bundlePromises: Partial<Record<LocaleCode, Promise<LocaleBundle>>> = {};

const defaultBundleLoader: LocaleBundleLoader = (locale) =>
  locale === "zh"
    ? import("./zh.ts").then((m) => m.default)
    : import("./en.ts").then((m) => m.default);

export async function ensureLocaleBundle(
  locale: LocaleCode,
  loader: LocaleBundleLoader = defaultBundleLoader,
  cache: Partial<Record<LocaleCode, Promise<LocaleBundle>>> = bundlePromises,
): Promise<LocaleBundle> {
  if (!cache[locale]) {
    cache[locale] = loader(locale).catch((err) => {
      delete cache[locale];
      throw err;
    });
  }
  return cache[locale];
}

export function createLanguageSwitchHandler({
  hasBundle,
  loadBundle,
  addBundle,
  applyLanguage,
  fallbackT,
}: {
  hasBundle: (locale: LocaleCode) => boolean;
  loadBundle: (locale: LocaleCode) => Promise<LocaleBundle>;
  addBundle: (locale: LocaleCode, bundle: LocaleBundle) => void;
  applyLanguage: (lng?: string, callback?: Callback) => Promise<TFunction>;
  fallbackT: () => TFunction;
}) {
  let switchSeq = 0;

  return async (lng?: string, callback?: Callback): Promise<TFunction> => {
    const seq = ++switchSeq;
    if (lng) {
      const locale = normalizeLocale(lng);
      if (!hasBundle(locale)) {
        const bundle = await loadBundle(locale);
        addBundle(locale, bundle);
      }
      if (seq !== switchSeq) {
        callback?.(undefined, fallbackT());
        return fallbackT();
      }
      return applyLanguage(locale, callback);
    }
    return applyLanguage(lng, callback);
  };
}

// `options` is passed through so callers can interpolate, e.g. t("summary", { count }).
export function useI18n(namespace?: string) {
  const { t } = useTranslation();
  if (namespace) {
    return (key: string, options?: TOptions) => {
      const fullKey = `${namespace}.${key}`;
      return options ? t(fullKey, options) : t(fullKey);
    };
  }
  return (key: string, options?: TOptions) =>
    options ? t(key, options) : t(key);
}

function syncDocumentLang(lng?: string) {
  if (typeof document !== "undefined") {
    document.documentElement.lang =
      normalizeLocale(lng) === "zh" ? "zh-CN" : "en";
  }
}

const initialLocale = detectInitialLocale();
const initialBundle = await ensureLocaleBundle(initialLocale);

await i18n
  .use(LanguageDetector)
  .use(initReactI18next)
  .init({
    lng: initialLocale,
    fallbackLng: initialLocale,
    interpolation: {
      escapeValue: false,
    },
    resources: {
      [initialLocale]: {
        translation: initialBundle,
      },
    },
  });

const baseChangeLanguage = i18n.changeLanguage.bind(i18n);
i18n.changeLanguage = createLanguageSwitchHandler({
  hasBundle: (locale) => i18n.hasResourceBundle(locale, "translation"),
  loadBundle: (locale) => ensureLocaleBundle(locale),
  addBundle: (locale, bundle) => {
    i18n.addResourceBundle(locale, "translation", bundle, true, true);
  },
  applyLanguage: baseChangeLanguage,
  fallbackT: () => i18n.t,
});

let languageChangedSeq = 0;

syncDocumentLang(i18n.resolvedLanguage ?? i18n.language);
i18n.on("languageChanged", (lng) => {
  const seq = ++languageChangedSeq;
  const locale = normalizeLocale(lng);
  if (i18n.hasResourceBundle(locale, "translation")) {
    syncDocumentLang(lng);
    return;
  }
  void ensureLocaleBundle(locale)
    .then((bundle) => {
      if (seq !== languageChangedSeq) {
        return;
      }
      i18n.addResourceBundle(locale, "translation", bundle, true, true);
      syncDocumentLang(lng);
    })
    .catch(() => undefined);
});

export default i18n;
