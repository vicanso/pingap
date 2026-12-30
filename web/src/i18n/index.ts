import i18n from "i18next";
import type { TOptions } from "i18next";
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

type LocaleCode = "en" | "zh";

function normalizeLocale(lng?: string): LocaleCode {
  return lng?.toLowerCase().startsWith("zh") ? "zh" : "en";
}

function detectInitialLocale(): LocaleCode {
  if (typeof window === "undefined") {
    return "en";
  }
  const detector = new LanguageDetector();
  const detected = detector.detect();
  const candidates = Array.isArray(detected)
    ? detected
    : detected
      ? [detected]
      : [];
  const match = candidates.find((item) => /^(zh|en)\b/i.test(item));
  return normalizeLocale(match);
}

const bundlePromises: Partial<Record<LocaleCode, Promise<typeof enSchema>>> =
  {};

async function loadLocaleBundle(locale: LocaleCode): Promise<typeof enSchema> {
  if (!bundlePromises[locale]) {
    bundlePromises[locale] =
      locale === "zh"
        ? import("./zh.ts").then((m) => m.default)
        : import("./en.ts").then((m) => m.default);
  }
  return bundlePromises[locale];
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
    document.documentElement.lang = lng?.startsWith("zh") ? "zh-CN" : "en";
  }
}

const initialLocale = detectInitialLocale();
const initialBundle = await loadLocaleBundle(initialLocale);

await i18n
  .use(LanguageDetector)
  .use(initReactI18next)
  .init({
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
i18n.changeLanguage = async (lng, callback) => {
  if (lng) {
    const locale = normalizeLocale(lng);
    if (!i18n.hasResourceBundle(locale, "translation")) {
      const bundle = await loadLocaleBundle(locale);
      i18n.addResourceBundle(locale, "translation", bundle, true, true);
    }
  }
  return baseChangeLanguage(lng, callback);
};

syncDocumentLang(i18n.resolvedLanguage ?? i18n.language);
i18n.on("languageChanged", (lng) => {
  syncDocumentLang(lng);
});

export default i18n;
