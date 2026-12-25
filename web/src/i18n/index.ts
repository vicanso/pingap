import i18n from "i18next";
import type { TOptions } from "i18next";
import { initReactI18next, useTranslation } from "react-i18next";
import LanguageDetector from "i18next-browser-languagedetector";

import zh from "./zh.ts";
import en from "./en.ts";

// Both languages have the same keys: a text that is added to one and not
// to the other does not type-check, so `tsc -b` (and with it the build)
// fails instead of the page showing a bare key in one language.
export const sameKeys: [typeof en, typeof zh] = [zh, en];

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

i18n
  .use(LanguageDetector)
  .use(initReactI18next)
  .init({
    fallbackLng: "en",
    interpolation: {
      escapeValue: false,
    },
    resources: {
      en: {
        translation: en,
      },
      zh: {
        translation: zh,
      },
    },
  });

syncDocumentLang(i18n.resolvedLanguage ?? i18n.language);
i18n.on("languageChanged", (lng) => {
  syncDocumentLang(lng);
});

export default i18n;
