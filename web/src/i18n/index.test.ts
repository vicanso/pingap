import test from "node:test";
import assert from "node:assert/strict";
import type { LocaleBundle, LocaleCode } from "./index.ts";
import {
  createLanguageSwitchHandler,
  detectInitialLocale,
  ensureLocaleBundle,
  normalizeLocale,
  normalizeSupportedLocale,
} from "./index.ts";

test("normalizeSupportedLocale and normalizeLocale handle underscore, script, and region tags", () => {
  assert.equal(normalizeSupportedLocale("zh"), "zh");
  assert.equal(normalizeSupportedLocale("zh_CN"), "zh");
  assert.equal(normalizeSupportedLocale("zh-Hans-CN"), "zh");
  assert.equal(normalizeSupportedLocale("ZH_TW"), "zh");
  assert.equal(normalizeSupportedLocale("en"), "en");
  assert.equal(normalizeSupportedLocale("en_GB"), "en");
  assert.equal(normalizeSupportedLocale("en-US"), "en");
  assert.equal(normalizeSupportedLocale("fr-FR"), null);
  assert.equal(normalizeSupportedLocale("zhxx"), null);

  assert.equal(normalizeLocale("zh_CN"), "zh");
  assert.equal(normalizeLocale("zh-Hans-CN"), "zh");
  assert.equal(normalizeLocale("en_GB"), "en");
  assert.equal(normalizeLocale("fr-FR"), "en");
  assert.equal(normalizeLocale(undefined), "en");
});

test("detectInitialLocale checks querystring, localStorage, and navigator.languages/language", () => {
  assert.equal(
    detectInitialLocale({
      search: "?lng=zh",
      localStorage: { getItem: () => "en_US" },
      navigator: { languages: ["en-US"] },
    }),
    "zh",
  );

  assert.equal(
    detectInitialLocale({
      hash: "#/?lng=zh_CN",
      localStorage: { getItem: () => "en_US" },
      navigator: { languages: ["en-US"] },
    }),
    "zh",
  );

  assert.equal(
    detectInitialLocale({
      localStorage: { getItem: (k) => (k === "i18nextLng" ? "zh_CN" : null) },
      navigator: { languages: ["en-US"] },
    }),
    "zh",
  );

  assert.equal(
    detectInitialLocale({
      localStorage: { getItem: () => null },
      navigator: { languages: ["fr-FR", "zh_CN"] },
    }),
    "zh",
  );

  assert.equal(
    detectInitialLocale({
      localStorage: { getItem: () => null },
      navigator: { languages: ["fr-FR", "en_GB", "zh_CN"] },
    }),
    "en",
  );

  assert.equal(
    detectInitialLocale({
      localStorage: { getItem: () => null },
      navigator: { language: "zh-Hans-CN" },
    }),
    "zh",
  );

  assert.equal(
    detectInitialLocale({
      search: "?lng=de-DE",
      localStorage: {
        getItem: () => {
          throw new Error("storage blocked");
        },
      },
      navigator: { languages: ["ja-JP", "zh_CN"] },
    }),
    "zh",
  );
});

test("ensureLocaleBundle clears failed cache entry so subsequent calls retry", async () => {
  const cache: Partial<Record<LocaleCode, Promise<LocaleBundle>>> = {};
  let attempts = 0;
  const fakeZh = { save: "保存" } as unknown as LocaleBundle;
  const loader = async () => {
    attempts += 1;
    if (attempts === 1) {
      throw new Error("network failure");
    }
    return fakeZh;
  };

  await assert.rejects(
    ensureLocaleBundle("zh", loader, cache),
    /network failure/,
  );
  assert.equal(cache.zh, undefined);

  const loaded = await ensureLocaleBundle("zh", loader, cache);
  assert.equal(loaded, fakeZh);
  assert.equal(attempts, 2);
});

test("createLanguageSwitchHandler drops stale out-of-order async switches", async () => {
  const bundles: Partial<Record<LocaleCode, LocaleBundle>> = {
    en: { save: "Save" } as unknown as LocaleBundle,
  };
  let applied: string[] = [];
  let resolveZh!: (bundle: LocaleBundle) => void;
  const zhPromise = new Promise<LocaleBundle>((resolve) => {
    resolveZh = resolve;
  });

  const changeLanguage = createLanguageSwitchHandler({
    hasBundle: (locale) => Boolean(bundles[locale]),
    loadBundle: async () => zhPromise,
    addBundle: (locale, bundle) => {
      bundles[locale] = bundle;
    },
    applyLanguage: async (lng) => {
      if (lng) {
        applied.push(lng);
      }
      return ((k: string) => k) as never;
    },
    fallbackT: () => ((k: string) => k) as never,
  });

  // Start slow switch to zh_CN, then immediately switch to en_GB.
  const slowZh = changeLanguage("zh_CN");
  await changeLanguage("en_GB");
  assert.deepEqual(applied, ["en"]);

  // Resolving zh_CN later must not overwrite the newer en_GB selection.
  resolveZh({ save: "保存" } as unknown as LocaleBundle);
  await slowZh;
  assert.deepEqual(applied, ["en"]);
  assert.ok(bundles.zh);

  // Subsequent switch to zh succeeds immediately using the cached bundle.
  applied = [];
  await changeLanguage("zh_CN");
  assert.deepEqual(applied, ["zh"]);
});
