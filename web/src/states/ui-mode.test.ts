import test from "node:test";
import assert from "node:assert/strict";
import {
  BASIC,
  CACHE,
  CERTIFICATES,
  DIAGNOSTICS,
  LOCATIONS,
  PLUGINS,
  SERVERS,
  SITES,
  STORAGES,
  STREAMS,
  UPSTREAMS,
} from "../route-paths.ts";
import {
  SIMPLE_PLUGIN_CATEGORIES,
  hasProEntitiesConfigured,
  isNavVisibleInMode,
  isSimplePluginCategory,
  partitionPluginCategories,
  resolveEffectiveUiMode,
} from "./ui-mode.ts";
import type { ConfigData } from "../helpers/sites.ts";

function blankConfig(): ConfigData {
  return { basic: {} } as unknown as ConfigData;
}

test("hasProEntitiesConfigured detects streams and storages", () => {
  assert.equal(hasProEntitiesConfigured(blankConfig()), false);
  assert.equal(
    hasProEntitiesConfigured({
      basic: {},
      servers: { web: { addr: "0.0.0.0:80" } },
      locations: { app: { upstream: "up" } },
      upstreams: { up: { addrs: ["127.0.0.1:8080"] } },
      plugins: { comp: { category: "compression" } },
    } as unknown as ConfigData),
    false,
  );
  assert.equal(
    hasProEntitiesConfigured({
      basic: {},
      streams: { tcp_gw: { addr: "0.0.0.0:9000" } },
    } as unknown as ConfigData),
    true,
  );
  assert.equal(
    hasProEntitiesConfigured({
      basic: {},
      storages: { acl_tpl: { category: "plugin_preset", value: "{}" } },
    } as unknown as ConfigData),
    true,
  );
});

test("resolveEffectiveUiMode honors explicit stored mode and auto-detects when unset", () => {
  const simpleCfg = blankConfig();
  const proCfg = {
    basic: {},
    streams: { s1: { addr: "0.0.0.0:9000" } },
  } as unknown as ConfigData;

  assert.equal(resolveEffectiveUiMode(null, simpleCfg), "simple");
  assert.equal(resolveEffectiveUiMode(null, proCfg), "pro");
  assert.equal(resolveEffectiveUiMode("pro", simpleCfg), "pro");
  assert.equal(resolveEffectiveUiMode("simple", proCfg), "simple");
});

test("isNavVisibleInMode hides unused pro sections in simple mode and keeps core routes visible", () => {
  const empty = blankConfig();
  const alwaysVisible = [
    SITES,
    SERVERS,
    LOCATIONS,
    UPSTREAMS,
    PLUGINS,
    CERTIFICATES,
    BASIC,
    DIAGNOSTICS,
  ];

  for (const path of alwaysVisible) {
    assert.equal(isNavVisibleInMode(path, "simple", empty), true);
    assert.equal(isNavVisibleInMode(path, "pro", empty), true);
  }

  // Hidden in simple mode when not configured.
  assert.equal(isNavVisibleInMode(STREAMS, "simple", empty), false);
  assert.equal(isNavVisibleInMode(STORAGES, "simple", empty), false);
  assert.equal(isNavVisibleInMode(CACHE, "simple", empty), false);

  // Visible in pro mode even when empty.
  assert.equal(isNavVisibleInMode(STREAMS, "pro", empty), true);
  assert.equal(isNavVisibleInMode(STORAGES, "pro", empty), true);
  assert.equal(isNavVisibleInMode(CACHE, "pro", empty), true);

  // Visible in simple mode once configured.
  const populated = {
    basic: {},
    streams: { tcp: { addr: "0.0.0.0:9000" } },
    storages: { st: { category: "config", value: "v" } },
    plugins: { my_cache: { category: "cache", directory: "memory://" } },
  } as unknown as ConfigData;
  assert.equal(isNavVisibleInMode(STREAMS, "simple", populated), true);
  assert.equal(isNavVisibleInMode(STORAGES, "simple", populated), true);
  assert.equal(isNavVisibleInMode(CACHE, "simple", populated), true);
});

test("partitionPluginCategories separates solo-dev categories and preserves selected pro category", () => {
  assert.equal(SIMPLE_PLUGIN_CATEGORIES.length, 16);
  for (const cat of SIMPLE_PLUGIN_CATEGORIES) {
    assert.equal(isSimplePluginCategory(cat), true);
  }
  assert.equal(isSimplePluginCategory("jwt"), false);
  assert.equal(isSimplePluginCategory("llm_router"), false);

  const all = [
    "jwt",
    "compression",
    "llm_router",
    "basic_auth",
    "mirror",
    "redirect",
  ];

  // Simple mode without pro selection: pro items tucked in proExtras.
  const simplePart = partitionPluginCategories(all, (s) => s, "simple", "");
  assert.deepEqual(simplePart.primary, [
    "compression",
    "basic_auth",
    "redirect",
  ]);
  assert.deepEqual(simplePart.proExtras, ["jwt", "llm_router", "mirror"]);

  // Simple mode with active pro selection ("jwt"): keeps "jwt" in primary.
  const withSelected = partitionPluginCategories(all, (s) => s, "simple", "jwt");
  assert.deepEqual(withSelected.primary, [
    "compression",
    "basic_auth",
    "redirect",
    "jwt",
  ]);
  assert.deepEqual(withSelected.proExtras, ["llm_router", "mirror"]);

  // Pro mode: all items in primary, proExtras empty.
  const proPart = partitionPluginCategories(all, (s) => s, "pro", "");
  assert.deepEqual(proPart.primary, [
    "compression",
    "basic_auth",
    "redirect",
    "jwt",
    "llm_router",
    "mirror",
  ]);
  assert.deepEqual(proPart.proExtras, []);
});
