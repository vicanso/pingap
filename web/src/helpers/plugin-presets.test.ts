import test from "node:test";
import assert from "node:assert/strict";
import {
  applyPresetRecipeDefaults,
  buildPresetBaseline,
  buildPresetRecipePlugins,
  isPresetDialogDirty,
  parseSavedTemplates,
  validateBuiltinPresetSubmission,
} from "./plugin-presets.ts";

test("parseSavedTemplates parses plugin_preset storages and skips malformed items safely", () => {
  const result = parseSavedTemplates({
    ignored: { category: "include", value: "foo" },
    z_tpl: {
      category: "plugin_preset",
      value: JSON.stringify({
        description: "desc",
        plugin_names: ["p1", "", 123],
        plugins: [{ name: "p1", config: { category: "compression" } }, { bad: true }],
      }),
      created_at: 100,
    },
    a_broken: {
      category: "plugin_preset",
      value: "{not-json",
      remark: "fallback remark",
    },
  });

  assert.equal(result.length, 2);
  assert.equal(result[0].name, "a_broken");
  assert.equal(result[0].description, "fallback remark");
  assert.deepEqual(result[0].plugin_names, []);
  assert.equal(result[1].name, "z_tpl");
  assert.deepEqual(result[1].plugin_names, ["p1"]);
  assert.equal(result[1].plugins.length, 1);
});

test("buildPresetBaseline, isPresetDialogDirty, and applyPresetRecipeDefaults", () => {
  const base = buildPresetBaseline(["api"]);
  assert.equal(isPresetDialogDirty(base, base), false);
  assert.equal(
    isPresetDialogDirty({ ...base, selectedLocations: ["api", "web"] }, base),
    true,
  );

  assert.deepEqual(applyPresetRecipeDefaults("hardening", false), {
    recipe: "hardening",
    prefix: "hardening",
    enableUriBlock: true,
  });
  assert.deepEqual(applyPresetRecipeDefaults("lan_allowlist", true), {
    recipe: "lan_allowlist",
    allowIpsInput: "127.0.0.1, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16",
  });
});

test("buildPresetRecipePlugins builds all 6 plugin preset recipes", () => {
  const commonBase = {
    prefix: "pfx",
    allowIpsInput: "127.0.0.1, 10.0.0.0/8",
    basicAuthInput: "alice:secret",
    enableUriBlock: true,
    uriBlockDryRun: false,
    enableSecurityHeaders: true,
    rateMax: "60",
    corsOrigin: "https://app.example.com",
    authKind: "basic_auth" as const,
    forwardAuthUrl: "http://127.0.0.1:4180/auth",
    enableAutoBan: true,
  };

  const acl = buildPresetRecipePlugins({ ...commonBase, recipe: "access_list" });
  assert.deepEqual(
    acl.map((p) => p.name),
    ["pfx-uri-block", "pfx-ip-allow", "pfx-basic-auth", "pfx-security-headers"],
  );

  const lan = buildPresetRecipePlugins({ ...commonBase, recipe: "lan_allowlist" });
  assert.deepEqual(
    lan.map((p) => p.name),
    ["pfx-ip-allow", "pfx-security-headers"],
  );

  const authForward = buildPresetRecipePlugins({
    ...commonBase,
    recipe: "auth_app",
    authKind: "forward_auth",
  });
  assert.deepEqual(
    authForward.map((p) => p.name),
    ["pfx-forward-auth", "pfx-security-headers"],
  );

  const hardening = buildPresetRecipePlugins({ ...commonBase, recipe: "hardening" });
  assert.deepEqual(
    hardening.map((p) => p.name),
    ["pfx-uri-block", "pfx-auto-ban", "pfx-rate-limit", "pfx-security-headers"],
  );
  assert.equal(hardening[2].config.max, 60);

  const apiGuard = buildPresetRecipePlugins({ ...commonBase, recipe: "api_guard" });
  assert.deepEqual(
    apiGuard.map((p) => p.name),
    ["pfx-rate-limit", "pfx-cors", "pfx-security-headers"],
  );
  assert.equal(apiGuard[1].config.allow_origin, "https://app.example.com");

  const staticPerf = buildPresetRecipePlugins({ ...commonBase, recipe: "static_perf" });
  assert.deepEqual(
    staticPerf.map((p) => p.name),
    ["pfx-compression", "pfx-security-headers"],
  );
});

test("validateBuiltinPresetSubmission catches invalid inputs and allows valid configurations", () => {
  const valid = {
    prefix: "acl",
    saveAsTemplate: false,
    templateName: "",
    recipe: "access_list" as const,
    allowIpsInput: "127.0.0.1",
    authKind: "basic_auth" as const,
    basicAuthInput: "",
    forwardAuthUrl: "",
    builtPluginsCount: 2,
  };
  assert.equal(validateBuiltinPresetSubmission(valid), null);
  assert.equal(
    validateBuiltinPresetSubmission({ ...valid, prefix: "" }),
    "prefixRequired",
  );
  assert.equal(
    validateBuiltinPresetSubmission({ ...valid, saveAsTemplate: true }),
    "templateNameRequired",
  );
  assert.equal(
    validateBuiltinPresetSubmission({
      ...valid,
      recipe: "lan_allowlist",
      allowIpsInput: " , ",
    }),
    "lanAllowIpsRequired",
  );
  assert.equal(
    validateBuiltinPresetSubmission({
      ...valid,
      recipe: "auth_app",
      basicAuthInput: "",
    }),
    "authBasicRequired",
  );
  assert.equal(
    validateBuiltinPresetSubmission({
      ...valid,
      recipe: "auth_app",
      basicAuthInput: "bad-line",
    }),
    "authBasicInvalid",
  );
  assert.equal(
    validateBuiltinPresetSubmission({
      ...valid,
      recipe: "auth_app",
      authKind: "forward_auth",
      forwardAuthUrl: "  ",
    }),
    "authForwardUrlRequired",
  );
  assert.equal(
    validateBuiltinPresetSubmission({ ...valid, builtPluginsCount: 0 }),
    "accessListEmpty",
  );
});
