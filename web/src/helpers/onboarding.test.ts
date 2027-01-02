import test from "node:test";
import assert from "node:assert/strict";
import {
  evaluateOnboardingChecklist,
  type BasicInfoData,
} from "./onboarding.ts";
import type { ConfigData } from "./sites.ts";

function emptyConfig(): ConfigData {
  return { basic: {} } as unknown as ConfigData;
}

function emptyBasic(): Partial<BasicInfoData> {
  return {
    admin_auth_enabled: false,
    totp_enabled: false,
  };
}

test("evaluateOnboardingChecklist reports 0/5 for blank setup and provides expected CTAs", () => {
  const result = evaluateOnboardingChecklist({
    config: emptyConfig(),
    basicInfo: emptyBasic(),
    lastBackupAt: null,
  });

  assert.equal(result.completedCount, 0);
  assert.equal(result.totalCount, 5);
  assert.equal(result.allDone, false);
  assert.deepEqual(
    result.steps.map((s) => ({
      id: s.id,
      done: s.done,
      ctaTo: s.ctaTo,
      ctaAction: s.ctaAction,
      totpActive: s.totpActive,
    })),
    [
      {
        id: "admin_auth",
        done: false,
        ctaTo: "/plugins?name=*&category=admin",
        ctaAction: undefined,
        totpActive: false,
      },
      {
        id: "first_site",
        done: false,
        ctaTo: undefined,
        ctaAction: "open_quick_site",
        totpActive: undefined,
      },
      {
        id: "https",
        done: false,
        ctaTo: "/certificates",
        ctaAction: undefined,
        totpActive: undefined,
      },
      {
        id: "notifications",
        done: false,
        ctaTo: "/basic?section=notify",
        ctaAction: undefined,
        totpActive: undefined,
      },
      {
        id: "first_backup",
        done: false,
        ctaTo: "/config?tab=backup",
        ctaAction: undefined,
        totpActive: undefined,
      },
    ],
  );
});

test("evaluateOnboardingChecklist completes all 5 steps and marks TOTP badge when enabled", () => {
  const cfg = {
    basic: { webhook: "https://hooks.example.com/pingap" },
    servers: {
      web: { addr: "0.0.0.0:443", global_certificates: true, locations: ["app"] },
    },
    locations: {
      app: { host: "app.example.com", path: "/", upstream: "up" },
    },
    upstreams: {
      up: { addrs: ["127.0.0.1:8080"] },
    },
    certificates: {
      app_cert: { domains: "app.example.com", acme: "lets_encrypt" },
    },
    plugins: {
      pingap_admin: { category: "admin", path: "/admin" },
    },
  } as unknown as ConfigData;

  const result = evaluateOnboardingChecklist({
    config: cfg,
    basicInfo: {
      admin_auth_enabled: true,
      totp_enabled: true,
    },
    lastBackupAt: 1_750_000_000_000,
  });

  assert.equal(result.completedCount, 5);
  assert.equal(result.totalCount, 5);
  assert.equal(result.allDone, true);
  assert.equal(result.steps[0].done, true);
  assert.equal(result.steps[0].totpActive, true);
  assert.equal(result.steps[0].ctaTo, "/plugins?name=pingap_admin");
  assert.equal(result.steps[1].done, true);
  assert.equal(result.steps[2].done, true);
  assert.equal(result.steps[3].done, true);
  assert.equal(result.steps[4].done, true);
});

test("evaluateOnboardingChecklist falls back to admin plugin credentials and server tls_cert", () => {
  const cfg = {
    basic: { webhook: "   " },
    servers: {
      edge: {
        addr: "0.0.0.0:443",
        tls_cert: "/etc/ssl/cert.pem",
        locations: ["default"],
      },
      empty_srv: {
        addr: "0.0.0.0:80",
        locations: [],
      },
    },
    plugins: {
      z_admin: {
        category: "admin",
        readonly_tokens: ["ci:abcdef"],
      },
      a_admin: {
        category: "admin",
      },
    },
  } as unknown as ConfigData;

  const result = evaluateOnboardingChecklist({
    config: cfg,
    basicInfo: { admin_auth_enabled: false, totp_enabled: false },
    lastBackupAt: 0,
  });

  const byId = Object.fromEntries(result.steps.map((s) => [s.id, s]));
  assert.equal(byId.admin_auth.done, true);
  assert.equal(byId.admin_auth.totpActive, false);
  // First sorted admin plugin name.
  assert.equal(byId.admin_auth.ctaTo, "/plugins?name=a_admin");
  assert.equal(byId.first_site.done, true);
  assert.equal(byId.https.done, true);
  assert.equal(byId.notifications.done, false);
  assert.equal(byId.first_backup.done, false);
  assert.equal(result.completedCount, 3);
  assert.equal(result.allDone, false);
});

test("evaluateOnboardingChecklist handles admin plugin authorizations, tokens, readonly_authorizations, and totp_secret", () => {
  for (const field of [
    { authorizations: ["dXNlcjpwYXNz"] },
    { tokens: ["ci:hash"] },
    { readonly_authorizations: ["cm86cGFzcw=="] },
    { totp_secret: "JBSWY3DPEHPK3PXP" },
  ]) {
    const cfg = {
      basic: {},
      plugins: {
        admin: { category: "admin", ...field },
      },
    } as unknown as ConfigData;
    const res = evaluateOnboardingChecklist({
      config: cfg,
      basicInfo: { admin_auth_enabled: false, totp_enabled: false },
      lastBackupAt: null,
    });
    assert.equal(res.steps[0].done, true);
  }
});
