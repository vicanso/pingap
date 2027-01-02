import test from "node:test";
import assert from "node:assert/strict";
import {
  detectCertSourceFilter,
  getCertConflictKeys,
  normalizeCertificateSaveData,
} from "./certificate-form.ts";

test("detectCertSourceFilter prioritizes local_ca, then acme, then custom, else all", () => {
  assert.equal(detectCertSourceFilter({ local_ca: true }), "local_ca");
  assert.equal(
    detectCertSourceFilter({ local_ca: true, acme: "lets_encrypt" }),
    "local_ca",
  );
  assert.equal(detectCertSourceFilter({ acme: "lets_encrypt" }), "acme");
  assert.equal(detectCertSourceFilter({ tls_cert: "PEM" }), "custom");
  assert.equal(detectCertSourceFilter({ domains: "localhost" }), "all");
});

test("normalizeCertificateSaveData clears hidden ACME and PEM fields when saving under local_ca", () => {
  const existing = {
    domains: "localhost",
    acme: "lets_encrypt",
    dns_challenge: true,
    tls_alpn_challenge: false,
    dns_provider: "cf",
    dns_service_url: "https://api.cloudflare.com?token=secret",
    acme_directory: "https://acme-staging-v02.api.letsencrypt.org/directory",
    acme_ca: "CUSTOM_CA",
    acme_eab_kid: "kid-123",
    acme_eab_hmac: "hmac-456",
    acme_contact: "ops@example.com",
    acme_key_type: "rsa",
    tls_cert: "OLD_CERT",
    tls_key: "OLD_KEY",
    tls_client_auth: "require",
    tls_client_ca: "CLIENT_CA",
  };
  const saved = normalizeCertificateSaveData(
    existing,
    { domains: "localhost", local_ca: true },
    "local_ca",
  );

  assert.deepEqual(saved, {
    domains: "localhost",
    local_ca: true,
    tls_client_auth: "require",
    tls_client_ca: "CLIENT_CA",
  });
  for (const key of [
    "acme",
    "dns_challenge",
    "tls_alpn_challenge",
    "dns_provider",
    "dns_service_url",
    "acme_directory",
    "acme_ca",
    "acme_eab_kid",
    "acme_eab_hmac",
    "acme_contact",
    "acme_key_type",
    "tls_cert",
    "tls_key",
  ]) {
    assert.equal(key in saved, false, `${key} should be removed`);
  }
});

test("normalizeCertificateSaveData clears hidden local_ca and PEM fields when saving under acme", () => {
  const existing = {
    domains: "app.example.com",
    local_ca: true,
    tls_cert: "OLD_CERT",
    tls_key: "OLD_KEY",
    is_default: true,
  };
  const saved = normalizeCertificateSaveData(
    existing,
    { domains: "app.example.com", acme: "lets_encrypt", dns_challenge: true },
    "acme",
  );

  assert.deepEqual(saved, {
    domains: "app.example.com",
    acme: "lets_encrypt",
    dns_challenge: true,
    is_default: true,
  });
  assert.equal("local_ca" in saved, false);
  assert.equal("tls_cert" in saved, false);
  assert.equal("tls_key" in saved, false);
});

test("normalizeCertificateSaveData clears hidden ACME and local_ca fields when saving under custom", () => {
  const existing = {
    domains: "app.example.com",
    acme: "lets_encrypt",
    dns_challenge: true,
    tls_alpn_challenge: true,
    dns_provider: "ali",
    dns_service_url: "https://alidns.aliyuncs.com",
    acme_directory: "https://acme-v02.api.letsencrypt.org/directory",
    acme_ca: "CUSTOM_CA",
    acme_eab_kid: "kid-1",
    acme_eab_hmac: "hmac-1",
    acme_contact: "admin@example.com",
    acme_key_type: "ecdsa",
    local_ca: true,
    remark: "manual cert",
  };
  const saved = normalizeCertificateSaveData(
    existing,
    { domains: "app.example.com", tls_cert: "CERT_PEM", tls_key: "KEY_PEM" },
    "custom",
  );

  assert.deepEqual(saved, {
    domains: "app.example.com",
    tls_cert: "CERT_PEM",
    tls_key: "KEY_PEM",
    remark: "manual cert",
  });
  for (const key of [
    "acme",
    "dns_challenge",
    "tls_alpn_challenge",
    "dns_provider",
    "dns_service_url",
    "acme_directory",
    "acme_ca",
    "acme_eab_kid",
    "acme_eab_hmac",
    "acme_contact",
    "acme_key_type",
    "local_ca",
  ]) {
    assert.equal(key in saved, false, `${key} should be removed`);
  }
});

test("normalizeCertificateSaveData handles toggling local_ca, acme, or custom under all filter", () => {
  // User enables local_ca on an existing ACME cert in "all" view without clearing ACME manually.
  const toLocalCa = normalizeCertificateSaveData(
    {
      domains: "dev.localhost",
      acme: "lets_encrypt",
      dns_challenge: true,
      tls_alpn_challenge: false,
    },
    {
      domains: "dev.localhost",
      acme: "lets_encrypt",
      dns_challenge: true,
      tls_alpn_challenge: false,
      local_ca: true,
    },
    "all",
  );
  assert.deepEqual(toLocalCa, {
    domains: "dev.localhost",
    local_ca: true,
  });

  // User enables acme on an existing local_ca cert in "all" view without clearing local_ca manually.
  const toAcme = normalizeCertificateSaveData(
    {
      domains: "app.example.com",
      local_ca: true,
    },
    {
      domains: "app.example.com",
      local_ca: true,
      acme: "lets_encrypt",
    },
    "all",
  );
  assert.deepEqual(toAcme, {
    domains: "app.example.com",
    acme: "lets_encrypt",
  });

  // User provides custom PEM on an existing local_ca cert in "all" view.
  const toCustom = normalizeCertificateSaveData(
    {
      domains: "app.example.com",
      local_ca: true,
    },
    {
      domains: "app.example.com",
      local_ca: true,
      tls_cert: "CERT",
      tls_key: "KEY",
    },
    "all",
  );
  assert.deepEqual(toCustom, {
    domains: "app.example.com",
    tls_cert: "CERT",
    tls_key: "KEY",
  });
});

test("normalizeCertificateSaveData drops cleared null and empty string fields", () => {
  const saved = normalizeCertificateSaveData(
    {
      domains: "dev.localhost",
      acme: "lets_encrypt",
      dns_challenge: true,
      tls_cert: "CERT",
      tls_key: "KEY",
    },
    {
      domains: "dev.localhost",
      acme: "",
      dns_challenge: null,
      tls_alpn_challenge: null,
      tls_cert: null,
      tls_key: null,
      local_ca: true,
    },
    "all",
  );

  assert.deepEqual(saved, {
    domains: "dev.localhost",
    local_ca: true,
  });
});

test("getCertConflictKeys returns exclusive conflict keys without touching shared fields", () => {
  assert.deepEqual(getCertConflictKeys("all"), []);
  assert.deepEqual(getCertConflictKeys("acme"), [
    "local_ca",
    "tls_cert",
    "tls_key",
  ]);
  const localCaConflicts = getCertConflictKeys("local_ca");
  assert.equal(localCaConflicts.includes("dns_provider"), true);
  assert.equal(localCaConflicts.includes("acme_eab_hmac"), true);
  assert.equal(localCaConflicts.includes("tls_cert"), true);
  assert.equal(localCaConflicts.includes("domains"), false);
  assert.equal(localCaConflicts.includes("is_ca"), false);
  assert.equal(localCaConflicts.includes("tls_client_auth"), false);

  const customConflicts = getCertConflictKeys("custom");
  assert.equal(customConflicts.includes("acme_contact"), true);
  assert.equal(customConflicts.includes("local_ca"), true);
  assert.equal(customConflicts.includes("remark"), false);
  assert.equal(customConflicts.includes("is_default"), false);
});

test("normalizeCertificateSaveData clears extended ACME fields when switching source under all filter", () => {
  const saved = normalizeCertificateSaveData(
    {
      domains: "dev.localhost",
      acme: "lets_encrypt",
      dns_provider: "cf",
      dns_service_url: "https://api.cloudflare.com?token=abc",
      acme_directory: "https://acme-staging-v02.api.letsencrypt.org/directory",
      acme_ca: "CA",
      acme_eab_kid: "kid",
      acme_eab_hmac: "hmac",
      acme_contact: "ops@example.com",
      acme_key_type: "rsa",
    },
    {
      domains: "dev.localhost",
      acme: "lets_encrypt",
      dns_provider: "cf",
      dns_service_url: "https://api.cloudflare.com?token=abc",
      acme_directory: "https://acme-staging-v02.api.letsencrypt.org/directory",
      acme_ca: "CA",
      acme_eab_kid: "kid",
      acme_eab_hmac: "hmac",
      acme_contact: "ops@example.com",
      acme_key_type: "rsa",
      local_ca: true,
    },
    "all",
  );
  assert.deepEqual(saved, {
    domains: "dev.localhost",
    local_ca: true,
  });
});
