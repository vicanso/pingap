import test from "node:test";
import assert from "node:assert/strict";
import {
  buildCertificatePreflightPayload,
  buildQuickSitePreflightPayload,
  deriveCertificateChallenge,
  splitPreflightDomains,
} from "./cert-preflight.ts";

test("splitPreflightDomains trims and splits comma and newline lists", () => {
  assert.deepEqual(
    splitPreflightDomains(" app.example.com , \n *.api.example.com ,, "),
    ["app.example.com", "*.api.example.com"],
  );
  assert.deepEqual(splitPreflightDomains([" a.com ", "", "b.com"]), [
    "a.com",
    "b.com",
  ]);
  assert.deepEqual(splitPreflightDomains(null), []);
});

test("deriveCertificateChallenge resolves dns-01, tls-alpn-01, and http-01 priority", () => {
  assert.equal(deriveCertificateChallenge({}), "http-01");
  assert.equal(
    deriveCertificateChallenge({ tls_alpn_challenge: true }),
    "tls-alpn-01",
  );
  assert.equal(
    deriveCertificateChallenge({ dns_challenge: true, tls_alpn_challenge: true }),
    "dns-01",
  );
});

test("buildCertificatePreflightPayload includes dns_provider and dns_service_url only for dns-01", () => {
  assert.deepEqual(
    buildCertificatePreflightPayload({
      domains: "app.example.com, www.example.com",
      dns_challenge: false,
      tls_alpn_challenge: true,
      dns_provider: "cf",
      dns_service_url: "https://api.cloudflare.com?token=$ENV:CF_TOKEN",
    }),
    {
      domains: ["app.example.com", "www.example.com"],
      challenge: "tls-alpn-01",
    },
  );

  assert.deepEqual(
    buildCertificatePreflightPayload({
      domains: "*.example.com",
      dns_challenge: true,
      dns_provider: " cf ",
      dns_service_url: " https://api.cloudflare.com?token=$ENV:CF_TOKEN ",
    }),
    {
      domains: ["*.example.com"],
      challenge: "dns-01",
      dns_provider: "cf",
      dns_service_url: "https://api.cloudflare.com?token=$ENV:CF_TOKEN",
    },
  );
});

test("buildQuickSitePreflightPayload maps domains and defaults to http-01", () => {
  assert.deepEqual(
    buildQuickSitePreflightPayload("localhost, app.localhost"),
    {
      domains: ["localhost", "app.localhost"],
      challenge: "http-01",
    },
  );
});
