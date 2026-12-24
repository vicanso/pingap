import test from "node:test";
import assert from "node:assert/strict";
import {
  buildLocalCaTrustCommands,
  buildLocalDevPreviewUrl,
  extractListenPort,
  LOCAL_DEV_LISTEN_ADDR_PRESETS,
  LOCAL_DEV_UPSTREAM_PRESETS,
} from "./local-ca.ts";

test("local dev presets include expected development ports and listen addresses", () => {
  assert.deepEqual(
    LOCAL_DEV_UPSTREAM_PRESETS.map((p) => p.value),
    [
      "127.0.0.1:5173",
      "127.0.0.1:3000",
      "127.0.0.1:8080",
      "127.0.0.1:8000",
    ],
  );
  assert.deepEqual(LOCAL_DEV_LISTEN_ADDR_PRESETS, [
    "127.0.0.1:8443",
    "127.0.0.1:443",
  ]);
});

test("buildLocalCaTrustCommands emits macOS, Linux, and Windows trust commands", () => {
  const cmds = buildLocalCaTrustCommands("rootCA.pem");
  assert.equal(cmds.length, 3);
  assert.equal(cmds[0].os, "macos");
  assert.ok(cmds[0].command.includes("security add-trusted-cert"));
  assert.ok(cmds[0].command.includes("rootCA.pem"));
  assert.equal(cmds[1].os, "linux");
  assert.ok(cmds[1].command.includes("update-ca-certificates"));
  assert.equal(cmds[2].os, "windows");
  assert.ok(cmds[2].command.includes("certutil -addstore"));
});

test("extractListenPort parses IPv4, IPv6, and multi-address listen specs", () => {
  assert.equal(extractListenPort("127.0.0.1:8443"), "8443");
  assert.equal(extractListenPort("[::1]:443"), "443");
  assert.equal(extractListenPort("0.0.0.0:8443, [::]:8443"), "8443");
  assert.equal(extractListenPort("unix:/tmp/pingap.sock"), "");
});

test("buildLocalDevPreviewUrl formats localhost, wildcard, and standard port 443 cleanly", () => {
  assert.equal(
    buildLocalDevPreviewUrl("app.localhost", "127.0.0.1:8443"),
    "https://app.localhost:8443/",
  );
  assert.equal(
    buildLocalDevPreviewUrl("*.localhost, api.localhost", "127.0.0.1:443", "/api"),
    "https://app.localhost/api",
  );
  assert.equal(
    buildLocalDevPreviewUrl("", "127.0.0.1:8443"),
    "https://app.localhost:8443/",
  );
});
