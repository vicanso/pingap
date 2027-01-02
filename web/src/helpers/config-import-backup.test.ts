import test from "node:test";
import assert from "node:assert/strict";
import {
  assembleFolderImportPlan,
  buildAutoBackupBasicPayload,
  classifySingleImportFile,
  formatBackupBytes,
  isAutoBackupDirty,
  isIgnoredImportPath,
  isMaskedPassphrase,
  normalizeAutoBackupIntervalSelect,
  resolveConfigTab,
  resolveImportFormat,
  sanitizeBackupFilenamePrefix,
} from "./config-import-backup.ts";

test("formatBackupBytes, normalizeAutoBackupIntervalSelect, and isMaskedPassphrase", () => {
  assert.equal(formatBackupBytes(512), "512 B");
  assert.equal(formatBackupBytes(1536), "1.50 KB");
  assert.equal(formatBackupBytes(25 * 1024 * 1024), "25.0 MB");

  assert.equal(normalizeAutoBackupIntervalSelect(undefined), "off");
  assert.equal(normalizeAutoBackupIntervalSelect("0s"), "off");
  assert.equal(normalizeAutoBackupIntervalSelect("24h"), "24h");

  assert.equal(isMaskedPassphrase("******"), true);
  assert.equal(isMaskedPassphrase("crc32:deadbeef"), true);
  assert.equal(isMaskedPassphrase("my-secret"), false);
});

test("buildAutoBackupBasicPayload and isAutoBackupDirty validate and track schedule edits", () => {
  const baseBasic = {
    auto_backup_interval: "12h",
    auto_backup_dir: "/var/backups",
    auto_backup_max_count: 10,
    auto_backup_passphrase: "******",
  };

  assert.equal(
    isAutoBackupDirty({
      readOnly: false,
      basic: baseBasic,
      intervalValue: "12h",
      dirValue: "/var/backups",
      maxCountValue: "10",
      passphraseMode: "keep",
      passphraseInput: "",
    }),
    false,
  );
  assert.equal(
    isAutoBackupDirty({
      readOnly: false,
      basic: baseBasic,
      intervalValue: "24h",
      dirValue: "/var/backups",
      maxCountValue: "10",
      passphraseMode: "keep",
      passphraseInput: "",
    }),
    true,
  );
  assert.equal(
    isAutoBackupDirty({
      readOnly: true,
      basic: baseBasic,
      intervalValue: "24h",
      dirValue: "/var/backups",
      maxCountValue: "10",
      passphraseMode: "clear",
      passphraseInput: "",
    }),
    false,
  );

  assert.deepEqual(
    buildAutoBackupBasicPayload({
      basic: baseBasic,
      intervalValue: "12h",
      dirValue: "/var/backups",
      maxCountValue: "0",
      passphraseMode: "keep",
      passphraseInput: "",
    }),
    { error: "invalid_max_count" },
  );

  const cleared = buildAutoBackupBasicPayload({
    basic: baseBasic,
    intervalValue: "off",
    dirValue: "",
    maxCountValue: "7",
    passphraseMode: "clear",
    passphraseInput: "",
  });
  assert.ok("payload" in cleared);
  assert.equal(cleared.payload.auto_backup_interval, undefined);
  assert.equal(cleared.payload.auto_backup_dir, undefined);
  assert.equal(cleared.payload.auto_backup_max_count, 7);
  assert.equal(cleared.payload.auto_backup_passphrase, undefined);

  const setPass = buildAutoBackupBasicPayload({
    basic: baseBasic,
    intervalValue: "24h",
    dirValue: "/tmp/bak",
    maxCountValue: "",
    passphraseMode: "set",
    passphraseInput: "new-secret",
  });
  assert.ok("payload" in setPass);
  assert.equal(setPass.payload.auto_backup_passphrase, "new-secret");
});

test("isIgnoredImportPath handles sites-available vs sites-enabled and .htpasswd exception", () => {
  assert.equal(isIgnoredImportPath("sites-available/site.conf", true), true);
  assert.equal(isIgnoredImportPath("sites-available/site.conf", false), false);
  assert.equal(isIgnoredImportPath("sites-enabled/site.conf", true), false);
  assert.equal(isIgnoredImportPath("auth/.htpasswd", true), false);
  assert.equal(isIgnoredImportPath(".git/config", false), true);
  assert.equal(isIgnoredImportPath("mime.types", false), true);
  assert.equal(isIgnoredImportPath("ssl/site.pem", false), true);
  assert.equal(isIgnoredImportPath("conf.d/app.conf", false), false);
});

test("classifySingleImportFile and assembleFolderImportPlan detect formats and combine snippets", () => {
  const jsonResult = classifySingleImportFile(
    "bundle.json",
    JSON.stringify({ original_toml: "[basic]\nname = 'test'" }),
    "toml",
  );
  assert.equal(jsonResult.format, "toml");
  assert.equal(jsonResult.importText, "[basic]\nname = 'test'");

  assert.throws(() =>
    classifySingleImportFile("bad.json", JSON.stringify({ other: 1 }), "toml"),
  );

  assert.deepEqual(classifySingleImportFile("main.hcl", "basic {}", "toml"), {
    format: "hcl",
    importText: "basic {}",
  });
  assert.deepEqual(classifySingleImportFile("main.kdl", "basic {}", "toml"), {
    format: "kdl",
    importText: "basic {}",
  });
  assert.deepEqual(
    classifySingleImportFile("nginx.conf", "server {}", "toml"),
    { format: "nginx", sourceText: "server {}", clearImportText: true },
  );
  assert.deepEqual(
    classifySingleImportFile("Caddyfile", ":80 {}", "toml"),
    { format: "caddy", sourceText: ":80 {}", clearImportText: true },
  );

  const nginxFolder = assembleFolderImportPlan([
    { path: "sites-enabled/a.conf", content: "server {}" },
    { path: "sites-available/unused.conf", content: "unused {}" },
    { path: "auth/.htpasswd", content: "alice:hash" },
    { path: "nginx.conf", content: "http { include sites-enabled/*.conf; }" },
  ]);
  assert.equal(nginxFolder.format, "nginx");
  assert.equal(nginxFolder.sourceText, "http { include sites-enabled/*.conf; }");
  assert.ok(!("sites-available/unused.conf" in nginxFolder.filesMap));
  assert.ok("auth/.htpasswd" in nginxFolder.filesMap);

  const caddySnippets = assembleFolderImportPlan([
    { path: "conf.d/app.caddy", content: "app.example.com { reverse_proxy :3000 }" },
    { path: "conf.d/.htpasswd", content: "bob:hash" },
  ]);
  assert.equal(caddySnippets.format, "caddy");
  assert.ok(caddySnippets.sourceText.includes("# --- conf.d/app.caddy ---"));
  assert.ok(!caddySnippets.sourceText.includes("bob:hash"));
});

test("sanitizeBackupFilenamePrefix, resolveConfigTab, and resolveImportFormat", () => {
  assert.equal(sanitizeBackupFilenamePrefix(" prod edge / #1 "), "prod-edge-1");
  assert.equal(sanitizeBackupFilenamePrefix(""), "pingap");

  assert.equal(resolveConfigTab("import", false), "import");
  assert.equal(resolveConfigTab("import", true), "original");
  assert.equal(resolveConfigTab("backup", true), "backup");
  assert.equal(resolveConfigTab("unknown", false), "original");

  assert.equal(resolveImportFormat("caddy"), "caddy");
  assert.equal(resolveImportFormat("invalid"), "toml");
});
