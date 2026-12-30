import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, statSync } from "node:fs";
import { registerHooks } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { Location } from "./config.ts";

const srcRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function resolveLocalFile(basePath: string): string | null {
  for (const candidate of [
    basePath,
    `${basePath}.ts`,
    `${basePath}.tsx`,
    path.join(basePath, "index.ts"),
    path.join(basePath, "index.tsx"),
  ]) {
    if (existsSync(candidate) && statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "@/helpers/request") {
      return {
        url: "stub:request",
        shortCircuit: true,
      };
    }
    if (specifier.startsWith("@/")) {
      const target = resolveLocalFile(path.join(srcRoot, specifier.slice(2)));
      if (target) {
        return {
          url: pathToFileURL(target).href,
          shortCircuit: true,
        };
      }
    }
    if (
      (specifier.startsWith("./") || specifier.startsWith("../")) &&
      context.parentURL?.startsWith("file://")
    ) {
      const parentDir = path.dirname(fileURLToPath(context.parentURL));
      const target = resolveLocalFile(path.resolve(parentDir, specifier));
      if (target) {
        return {
          url: pathToFileURL(target).href,
          shortCircuit: true,
        };
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url === "stub:request") {
      return {
        format: "module",
        source: "export default {};",
        shortCircuit: true,
      };
    }
    return nextLoad(url, context);
  },
});

const {
  compareLocationsByPriority,
  getLocationPredicateCount,
  getLocationWeight,
} = await import("./config.ts");

function loc(overrides: Partial<Location>): Location {
  return { upstream: "up", ...overrides };
}

test("getLocationWeight preserves explicit weight including 0", () => {
  assert.equal(getLocationWeight(loc({ weight: 2048 })), 2048);
  assert.equal(
    getLocationWeight(
      loc({ weight: 0, path: "=/api", host: "example.com" }),
    ),
    0,
  );
});

test("getLocationWeight matches Rust LocationConf::get_weight across path and host forms", () => {
  assert.equal(getLocationWeight(loc({ path: "/" })), 0);
  assert.equal(getLocationWeight(loc({ path: "" })), 0);
  assert.equal(getLocationWeight(loc({})), 0);
  assert.equal(getLocationWeight(loc({ path: "=/api" })), 1029);
  assert.equal(getLocationWeight(loc({ path: "~/api" })), 261);
  assert.equal(getLocationWeight(loc({ path: "/api" })), 516);
  assert.equal(getLocationWeight(loc({ host: "github.com" })), 128);
  assert.equal(getLocationWeight(loc({ host: "~github.com" })), 11);
  assert.equal(getLocationWeight(loc({ host: "" })), 0);
  assert.equal(
    getLocationWeight(loc({ path: "/api", host: "example.com" })),
    644,
  );
  assert.equal(
    getLocationWeight(loc({ path: "/api", host: "a.com,~b\\.com" })),
    529,
  );
});

test("getLocationWeight caps path contribution at 64 UTF-8 bytes", () => {
  const longRegex = `~^/${"a".repeat(70)}$`;
  assert.equal(getLocationWeight(loc({ path: longRegex })), 256 + 64);

  const longPrefix = `/${"x".repeat(80)}`;
  assert.equal(getLocationWeight(loc({ path: longPrefix })), 512 + 64);

  const longExact = `=/${"z".repeat(70)}`;
  assert.equal(getLocationWeight(loc({ path: longExact })), 1024 + 64);
});

test("getLocationWeight measures UTF-8 byte lengths for non-ASCII paths and regex hosts", () => {
  // "/中文" is 3 UTF-16 code units but 7 UTF-8 bytes (1 + 3 + 3).
  assert.equal(getLocationWeight(loc({ path: "/中文" })), 512 + 7);

  // 22 CJK characters + leading "/" = 23 UTF-16 units (< 64), 67 UTF-8 bytes (> 64 -> capped at 64).
  const cjkPath = `/${"中".repeat(22)}`;
  assert.equal(cjkPath.length, 23);
  assert.equal(getLocationWeight(loc({ path: cjkPath })), 512 + 64);

  // "~中文.test" is 8 UTF-16 units, 12 UTF-8 bytes.
  assert.equal(getLocationWeight(loc({ host: "~中文.test" })), 12);
});

test("compareLocationsByPriority orders by weight desc then active predicate_count desc", () => {
  const highWeight = loc({ path: "=/v1" });
  const midWeightMorePredicates = loc({
    path: "/api",
    match_methods: ["GET"],
    match_headers: ["X-Env:prod"],
    match_query: ["debug"],
  });
  const midWeightOnePredicate = loc({
    path: "/api",
    match_methods: ["POST"],
    match_headers: ["   "],
    match_cookies: [],
  });
  const midWeightNoPredicates = loc({ path: "/api" });
  const explicitZeroWeight = loc({ weight: 0, match_methods: ["GET"] });

  assert.equal(getLocationPredicateCount(midWeightMorePredicates), 3);
  assert.equal(getLocationPredicateCount(midWeightOnePredicate), 1);
  assert.equal(getLocationPredicateCount(midWeightNoPredicates), 0);

  assert.ok(compareLocationsByPriority(highWeight, midWeightMorePredicates) < 0);
  assert.ok(
    compareLocationsByPriority(midWeightMorePredicates, midWeightOnePredicate) < 0,
  );
  assert.ok(
    compareLocationsByPriority(midWeightOnePredicate, midWeightNoPredicates) < 0,
  );
  assert.equal(
    compareLocationsByPriority(midWeightNoPredicates, loc({ path: "/apj" })),
    0,
  );
  assert.ok(compareLocationsByPriority(explicitZeroWeight, undefined) < 0);
  assert.ok(compareLocationsByPriority(undefined, explicitZeroWeight) > 0);
});
