import test from "node:test";
import assert from "node:assert/strict";
import {
  emitKvValues,
  getKvRowStatus,
  parseKvEntries,
  parsePastedKvLines,
} from "./kv-inputs.ts";

test("parseKvEntries splits at first separator and handles weightless entries", () => {
  assert.deepEqual(
    parseKvEntries(["127.0.0.1:8001", "127.0.0.1:8002 2", "[::1]:8003"], " "),
    [
      { key: "127.0.0.1:8001", value: "" },
      { key: "127.0.0.1:8002", value: "2" },
      { key: "[::1]:8003", value: "" },
    ],
  );
  assert.deepEqual(
    parseKvEntries(["Location: https://example.com/path"], ":"),
    [{ key: "Location", value: " https://example.com/path" }],
  );
});

test("emitKvValues emits weightless upstream addresses when optionalValue is true", () => {
  const rows = parseKvEntries(["127.0.0.1:8001"], " ");
  assert.deepEqual(emitKvValues(rows, " ", { optionalValue: true }), [
    "127.0.0.1:8001",
  ]);
  assert.deepEqual(emitKvValues(rows, " ", { optionalValue: false }), []);
});

test("emitKvValues preserves mixed weighted and weightless rows when optionalValue is true", () => {
  const rows = [
    { key: " 127.0.0.1:8001 ", value: "" },
    { key: "127.0.0.1:8002", value: " 2 " },
    { key: "[::1]:8003", value: "   " },
  ];
  assert.deepEqual(emitKvValues(rows, " ", { optionalValue: true }), [
    "127.0.0.1:8001",
    "127.0.0.1:8002 2",
    "[::1]:8003",
  ]);
  // Without optionalValue, weightless entries are dropped.
  assert.deepEqual(emitKvValues(rows, " ", { optionalValue: false }), [
    "127.0.0.1:8002 2",
  ]);
});

test("emitKvValues omits keyless weight row unless emitIncomplete is set", () => {
  const rows = [
    { key: "", value: "2" },
    { key: "   ", value: "3" },
    { key: "127.0.0.1:8001", value: "" },
  ];
  assert.deepEqual(emitKvValues(rows, " ", { optionalValue: true }), [
    "127.0.0.1:8001",
  ]);
  assert.deepEqual(emitKvValues(rows, ":", { optionalValue: true }), [
    "127.0.0.1:8001",
  ]);
  assert.deepEqual(
    emitKvValues(rows, "=", { emitIncomplete: true, optionalValue: false }),
    ["=2", "=3", "127.0.0.1:8001="],
  );
});

test("getKvRowStatus skips missingVal warning when optionalValue is true while flagging missingKey", () => {
  assert.deepEqual(getKvRowStatus({ key: "127.0.0.1:8001", value: "" }, true), {
    missingKey: false,
    missingVal: false,
    incomplete: false,
  });
  assert.deepEqual(
    getKvRowStatus({ key: "127.0.0.1:8001", value: "" }, false),
    { missingKey: false, missingVal: true, incomplete: true },
  );
  assert.deepEqual(getKvRowStatus({ key: "", value: "2" }, true), {
    missingKey: true,
    missingVal: false,
    incomplete: true,
  });
  assert.deepEqual(getKvRowStatus({ key: "", value: "" }, true), {
    missingKey: false,
    missingVal: false,
    incomplete: false,
  });
});

test("parsePastedKvLines parses multi-line headers and preserves colon in values", () => {
  const text =
    "  Cache-Control: public, max-age=3600 \r\n\r\nLocation: https://example.com:8443/path\nX-Custom:foo=bar";
  assert.deepEqual(parsePastedKvLines(text, ":", false), [
    { key: "Cache-Control", value: "public, max-age=3600" },
    { key: "Location", value: "https://example.com:8443/path" },
    { key: "X-Custom", value: "foo=bar" },
  ]);
});

test("parsePastedKvLines keeps empty value for lines without separator when optionalValue is true", () => {
  const text = "127.0.0.1:8001 2\n127.0.0.1:8002   \r\n[::1]:8003 4";
  const parsed = parsePastedKvLines(text, " ", true);
  assert.deepEqual(parsed, [
    { key: "127.0.0.1:8001", value: "2" },
    { key: "127.0.0.1:8002", value: "" },
    { key: "[::1]:8003", value: "4" },
  ]);
  assert.deepEqual(emitKvValues(parsed, " ", { optionalValue: true }), [
    "127.0.0.1:8001 2",
    "127.0.0.1:8002",
    "[::1]:8003 4",
  ]);
});

test("parsePastedKvLines returns empty list for blank-only input", () => {
  assert.deepEqual(parsePastedKvLines("  \r\n\n  \t "), []);
});
