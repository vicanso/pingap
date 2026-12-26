import test from "node:test";
import assert from "node:assert/strict";
import { emitKvValues, getKvRowStatus, parseKvEntries } from "./kv-inputs.ts";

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
