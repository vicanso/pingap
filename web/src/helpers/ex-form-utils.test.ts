import test from "node:test";
import assert from "node:assert/strict";
import {
  findMatchingFieldFromErrorMessage,
  getOption,
  getOptionValue,
  isFieldEqual,
  isUnsetValue,
  sortIntoSections,
  toFormFieldValue,
} from "./ex-form-utils.ts";

test("sortIntoSections stable-sorts sections and counts default sections", () => {
  const items = [
    { name: "z", section: "Advanced" },
    { name: "a", section: "Core" },
    { name: "b", section: "Extra" },
    { name: "c", section: "Core" },
  ];
  const defaultShow = sortIntoSections(
    items,
    ["Core", "Advanced"],
    ["Core"],
  );
  assert.equal(defaultShow, 2);
  assert.deepEqual(
    items.map((i) => i.name),
    ["a", "c", "z", "b"],
  );
});

test("isUnsetValue, isFieldEqual, and toFormFieldValue normalize optional values", () => {
  assert.equal(isUnsetValue(undefined), true);
  assert.equal(isUnsetValue(null), true);
  assert.equal(isUnsetValue(""), true);
  assert.equal(isUnsetValue(0), false);

  assert.equal(isFieldEqual(undefined, ""), true);
  assert.equal(isFieldEqual(null, []), true);
  assert.equal(isFieldEqual(["a", "b"], ["a", "b"]), true);
  assert.equal(isFieldEqual({ a: 1, b: null }, { a: 1, b: undefined }), true);
  assert.equal(isFieldEqual({ a: 1 }, { a: 2 }), false);

  assert.equal(toFormFieldValue("number", null), "");
  assert.equal(toFormFieldValue("number", 42), "42");
  assert.equal(toFormFieldValue("text", undefined), "");
  assert.equal(toFormFieldValue("radios", null), null);
});

test("getOption, getOptionValue, and findMatchingFieldFromErrorMessage", () => {
  const opts = [
    { label: "Yes", option: "yes", value: true },
    { label: "No", option: "no", value: false },
    { label: "Unset", option: "none", value: null },
  ];
  assert.equal(getOption(true, opts), "yes");
  assert.equal(getOption(null, opts), "none");
  assert.equal(getOption("missing", opts), "");
  assert.equal(getOptionValue("no", opts), false);
  assert.equal(getOptionValue("missing", opts), null);

  const items = [{ name: "timeout" }, { name: "connection_timeout" }];
  assert.equal(
    findMatchingFieldFromErrorMessage(items, "invalid connection_timeout: bad")?.name,
    "connection_timeout",
  );
  assert.equal(
    findMatchingFieldFromErrorMessage(items, "invalid my_timeout value"),
    undefined,
  );
});
