import test from "node:test";
import assert from "node:assert/strict";
import { copyToClipboard, decodeBase64Utf8, encodeBase64Utf8 } from "./util.ts";

test("encodeBase64Utf8 and decodeBase64Utf8 round-trip ASCII, CJK, and emoji", () => {
  const cases = [
    "",
    "pingap:admin-secret",
    "路由配置与服务概览",
    "Pingap 网关 🚀🔐✨",
    "user:密码🔑\nline2:中文测试 👨‍👩‍👧‍👦",
  ];

  for (const input of cases) {
    const encoded = encodeBase64Utf8(input);
    assert.equal(decodeBase64Utf8(encoded), input);
  }

  assert.equal(encodeBase64Utf8("hello:world"), "aGVsbG86d29ybGQ=");
  assert.equal(encodeBase64Utf8("中文"), "5Lit5paH");
  assert.equal(decodeBase64Utf8("5Lit5paH"), "中文");
});

test("encodeBase64Utf8 handles inputs larger than call-stack argument limits", () => {
  const large = "测🚀".repeat(25_000);
  const encoded = encodeBase64Utf8(large);
  assert.equal(decodeBase64Utf8(encoded), large);
});

test("decodeBase64Utf8 rejects malformed base64 input", () => {
  assert.throws(() => decodeBase64Utf8("not-valid-base64!!!"));
});

test("copyToClipboard returns boolean without throwing across environments", async () => {
  const noEnvResult = await copyToClipboard("test");
  assert.equal(typeof noEnvResult, "boolean");

  const originalNavigator = Object.getOwnPropertyDescriptor(
    globalThis,
    "navigator",
  );
  let copied = "";
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      clipboard: {
        writeText: async (text: string) => {
          copied = text;
        },
      },
    },
  });
  try {
    const ok = await copyToClipboard("hello pingap");
    assert.equal(ok, true);
    assert.equal(copied, "hello pingap");
  } finally {
    if (originalNavigator) {
      Object.defineProperty(globalThis, "navigator", originalNavigator);
    } else {
      delete (globalThis as Record<string, unknown>).navigator;
    }
  }
});
