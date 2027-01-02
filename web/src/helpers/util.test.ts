import test from "node:test";
import assert from "node:assert/strict";
import {
  copyToClipboard,
  decodeBase64Utf8,
  encodeBase64Utf8,
  newZodBytes,
  newZodDuration,
  newZodNumber,
} from "./util.ts";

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

test("newZodNumber, newZodBytes, and newZodDuration accept trimmed pasted values", () => {
  const numSchema = newZodNumber();
  assert.equal(numSchema.safeParse("").success, true);
  assert.equal(numSchema.safeParse("   ").success, true);
  assert.equal(numSchema.safeParse(" 42 ").success, true);
  assert.equal(numSchema.safeParse(" $ENV:THREADS ").success, true);
  assert.equal(numSchema.safeParse(" -1 ").success, false);
  assert.equal(numSchema.safeParse(" 12abc ").success, false);

  const bytesSchema = newZodBytes();
  assert.equal(bytesSchema.safeParse("").success, true);
  assert.equal(bytesSchema.safeParse("  ").success, true);
  assert.equal(bytesSchema.safeParse(" 64 KB ").success, true);
  assert.equal(bytesSchema.safeParse("\t10mib\n").success, true);
  assert.equal(bytesSchema.safeParse(" $FILE:/tmp/size ").success, true);
  assert.equal(bytesSchema.safeParse(" 10xb ").success, false);

  const durationSchema = newZodDuration();
  assert.equal(durationSchema.safeParse("").success, true);
  assert.equal(durationSchema.safeParse("   ").success, true);
  assert.equal(durationSchema.safeParse(" 10s ").success, true);
  assert.equal(durationSchema.safeParse("\t1m 30s\n").success, true);
  assert.equal(durationSchema.safeParse(" $ENV:TIMEOUT ").success, true);
  assert.equal(durationSchema.safeParse(" 10weeks_bad ").success, false);
});
