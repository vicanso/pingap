import { z } from "zod";
import { isString } from "radash";
import i18n from "../i18n/index.ts";

import HTTPError from "./http-error.ts";
export function isError(err: Error | HTTPError | unknown, category: string) {
  if (err instanceof HTTPError) {
    return err.category === category;
  }
  return false;
}

export function newZodNumber() {
  const reg = /^($|\$(?:ENV|FILE):.+|\d+)$/;
  return z.string().refine((val) => reg.test(val.trim()), {
    error: () => i18n.t("validation.number"),
  });
}

export function newZodBytes() {
  const reg =
    /^($|\$(?:ENV|FILE):.+|0|\d+(?:\.\d+)?\s*(?:[kmgtp]i?b|b|[kmgtp]))$/i;
  return z.string().refine((val) => reg.test(val.trim()), {
    error: () => i18n.t("validation.bytes"),
  });
}

export function newZodDuration() {
  const reg =
    /^($|\$(?:ENV|FILE):.+|0|(?:\d+(?:\.\d+)?\s*(?:nanos|nsec|ns|usec|us|µs|millis|msec|ms|seconds|second|secs|sec|s|minutes|minute|mins|min|m|hours|hour|hrs|hr|h|days|day|d|weeks|week|wks|wk|w|months|month|M|years|year|yrs|yr|y)\s*)+)$/;
  return z.string().refine((val) => reg.test(val.trim()), {
    error: () => i18n.t("validation.duration"),
  });
}

const DURATION_UNIT_SECONDS: Record<string, number> = {
  nanos: 1e-9,
  nsec: 1e-9,
  ns: 1e-9,
  usec: 1e-6,
  us: 1e-6,
  µs: 1e-6,
  millis: 1e-3,
  msec: 1e-3,
  ms: 1e-3,
  seconds: 1,
  second: 1,
  secs: 1,
  sec: 1,
  s: 1,
  minutes: 60,
  minute: 60,
  mins: 60,
  min: 60,
  m: 60,
  hours: 3600,
  hour: 3600,
  hrs: 3600,
  hr: 3600,
  h: 3600,
  days: 86400,
  day: 86400,
  d: 86400,
  weeks: 604800,
  week: 604800,
  wks: 604800,
  wk: 604800,
  w: 604800,
  months: 2629746,
  month: 2629746,
  M: 2629746,
  years: 31556952,
  year: 31556952,
  yrs: 31556952,
  yr: 31556952,
  y: 31556952,
};

/** Parses a human duration string into seconds, or null if invalid. */
export function parseDurationSeconds(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed === "0") {
    return 0;
  }
  const partRe =
    /(\d+(?:\.\d+)?)\s*(nanos|nsec|ns|usec|us|µs|millis|msec|ms|seconds|second|secs|sec|s|minutes|minute|mins|min|m|hours|hour|hrs|hr|h|days|day|d|weeks|week|wks|wk|w|months|month|M|years|year|yrs|yr|y)/g;
  let total = 0;
  let matchedLen = 0;
  for (const match of trimmed.matchAll(partRe)) {
    const val = Number(match[1]);
    const unit = DURATION_UNIT_SECONDS[match[2]];
    if (!Number.isFinite(val) || unit === undefined) {
      return null;
    }
    total += val * unit;
    matchedLen += match[0].length;
  }
  const compact = trimmed.replace(/\s+/g, "");
  const matchedCompactLen = trimmed
    .match(partRe)
    ?.join("")
    .replace(/\s+/g, "").length;
  if (matchedLen === 0 || matchedCompactLen !== compact.length) {
    return null;
  }
  return total;
}

export function omitEmptyArrayString(data: Record<string, unknown>) {
  Object.keys(data).forEach((key) => {
    const value = data[key];
    if (Array.isArray(value) && (value as []).length === 0) {
      delete data[key];
    }
    if (isString(value) && !value) {
      delete data[key];
    }
  });
}

export function formatError(err: Error | HTTPError | unknown): string {
  let message: string;
  if (err instanceof HTTPError) {
    message = err.message;
    if (err.category) {
      message += ` [${err.category.toUpperCase()}]`;
    }
    // 如果是异常（客户端异常，如请求超时，中断等），则上报user action
    if (err.exception) {
      // const currentLocation = getCurrentLocation();
      // actionAdd({
      //   category: ERROR,
      //   route: currentLocation.name,
      //   path: currentLocation.path,
      //   result: FAIL,
      //   message,
      // });
    }
  } else if (err instanceof Error) {
    message = err.message;
  } else {
    message = (err as Error).message;
  }
  return message;
}

export function random(length = 8) {
  // Declare all characters
  const chars =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

  // Pick characters randomly
  let str = "";
  for (let i = 0; i < length; i++) {
    str += chars.charAt(Math.floor(Math.random() * chars.length));
  }

  return str;
}

/**
 * Seconds since `startTime` as a two-unit duration: `3d 07h`, `7h 12m`, `48s`.
 * Two units is the readable limit at a glance, and the console shows uptime in
 * places where it is a status, not a measurement.
 */
export function formatUptime(startTime?: number | null) {
  if (!startTime) {
    return "";
  }
  const total = Math.max(0, Math.floor(Date.now() / 1000) - startTime);
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  const pad = (n: number) => n.toString().padStart(2, "0");
  if (days > 0) {
    return `${days}d ${pad(hours)}h`;
  }
  if (hours > 0) {
    return `${hours}h ${pad(minutes)}m`;
  }
  if (minutes > 0) {
    return `${minutes}m ${pad(seconds)}s`;
  }
  return `${seconds}s`;
}

/** Whole days from now until `at` (unix seconds); negative once it has passed. */
export function daysUntil(at: number) {
  return Math.floor((at - Date.now() / 1000) / 86400);
}

/** Copies `text` to the clipboard using Clipboard API with a textarea fallback for non-HTTPS origins. */
export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (
      typeof navigator !== "undefined" &&
      navigator.clipboard &&
      typeof navigator.clipboard.writeText === "function"
    ) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to execCommand fallback when Clipboard API is unavailable or blocked.
  }
  if (typeof document === "undefined" || !document.body) {
    return false;
  }
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.top = "0";
  textarea.style.left = "-9999px";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  try {
    textarea.focus({ preventScroll: true });
    textarea.select();
    textarea.setSelectionRange(0, text.length);
    return Boolean(document.execCommand("copy"));
  } catch {
    return false;
  } finally {
    document.body.removeChild(textarea);
  }
}

/** Encodes a UTF-8 string as Base64 safely across ASCII, CJK, and emoji. */
export function encodeBase64Utf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  const chunks: string[] = [];
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    chunks.push(String.fromCharCode(...bytes.subarray(i, i + chunkSize)));
  }
  return btoa(chunks.join(""));
}

/** Decodes a Base64-encoded UTF-8 string. Throws on invalid Base64. */
export function decodeBase64Utf8(encoded: string): string {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

export async function sha256(message: string) {
  const [{ default: sha256Hash }, { default: hex }] = await Promise.all([
    import("crypto-js/sha256.js"),
    import("crypto-js/enc-hex.js"),
  ]);
  const hashDigest = sha256Hash(message);
  return hex.stringify(hashDigest);
}
