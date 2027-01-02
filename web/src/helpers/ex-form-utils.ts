import type { ExFormOption } from "../constants.ts";

/**
 * Stable-sorts `items` into `order` so each section renders as one block, and
 * returns a `defaultShow` covering `defaultSections`.
 */
export function sortIntoSections<T extends { section?: string }>(
  items: T[],
  order: string[],
  defaultSections: string[],
): number {
  const rank = (section: string | undefined) => {
    const idx = order.indexOf(section ?? "");
    return idx === -1 ? order.length : idx;
  };
  const sorted = [...items].sort((a, b) => rank(a.section) - rank(b.section));
  items.splice(0, items.length, ...sorted);
  return sorted.filter((item) => defaultSections.includes(item.section ?? ""))
    .length;
}

export function isUnsetValue(value: unknown): boolean {
  return value === undefined || value === null || value === "";
}

export function isFieldEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) {
    return true;
  }
  if (isUnsetValue(a) && isUnsetValue(b)) {
    return true;
  }
  if (
    (a == null && Array.isArray(b) && b.length === 0) ||
    (b == null && Array.isArray(a) && a.length === 0)
  ) {
    return true;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) {
      return false;
    }
    for (let i = 0; i < a.length; i += 1) {
      if (!isFieldEqual(a[i], b[i])) {
        return false;
      }
    }
    return true;
  }
  if (
    a !== null &&
    b !== null &&
    typeof a === "object" &&
    typeof b === "object" &&
    !Array.isArray(a) &&
    !Array.isArray(b)
  ) {
    const objA = a as Record<string, unknown>;
    const objB = b as Record<string, unknown>;
    const keys = new Set([...Object.keys(objA), ...Object.keys(objB)]);
    for (const k of keys) {
      if (!isFieldEqual(objA[k], objB[k])) {
        return false;
      }
    }
    return true;
  }
  return false;
}

export function toFormFieldValue(
  category: string | undefined,
  value: unknown,
): unknown {
  if (value == null) {
    switch (category) {
      case "number":
      case "textarea":
      case "password":
      case "text":
        return "";
      default:
        return value;
    }
  }
  if (category === "number") {
    return String(value);
  }
  return value;
}

export function getOption(
  value: string | number | boolean | null | undefined,
  options?: ExFormOption[],
): string {
  const found = options?.find((item) => item.value == value);
  return found ? found.option : "";
}

export function getOptionValue(
  option: string,
  options?: ExFormOption[],
): string | number | boolean | null {
  const found = options?.find((item) => item.option == option);
  return found ? found.value : null;
}

export function findMatchingFieldFromErrorMessage<T extends { name: string }>(
  items: T[],
  message: string,
): T | undefined {
  return [...items]
    .sort((a, b) => b.name.length - a.name.length)
    .find((item) => {
      const escaped = item.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      return new RegExp(`(?<![a-zA-Z0-9_])${escaped}(?![a-zA-Z0-9_])`).test(
        message,
      );
    });
}
