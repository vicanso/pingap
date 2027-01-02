export interface KvPair {
  key: string;
  value: string;
}

export interface KvEmitOptions {
  emitIncomplete?: boolean;
  optionalValue?: boolean;
}

export interface KvRowStatus {
  missingKey: boolean;
  missingVal: boolean;
  incomplete: boolean;
}

export function parseKvEntries(
  entries: ReadonlyArray<string>,
  separator = ":",
): KvPair[] {
  return entries.map((item) => {
    // Split at the first separator only. A value may contain the separator
    // itself (a header value such as http://host), and cutting it there
    // would drop the rest of the value the next time the list is saved.
    const index = item.indexOf(separator);
    return {
      key: index === -1 ? item : item.slice(0, index),
      value: index === -1 ? "" : item.slice(index + separator.length),
    };
  });
}

export function parsePastedKvLines(
  text: string,
  separator = ":",
  optionalValue = false,
): KvPair[] {
  const lines = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  return lines.map((line) => {
    const index = line.indexOf(separator);
    if (index === -1) {
      return { key: line, value: "" };
    }
    const key = line.slice(0, index).trim();
    const value = line.slice(index + separator.length).trim();
    return {
      key,
      value: value || (optionalValue ? "" : value),
    };
  });
}

export function getKvRowStatus(
  row: KvPair,
  optionalValue = false,
): KvRowStatus {
  const k = row.key.trim();
  const v = row.value.trim();
  const missingKey = !k && Boolean(v);
  const missingVal = !optionalValue && Boolean(k) && !v;
  return {
    missingKey,
    missingVal,
    incomplete: missingKey || missingVal,
  };
}

export function emitKvValues(
  rows: ReadonlyArray<KvPair>,
  separator = ":",
  options?: KvEmitOptions,
): string[] {
  const emitIncomplete = Boolean(options?.emitIncomplete);
  const optionalValue = Boolean(options?.optionalValue);
  const values: string[] = [];
  for (const item of rows) {
    const k = item.key.trim();
    const v = item.value.trim();
    if (k && v) {
      values.push(`${k}${separator}${v}`.trim());
    } else if (k && optionalValue) {
      values.push(k);
    } else if (emitIncomplete && (k || v)) {
      values.push(`${k}${separator}${v}`.trim());
    }
  }
  return values;
}
