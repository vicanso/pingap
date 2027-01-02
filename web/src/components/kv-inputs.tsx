import * as React from "react";
import { Plus, X } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/lib/utils";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { random } from "@/helpers/util";
import {
  emitKvValues,
  getKvRowStatus,
  parseKvEntries,
  parsePastedKvLines,
} from "@/helpers/kv-inputs";

interface KvInputsProps extends React.HTMLAttributes<HTMLDivElement> {
  defaultValue?: string[];
  separator?: string;
  onValueChange: (values: string[]) => void;
  onIncompleteChange?: (incomplete: boolean) => void;
  keyPlaceholder?: string;
  valuePlaceholder?: string;
  className?: string;
  cols?: number[];
  disabled?: boolean;
  emitIncomplete?: boolean;
  optionalValue?: boolean;
}

interface KvRow {
  id: string;
  key: string;
  value: string;
}

function buildKvRows(defaultValue: string[], separator: string): KvRow[] {
  const arr = parseKvEntries(defaultValue, separator).map((entry) => ({
    id: random(),
    key: entry.key,
    value: entry.value,
  }));
  if (arr.length === 0) {
    arr.push({ id: random(), key: "", value: "" });
  }
  return arr;
}

export const KvInputs = React.forwardRef<HTMLDivElement, KvInputsProps>(
  (
    {
      defaultValue = [],
      separator = ":",
      keyPlaceholder = "Input key",
      valuePlaceholder = "Input value",
      className,
      onValueChange,
      onIncompleteChange,
      cols = [2, 2],
      disabled = false,
      emitIncomplete = false,
      optionalValue = false,
      ...props
    },
    ref,
  ) => {
    const { t } = useTranslation();
    const [inputs, setInputs] = React.useState(() =>
      buildKvRows(defaultValue, separator),
    );
    const keyRefs = React.useRef<Map<string, HTMLInputElement>>(new Map());
    const valueRefs = React.useRef<Map<string, HTMLInputElement>>(new Map());
    const pendingFocus = React.useRef<{
      id: string;
      field: "key" | "value";
    } | null>(null);
    const onIncompleteChangeRef = React.useRef(onIncompleteChange);
    React.useEffect(() => {
      onIncompleteChangeRef.current = onIncompleteChange;
    }, [onIncompleteChange]);

    React.useEffect(() => {
      const target = pendingFocus.current;
      if (!target) {
        return;
      }
      const el =
        target.field === "key"
          ? keyRefs.current.get(target.id)
          : valueRefs.current.get(target.id);
      if (el) {
        pendingFocus.current = null;
        el.focus();
      }
    }, [inputs]);

    const emit = (rows: KvRow[]) => {
      onValueChange(
        emitKvValues(rows, separator, { emitIncomplete, optionalValue }),
      );
    };

    const updateKeyValue = (
      index: number,
      rawValue: string,
      isKey: boolean,
    ) => {
      if (disabled) {
        return;
      }
      const next = inputs.map((row, idx) => {
        if (idx !== index) {
          return row;
        }
        return isKey ? { ...row, key: rawValue } : { ...row, value: rawValue };
      });
      setInputs(next);
      emit(next);
    };

    const addRow = (focusNew = true) => {
      if (disabled) {
        return;
      }
      const id = random();
      if (focusNew) {
        pendingFocus.current = { id, field: "key" };
      }
      setInputs((prev) => [...prev, { id, key: "", value: "" }]);
    };

    const removeRow = (index: number, focusPrev = false) => {
      if (disabled) {
        return;
      }
      if (inputs.length === 1) {
        const cleared = [{ ...inputs[0], key: "", value: "" }];
        setInputs(cleared);
        emit(cleared);
        return;
      }
      const prevRow = focusPrev ? inputs[Math.max(0, index - 1)] : undefined;
      if (prevRow) {
        pendingFocus.current = { id: prevRow.id, field: "value" };
      }
      const next = inputs.filter((_, idx) => idx !== index);
      setInputs(next);
      emit(next);
    };

    const handleKeyPaste = (
      index: number,
      e: React.ClipboardEvent<HTMLInputElement>,
    ) => {
      if (disabled) {
        return;
      }
      const pasted = e.clipboardData?.getData("text");
      if (!pasted || !/\r?\n/.test(pasted)) {
        return;
      }
      const parsed = parsePastedKvLines(pasted, separator, optionalValue);
      if (parsed.length === 0) {
        return;
      }
      e.preventDefault();
      const pastedRows: KvRow[] = parsed.map((entry) => ({
        id: random(),
        key: entry.key,
        value: entry.value,
      }));
      const currentRow = inputs[index];
      const replaceCurrent =
        currentRow && !currentRow.key.trim() && !currentRow.value.trim();
      const next = replaceCurrent
        ? [
            ...inputs.slice(0, index),
            ...pastedRows,
            ...inputs.slice(index + 1),
          ]
        : [
            ...inputs.slice(0, index + 1),
            ...pastedRows,
            ...inputs.slice(index + 1),
          ];
      const lastPasted = pastedRows[pastedRows.length - 1];
      if (lastPasted) {
        pendingFocus.current = { id: lastPasted.id, field: "key" };
      }
      setInputs(next);
      emit(next);
    };

    const wideKey = (cols[0] ?? 2) > (cols[1] ?? 2);
    const trimmedSep = separator.trim();
    const hasIncomplete = inputs.some(
      (row) => getKvRowStatus(row, optionalValue).incomplete,
    );

    React.useEffect(() => {
      if (!emitIncomplete) {
        onIncompleteChangeRef.current?.(hasIncomplete);
      }
    }, [emitIncomplete, hasIncomplete]);

    return (
      <div className={cn("space-y-2", className)} ref={ref} {...props}>
        {inputs.map((item, index) => {
          const { missingKey, missingVal } = getKvRowStatus(
            item,
            optionalValue,
          );
          return (
            <div key={item.id} className="flex items-center gap-2">
              <div className={wideKey ? "min-w-0 flex-[3]" : "min-w-0 flex-1"}>
                <Input
                  ref={(el) => {
                    if (el) {
                      keyRefs.current.set(item.id, el);
                    } else {
                      keyRefs.current.delete(item.id);
                    }
                  }}
                  type="text"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  disabled={disabled}
                  data-kv-missing={missingKey ? "true" : undefined}
                  className={cn("machine", missingKey && "border-warn/60")}
                  placeholder={keyPlaceholder}
                  value={item.key}
                  onChange={(e) => updateKeyValue(index, e.target.value, true)}
                  onPaste={(e) => handleKeyPaste(index, e)}
                  onKeyDown={(e) => {
                    if (disabled) {
                      return;
                    }
                    if (e.key === "Enter") {
                      e.preventDefault();
                      if (!optionalValue && !item.value.trim()) {
                        valueRefs.current.get(item.id)?.focus();
                      } else {
                        addRow(true);
                      }
                    } else if (
                      e.key === "Backspace" &&
                      !item.key &&
                      !item.value &&
                      inputs.length > 1
                    ) {
                      e.preventDefault();
                      removeRow(index, true);
                    }
                  }}
                />
              </div>
              {trimmedSep && (
                <span className="machine shrink-0 text-xs text-muted-foreground select-none">
                  {trimmedSep}
                </span>
              )}
              <div className="min-w-0 flex-1">
                <Input
                  ref={(el) => {
                    if (el) {
                      valueRefs.current.set(item.id, el);
                    } else {
                      valueRefs.current.delete(item.id);
                    }
                  }}
                  type="text"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  disabled={disabled}
                  data-kv-missing={missingVal ? "true" : undefined}
                  className={cn("machine", missingVal && "border-warn/60")}
                  placeholder={valuePlaceholder}
                  value={item.value}
                  onChange={(e) => updateKeyValue(index, e.target.value, false)}
                  onKeyDown={(e) => {
                    if (disabled) {
                      return;
                    }
                    if (e.key === "Enter") {
                      e.preventDefault();
                      addRow(true);
                    } else if (e.key === "Backspace" && !item.value) {
                      e.preventDefault();
                      keyRefs.current.get(item.id)?.focus();
                    }
                  }}
                />
              </div>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                disabled={disabled}
                aria-label={t("formControls.removeItem")}
                className="size-9 shrink-0 cursor-pointer text-muted-foreground hover:text-destructive"
                onClick={() => removeRow(index)}
              >
                <X className="size-4" />
              </Button>
            </div>
          );
        })}
        {!emitIncomplete && hasIncomplete && (
          <p className="text-xs text-warn">
            {t("kvIncompleteHint", {
              defaultValue:
                "Fill both key and value (incomplete rows are omitted)",
            })}
          </p>
        )}
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={disabled}
          className="h-8 cursor-pointer gap-1.5 text-xs"
          onClick={() => addRow(true)}
        >
          <Plus className="size-3.5" />
          {t("formControls.addItem")}
        </Button>
      </div>
    );
  },
);

KvInputs.displayName = "KvInputs";
