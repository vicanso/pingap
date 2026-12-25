import * as React from "react";
import { Plus, X } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/lib/utils";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { random } from "@/helpers/util";

interface KvInputsProps extends React.HTMLAttributes<HTMLDivElement> {
  defaultValue?: string[];
  separator?: string;
  onValueChange: (values: string[]) => void;
  keyPlaceholder?: string;
  valuePlaceholder?: string;
  className?: string;
  cols?: number[];
  disabled?: boolean;
  emitIncomplete?: boolean;
}

interface KvRow {
  id: string;
  key: string;
  value: string;
}

function buildKvRows(defaultValue: string[], separator: string): KvRow[] {
  const arr = defaultValue.map((item) => {
    // Split at the first separator only. A value may contain the separator
    // itself (a header value such as http://host), and cutting it there
    // would drop the rest of the value the next time the list is saved.
    const index = item.indexOf(separator);
    return {
      id: random(),
      key: index === -1 ? item : item.slice(0, index),
      value: index === -1 ? "" : item.slice(index + separator.length),
    };
  });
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
      cols = [2, 2],
      disabled = false,
      emitIncomplete = false,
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
      const values: string[] = [];
      rows.forEach((item) => {
        const k = item.key.trim();
        const v = item.value.trim();
        if (emitIncomplete ? k || v : k && v) {
          values.push(`${k}${separator}${v}`.trim());
        }
      });
      onValueChange(values);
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

    const wideKey = (cols[0] ?? 2) > (cols[1] ?? 2);
    const trimmedSep = separator.trim();
    const hasIncomplete = inputs.some((row) => {
      const k = row.key.trim();
      const v = row.value.trim();
      return Boolean((k && !v) || (!k && v));
    });

    return (
      <div className={cn("space-y-2", className)} ref={ref} {...props}>
        {inputs.map((item, index) => {
          const kTrim = item.key.trim();
          const vTrim = item.value.trim();
          const missingKey = !kTrim && Boolean(vTrim);
          const missingVal = Boolean(kTrim) && !vTrim;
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
                  className={cn("machine", missingKey && "border-warn/60")}
                  placeholder={keyPlaceholder}
                  value={item.key}
                  onChange={(e) => updateKeyValue(index, e.target.value, true)}
                  onKeyDown={(e) => {
                    if (disabled) {
                      return;
                    }
                    if (e.key === "Enter") {
                      e.preventDefault();
                      addRow(true);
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
