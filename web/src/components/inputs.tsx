import * as React from "react";
import { KeyRound, Plus, X } from "lucide-react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { cn } from "@/lib/utils";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { random } from "@/helpers/util";
import { encodeBasicAuthCredential } from "@/helpers/config-relations";

interface InputsProps extends React.HTMLAttributes<HTMLDivElement> {
  defaultValue?: string[];
  onValueChange: (values: string[]) => void;
  placeholder?: string;
  className?: string;
  credentialHelper?: boolean;
  disabled?: boolean;
}

function buildRows(defaultValue: string[]) {
  const arr = defaultValue.map((item) => ({
    id: random(),
    value: item || "",
  }));
  if (arr.length === 0) {
    arr.push({ id: random(), value: "" });
  }
  return arr;
}

export const Inputs = React.forwardRef<HTMLDivElement, InputsProps>(
  (
    {
      defaultValue = [],
      placeholder,
      className,
      credentialHelper = false,
      disabled = false,
      onValueChange,
      ...props
    },
    ref,
  ) => {
    const { t } = useTranslation();
    const [inputs, setInputs] = React.useState(() => buildRows(defaultValue));
    const [credentialDraft, setCredentialDraft] = React.useState("");
    const inputRefs = React.useRef<Map<string, HTMLInputElement>>(new Map());
    const pendingFocusId = React.useRef<string | null>(null);

    React.useEffect(() => {
      const targetId = pendingFocusId.current;
      if (!targetId) {
        return;
      }
      const el = inputRefs.current.get(targetId);
      if (el) {
        pendingFocusId.current = null;
        el.focus();
      }
    }, [inputs]);

    const emit = (rows: { id: string; value: string }[]) => {
      const values: string[] = [];
      rows.forEach((item) => {
        const value = item.value.trim();
        if (value) {
          values.push(value);
        }
      });
      onValueChange(values);
    };

    const updateValue = (index: number, value: string) => {
      if (disabled) {
        return;
      }
      const next = inputs.map((row, idx) =>
        idx === index ? { ...row, value } : row,
      );
      setInputs(next);
      emit(next);
    };

    const addRow = (focusNew = true) => {
      if (disabled) {
        return;
      }
      const id = random();
      if (focusNew) {
        pendingFocusId.current = id;
      }
      setInputs((prev) => [...prev, { id, value: "" }]);
    };

    const removeRow = (index: number, focusPrev = false) => {
      if (disabled) {
        return;
      }
      if (inputs.length === 1) {
        const cleared = [{ ...inputs[0], value: "" }];
        setInputs(cleared);
        emit(cleared);
        return;
      }
      const prevRow = focusPrev ? inputs[Math.max(0, index - 1)] : undefined;
      if (prevRow) {
        pendingFocusId.current = prevRow.id;
      }
      const next = inputs.filter((_, idx) => idx !== index);
      setInputs(next);
      emit(next);
    };

    const handlePasteAt = (
      index: number,
      e: React.ClipboardEvent<HTMLInputElement>,
    ) => {
      if (disabled) {
        return;
      }
      const text = e.clipboardData.getData("text");
      if (!/[\n,]/.test(text)) {
        return;
      }
      const parts = text
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
      if (parts.length <= 1) {
        return;
      }
      e.preventDefault();
      const inserted = parts.map((value) => ({ id: random(), value }));
      const next = [...inputs];
      const current = next[index];
      if (!current || !current.value.trim()) {
        next.splice(index, 1, ...inserted);
      } else {
        next.splice(index + 1, 0, ...inserted);
      }
      pendingFocusId.current = inserted[inserted.length - 1].id;
      setInputs(next);
      emit(next);
    };

    const handleEncodeCredential = () => {
      if (disabled) {
        return;
      }
      const encoded = encodeBasicAuthCredential(credentialDraft);
      if (!encoded) {
        toast.error(t("formControls.credentialInvalid"));
        return;
      }
      const next = [...inputs];
      if (next.length === 1 && !next[0].value.trim()) {
        next[0] = { ...next[0], value: encoded };
      } else {
        next.push({ id: random(), value: encoded });
      }
      setInputs(next);
      emit(next);
      setCredentialDraft("");
      toast.success(t("formControls.credentialEncoded"));
    };

    return (
      <div className={cn("space-y-2", className)} ref={ref} {...props}>
        {inputs.map((item, index) => (
          <div key={item.id} className="flex items-center gap-2">
            <Input
              ref={(el) => {
                if (el) {
                  inputRefs.current.set(item.id, el);
                } else {
                  inputRefs.current.delete(item.id);
                }
              }}
              type="text"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              disabled={disabled}
              value={item.value}
              placeholder={placeholder}
              className="machine flex-1"
              onChange={(e) => updateValue(index, e.target.value)}
              onPaste={(e) => handlePasteAt(index, e)}
              onKeyDown={(e) => {
                if (disabled) {
                  return;
                }
                if (e.key === "Enter") {
                  e.preventDefault();
                  addRow(true);
                } else if (
                  e.key === "Backspace" &&
                  !item.value &&
                  inputs.length > 1
                ) {
                  e.preventDefault();
                  removeRow(index, true);
                }
              }}
            />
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
        ))}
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
        {credentialHelper && (
          <div className="flex flex-wrap items-center gap-2 rounded-md border border-dashed border-border bg-surface-subtle/60 px-2.5 py-2">
            <KeyRound className="size-3.5 shrink-0 text-muted-foreground" />
            <Input
              type="text"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              disabled={disabled}
              value={credentialDraft}
              onChange={(e) => setCredentialDraft(e.target.value)}
              placeholder={t("formControls.credentialPlaceholder")}
              className="machine h-8 min-w-[180px] flex-1 bg-card text-base sm:text-xs"
              onKeyDown={(e) => {
                if (disabled) {
                  return;
                }
                if (e.key === "Enter") {
                  e.preventDefault();
                  e.stopPropagation();
                  handleEncodeCredential();
                }
              }}
            />
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={disabled}
              className="h-8 shrink-0 cursor-pointer text-xs"
              onClick={handleEncodeCredential}
            >
              {t("formControls.addBase64")}
            </Button>
          </div>
        )}
      </div>
    );
  },
);

Inputs.displayName = "Inputs";
