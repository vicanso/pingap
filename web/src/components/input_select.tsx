import * as React from "react";
import { List, PencilLine } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/lib/utils";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { ExFormOption } from "@/constants";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";

interface InputSelectProps extends React.HTMLAttributes<HTMLDivElement> {
  defaultValue?: string;
  value?: string;
  name: string;
  selectPlaceholder: string;
  inputPlaceholder: string;
  onValueChange: (values: string) => void;
  options: ExFormOption[] | undefined;
  disabled?: boolean;
}

export const InputSelect = React.forwardRef<HTMLDivElement, InputSelectProps>(
  (
    {
      defaultValue = "",
      value,
      onValueChange,
      options,
      selectPlaceholder,
      inputPlaceholder,
      name,
      className,
      disabled = false,
      ...props
    },
    ref,
  ) => {
    const { t } = useTranslation();
    const resolvedInitial = value !== undefined ? value : defaultValue;
    const isInOptions = React.useCallback(
      (candidate: string) =>
        !candidate ||
        Boolean(options?.some((option) => option.value == candidate)),
      [options],
    );
    const [isInputMode, setIsInputMode] = React.useState(
      () => !isInOptions(resolvedInitial),
    );
    const [currentValue, setCurrentValue] = React.useState(
      resolvedInitial || "",
    );

    React.useEffect(() => {
      if (value === undefined || value === currentValue) {
        return;
      }
      setCurrentValue(value);
      setIsInputMode(!isInOptions(value));
    }, [value, currentValue, isInOptions]);

    const toggleLabel = isInputMode
      ? t("formControls.presetSelectTips")
      : t("formControls.customInputTips");

    return (
      <div
        className={cn("flex items-center gap-2", className)}
        ref={ref}
        {...props}
      >
        <div className="min-w-0 flex-1">
          {isInputMode ? (
            <Input
              type="text"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              disabled={disabled}
              className="machine"
              value={currentValue}
              onChange={(e) => {
                if (disabled) {
                  return;
                }
                const next = e.target.value;
                setCurrentValue(next);
                onValueChange(next);
              }}
              placeholder={inputPlaceholder}
            />
          ) : (
            <Select
              disabled={disabled}
              value={currentValue}
              onValueChange={(option) => {
                if (disabled) {
                  return;
                }
                const next = option === "none" ? "" : option;
                setCurrentValue(next);
                onValueChange(next);
              }}
            >
              <SelectTrigger className="w-full">
                <SelectValue placeholder={selectPlaceholder} />
              </SelectTrigger>
              <SelectContent>
                {options?.map((opt) => (
                  <SelectItem key={`${name}-${opt.value}`} value={opt.option}>
                    {opt.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}
        </div>
        <Tooltip>
          <TooltipTrigger asChild>
            <Button
              type="button"
              variant={isInputMode ? "secondary" : "outline"}
              size="icon"
              disabled={disabled}
              aria-label={toggleLabel}
              className="size-9 shrink-0 cursor-pointer"
              onClick={() => {
                if (!disabled) {
                  setIsInputMode((prev) => !prev);
                }
              }}
            >
              {isInputMode ? (
                <List className="size-4" />
              ) : (
                <PencilLine className="size-4" />
              )}
            </Button>
          </TooltipTrigger>
          <TooltipContent side="top">{toggleLabel}</TooltipContent>
        </Tooltip>
      </div>
    );
  },
);

InputSelect.displayName = "InputSelect";
