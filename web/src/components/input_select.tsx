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

const CUSTOM_OPTION_VALUE = "__pingap_input_select_custom__";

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
    const matchedPreset = currentValue
      ? options?.find((opt) => String(opt.value ?? "") === currentValue)
      : undefined;
    const hasCustomOption = Boolean(currentValue) && !matchedPreset;
    const selectValue = hasCustomOption
      ? CUSTOM_OPTION_VALUE
      : (matchedPreset?.option ?? "");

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
              value={selectValue}
              onValueChange={(option) => {
                if (disabled || option === CUSTOM_OPTION_VALUE) {
                  return;
                }
                const matched = options?.find((opt) => opt.option === option);
                const next =
                  option === "none"
                    ? ""
                    : matched
                      ? String(matched.value ?? "")
                      : option;
                setCurrentValue(next);
                onValueChange(next);
              }}
            >
              <SelectTrigger className="w-full">
                <SelectValue placeholder={selectPlaceholder} />
              </SelectTrigger>
              <SelectContent>
                {hasCustomOption && (
                  <SelectItem
                    key={`${name}-custom`}
                    value={CUSTOM_OPTION_VALUE}
                  >
                    {currentValue}
                  </SelectItem>
                )}
                {options?.map((opt) => (
                  <SelectItem key={`${name}-${opt.option}`} value={opt.option}>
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
