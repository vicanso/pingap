import React from "react";
import { CircleHelp } from "lucide-react";
import { useTranslation } from "react-i18next";
import { type FieldValues, type UseFormReturn } from "react-hook-form";
import { CombinedAuths } from "@/components/combined-auths";
import { InputSelect } from "@/components/input_select";
import { Inputs } from "@/components/inputs";
import { KvInputs } from "@/components/kv-inputs";
import { MultiSelect } from "@/components/multi-select";
import { PluginCategoryPicker } from "@/components/plugin-category-picker";
import { SortCheckboxs } from "@/components/sort-checkboxs";
import {
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { ExFormItemCategory, type ExFormOption } from "@/constants";
import { getOption, getOptionValue } from "@/helpers/ex-form-utils";
import { cn } from "@/lib/utils";
import type { ExFormItem } from "@/components/ex-form";

export function FieldLabel({
  label,
  tips,
  restartRequired,
}: {
  label: string;
  tips?: string;
  restartRequired?: boolean;
}) {
  const { t } = useTranslation();
  const [pinnedOpen, setPinnedOpen] = React.useState(false);

  if (!tips && !restartRequired) {
    return <FormLabel>{label}</FormLabel>;
  }
  return (
    <div>
      <div className="flex flex-wrap items-center gap-1.5">
        <FormLabel className="!mt-0">{label}</FormLabel>
        {restartRequired && (
          <span className="inline-flex items-center rounded border border-warn/35 bg-warn/12 px-1.5 py-0.5 text-[10.5px] leading-none font-medium text-warn">
            {t("restartRequiredBadge", { defaultValue: "Restart required" })}
          </span>
        )}
        {tips && (
          <Tooltip>
            <TooltipTrigger asChild>
              <button
                type="button"
                aria-expanded={pinnedOpen}
                className={cn(
                  "inline-flex size-4 shrink-0 cursor-help items-center justify-center rounded-sm outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring",
                  pinnedOpen
                    ? "text-primary"
                    : "text-muted-foreground hover:text-foreground",
                )}
                aria-label={t("helpLabel", { defaultValue: "Help" })}
                onClick={(e) => {
                  e.preventDefault();
                  setPinnedOpen((prev) => !prev);
                }}
              >
                <CircleHelp className="size-3.5" strokeWidth={1.8} />
              </button>
            </TooltipTrigger>
            <TooltipContent
              side="top"
              className="max-w-xs border border-border bg-popover text-xs leading-relaxed text-popover-foreground shadow-md"
            >
              {tips}
            </TooltipContent>
          </Tooltip>
        )}
      </div>
      {tips && pinnedOpen && (
        <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
          {tips}
        </p>
      )}
    </div>
  );
}

export function PresetChips({
  presets,
  currentValue,
  onPick,
}: {
  presets: { label: string; value: string }[];
  currentValue?: string | string[];
  onPick: (value: string) => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-1.5 pt-1">
      {presets.map((preset) => {
        const active = Array.isArray(currentValue)
          ? currentValue.includes(preset.value)
          : currentValue === preset.value;
        return (
          <button
            key={`${preset.label}-${preset.value}`}
            type="button"
            onClick={() => onPick(preset.value)}
            className={cn(
              "machine cursor-pointer rounded border px-2 py-0.5 text-[11px] transition-[color,background-color,border-color,transform] duration-150 ease-out active:scale-[0.98]",
              active
                ? "border-primary/50 bg-primary/10 text-foreground"
                : "border-border bg-surface-subtle text-muted-foreground hover:border-primary/45 hover:text-foreground",
            )}
          >
            {preset.label}
          </button>
        );
      })}
    </div>
  );
}

export function ExFormFieldControl({
  item,
  fieldClass,
  fieldReadOnly,
  effectiveDefaultValue,
  resetNonce,
  presetNonce,
  form,
  onSetUpdated,
  onSetKvIncomplete,
  onBumpPresetNonce,
}: {
  item: ExFormItem;
  fieldClass: string;
  fieldReadOnly: boolean;
  effectiveDefaultValue: unknown;
  resetNonce: number;
  presetNonce: number;
  form: UseFormReturn<FieldValues>;
  onSetUpdated: (key: string, value: unknown) => void;
  onSetKvIncomplete: (name: string, incomplete: boolean) => void;
  onBumpPresetNonce: (name: string) => void;
}) {
  return (
    <div data-field-name={item.name} className={cn("min-w-0", fieldClass)}>
      <FormField
        name={item.name}
        control={form.control}
        render={({ field }) => {
          switch (item.category) {
            case ExFormItemCategory.PLUGIN_CATEGORY: {
              const selectedValue =
                (field.value as string | undefined) ??
                (effectiveDefaultValue as string) ??
                "";
              return (
                <FormItem>
                  <FieldLabel
                    label={item.label}
                    tips={item.tips}
                    restartRequired={item.restartRequired}
                  />
                  <FormControl>
                    <PluginCategoryPicker
                      options={item.options || []}
                      disabled={fieldReadOnly}
                      value={selectedValue}
                      onChange={(value) => {
                        if (fieldReadOnly) {
                          return;
                        }
                        form.setValue(item.name, value, {
                          shouldValidate: form.formState.isSubmitted,
                        });
                        onSetUpdated(item.name, value);
                      }}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              );
            }
            case ExFormItemCategory.RADIOS: {
              const rawValue =
                field.value !== undefined ? field.value : effectiveDefaultValue;
              const selectedOption =
                getOption(
                  rawValue as string | number | boolean | null | undefined,
                  item.options,
                ) || "";
              const radios = item.options?.map(
                (opt: ExFormOption, index: number) => {
                  const id = `${item.name}-${index}`;
                  const checked = selectedOption === opt.option;
                  return (
                    <Label
                      key={id}
                      htmlFor={id}
                      className={cn(
                        "inline-flex cursor-pointer items-center gap-2 rounded-md border px-3 py-1.5 text-[13px] font-normal transition-[color,background-color,border-color,transform] duration-150 ease-out active:scale-[0.98]",
                        checked
                          ? "border-primary/60 bg-primary/[0.06] font-medium text-foreground"
                          : "border-border bg-card text-muted-foreground hover:border-foreground/25 hover:text-foreground",
                        fieldReadOnly && "pointer-events-none opacity-60",
                      )}
                    >
                      <RadioGroupItem value={opt.option} id={id} />
                      <span>{opt.label}</span>
                    </Label>
                  );
                },
              );
              return (
                <FormItem>
                  <FieldLabel
                    label={item.label}
                    tips={item.tips}
                    restartRequired={item.restartRequired}
                  />
                  <FormControl>
                    <RadioGroup
                      disabled={fieldReadOnly}
                      value={selectedOption}
                      className="flex flex-wrap items-center gap-2 pt-1.5"
                      onValueChange={(option) => {
                        if (fieldReadOnly) {
                          return;
                        }
                        const value = getOptionValue(option, item.options);
                        form.setValue(item.name, value, {
                          shouldValidate: form.formState.isSubmitted,
                        });
                        onSetUpdated(item.name, value);
                      }}
                    >
                      {radios}
                    </RadioGroup>
                  </FormControl>
                  <FormMessage />
                </FormItem>
              );
            }
            case ExFormItemCategory.MULTI_SELECT: {
              const options = item.options?.map((opt) => ({
                value: opt.option,
                label: opt.label,
              }));

              return (
                <FormItem>
                  <FieldLabel
                    label={item.label}
                    tips={item.tips}
                    restartRequired={item.restartRequired}
                  />
                  <FormControl>
                    <MultiSelect
                      disabled={fieldReadOnly}
                      defaultValue={(effectiveDefaultValue || []) as string[]}
                      options={options || []}
                      onValueChange={(values) => {
                        if (fieldReadOnly) {
                          return;
                        }
                        form.setValue(item.name, values, {
                          shouldValidate: form.formState.isSubmitted,
                        });
                        onSetUpdated(item.name, values);
                      }}
                      placeholder={item.placeholder}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              );
            }
            case ExFormItemCategory.SELECT: {
              const rawValue =
                field.value !== undefined ? field.value : effectiveDefaultValue;
              const selectedOption =
                getOption(
                  rawValue as string | number | boolean | null | undefined,
                  item.options,
                ) || "";
              const options = item.options?.map((opt) => (
                <SelectItem
                  key={`${item.name}-${opt.value}`}
                  value={opt.option}
                >
                  {opt.label}
                </SelectItem>
              ));
              return (
                <FormItem>
                  <FieldLabel
                    label={item.label}
                    tips={item.tips}
                    restartRequired={item.restartRequired}
                  />
                  <Select
                    disabled={fieldReadOnly}
                    value={selectedOption}
                    onValueChange={(option) => {
                      if (fieldReadOnly) {
                        return;
                      }
                      const value = getOptionValue(option, item.options);
                      form.setValue(item.name, value, {
                        shouldValidate: form.formState.isSubmitted,
                      });
                      onSetUpdated(item.name, value);
                    }}
                  >
                    <FormControl>
                      <SelectTrigger className="w-full">
                        <SelectValue placeholder={item.placeholder} />
                      </SelectTrigger>
                    </FormControl>
                    <SelectContent>{options}</SelectContent>
                  </Select>
                  <FormMessage />
                </FormItem>
              );
            }
            case ExFormItemCategory.INPUT_SELECT: {
              const placeholders = item.placeholder.split(" : ");
              return (
                <FormItem>
                  <FieldLabel
                    label={item.label}
                    tips={item.tips}
                    restartRequired={item.restartRequired}
                  />
                  <FormControl>
                    <InputSelect
                      disabled={fieldReadOnly}
                      defaultValue={effectiveDefaultValue as string}
                      value={(field.value as string) ?? ""}
                      name={item.name}
                      selectPlaceholder={placeholders[0]}
                      inputPlaceholder={placeholders[1]}
                      onValueChange={(option) => {
                        if (fieldReadOnly) {
                          return;
                        }
                        form.setValue(item.name, option, {
                          shouldValidate: form.formState.isSubmitted,
                        });
                        onSetUpdated(item.name, option);
                      }}
                      options={item.options}
                    />
                  </FormControl>
                  {!fieldReadOnly && item.presets?.length ? (
                    <PresetChips
                      presets={item.presets}
                      currentValue={(field.value as string) ?? ""}
                      onPick={(val) => {
                        form.setValue(item.name, val, {
                          shouldValidate: true,
                        });
                        onSetUpdated(item.name, val);
                      }}
                    />
                  ) : null}
                  <FormMessage />
                </FormItem>
              );
            }
            case ExFormItemCategory.TEXTAREA: {
              return (
                <FormItem>
                  <FieldLabel
                    label={item.label}
                    tips={item.tips}
                    restartRequired={item.restartRequired}
                  />
                  <FormControl>
                    <Textarea
                      placeholder={item.placeholder}
                      rows={item.rows}
                      readOnly={fieldReadOnly}
                      disabled={fieldReadOnly}
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      defaultValue={(effectiveDefaultValue as string) || ""}
                      onChange={(e) => {
                        if (fieldReadOnly) {
                          return;
                        }
                        let value: string | null = e.target.value;
                        if (!item.notTrim) {
                          value = value.trim();
                        }
                        if (item.nullAsEmpty && !value) {
                          value = null;
                        }
                        form.setValue(item.name, value, {
                          shouldValidate: form.formState.isSubmitted,
                        });
                        onSetUpdated(item.name, value);
                      }}
                      onBlur={field.onBlur}
                      name={field.name}
                      ref={field.ref}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              );
            }
            case ExFormItemCategory.NUMBER: {
              return (
                <FormItem>
                  <FieldLabel
                    label={item.label}
                    tips={item.tips}
                    restartRequired={item.restartRequired}
                  />
                  <FormControl>
                    <Input
                      placeholder={item.placeholder}
                      readOnly={fieldReadOnly}
                      disabled={fieldReadOnly}
                      type="text"
                      inputMode={
                        item.step === "any" ||
                        (typeof item.step === "number" &&
                          !Number.isInteger(item.step))
                          ? "decimal"
                          : "numeric"
                      }
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      value={(field.value as string) ?? ""}
                      onChange={(e) => {
                        if (fieldReadOnly) {
                          return;
                        }
                        field.onChange(e);
                        const trimmed = e.target.value.trim();
                        if (!trimmed) {
                          onSetUpdated(item.name, null);
                        } else if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
                          onSetUpdated(item.name, Number(trimmed));
                        } else {
                          onSetUpdated(item.name, trimmed);
                        }
                      }}
                      onBlur={field.onBlur}
                      name={field.name}
                      ref={field.ref}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              );
            }
            case ExFormItemCategory.KV_LIST: {
              const placeholders = item.placeholder.split(" : ");
              return (
                <FormItem>
                  <FieldLabel
                    label={item.label}
                    tips={item.tips}
                    restartRequired={item.restartRequired}
                  />
                  <FormControl>
                    <KvInputs
                      key={resetNonce}
                      disabled={fieldReadOnly}
                      emitIncomplete={item.emitIncomplete}
                      optionalValue={item.optionalValue}
                      cols={item.cols}
                      separator={item.separator}
                      defaultValue={(effectiveDefaultValue || []) as string[]}
                      keyPlaceholder={placeholders[0]}
                      valuePlaceholder={placeholders[1]}
                      onIncompleteChange={
                        item.emitIncomplete
                          ? undefined
                          : (incomplete) =>
                              onSetKvIncomplete(item.name, incomplete)
                      }
                      onValueChange={(values) => {
                        if (fieldReadOnly) {
                          return;
                        }
                        onSetUpdated(item.name, values);
                        form.setValue(item.name, values, {
                          shouldValidate: form.formState.isSubmitted,
                        });
                      }}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              );
            }
            case ExFormItemCategory.TEXTS: {
              const currentList = (
                (field.value as string[] | undefined) ??
                (effectiveDefaultValue as string[] | undefined) ??
                []
              ).filter(Boolean);
              return (
                <FormItem>
                  <FieldLabel
                    label={item.label}
                    tips={item.tips}
                    restartRequired={item.restartRequired}
                  />
                  <FormControl>
                    <Inputs
                      key={`${resetNonce}-${presetNonce}`}
                      disabled={fieldReadOnly}
                      defaultValue={(effectiveDefaultValue || []) as string[]}
                      placeholder={item.placeholder}
                      credentialHelper={item.credentialHelper}
                      onValueChange={(values) => {
                        if (fieldReadOnly) {
                          return;
                        }
                        form.setValue(item.name, values, {
                          shouldValidate: form.formState.isSubmitted,
                        });
                        onSetUpdated(item.name, values);
                      }}
                    />
                  </FormControl>
                  {!fieldReadOnly && item.presets?.length ? (
                    <PresetChips
                      presets={item.presets}
                      currentValue={currentList}
                      onPick={(val) => {
                        const nextList = currentList.includes(val)
                          ? currentList.filter((entry) => entry !== val)
                          : [...currentList, val];
                        form.setValue(item.name, nextList, {
                          shouldValidate: form.formState.isSubmitted,
                        });
                        onSetUpdated(item.name, nextList);
                        onBumpPresetNonce(item.name);
                      }}
                    />
                  ) : null}
                  <FormMessage />
                </FormItem>
              );
            }
            case ExFormItemCategory.SORT_CHECKBOXS: {
              const options = item.options?.map((opt) => ({
                label: opt.label,
                value: opt.value as string,
                badge: opt.badge,
              }));
              return (
                <FormItem>
                  <FieldLabel
                    label={item.label}
                    tips={item.tips}
                    restartRequired={item.restartRequired}
                  />
                  <FormControl>
                    <SortCheckboxs
                      disabled={fieldReadOnly}
                      options={options || []}
                      defaultValue={(effectiveDefaultValue || []) as string[]}
                      onValueChange={(values) => {
                        if (fieldReadOnly) {
                          return;
                        }
                        form.setValue(item.name, values, {
                          shouldValidate: form.formState.isSubmitted,
                        });
                        onSetUpdated(item.name, values);
                      }}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              );
            }
            case ExFormItemCategory.LABEL: {
              const text =
                effectiveDefaultValue !== undefined &&
                effectiveDefaultValue !== null &&
                effectiveDefaultValue !== ""
                  ? String(effectiveDefaultValue)
                  : "—";
              return (
                <FormItem>
                  <FieldLabel
                    label={item.label}
                    tips={item.tips}
                    restartRequired={item.restartRequired}
                  />
                  <div className="machine flex min-h-9 min-w-0 items-center rounded-md border border-border bg-muted/40 px-3 py-1.5 text-[13px] break-all text-foreground">
                    {text}
                  </div>
                </FormItem>
              );
            }
            case ExFormItemCategory.COMBINED_AUTHS: {
              return (
                <FormItem>
                  <FieldLabel
                    label={item.label}
                    tips={item.tips}
                    restartRequired={item.restartRequired}
                  />
                  <FormControl>
                    <CombinedAuths
                      disabled={fieldReadOnly}
                      defaultValue={effectiveDefaultValue as []}
                      onValueChange={(value) => {
                        if (fieldReadOnly) {
                          return;
                        }
                        form.setValue(item.name, value, {
                          shouldValidate: form.formState.isSubmitted,
                        });
                        onSetUpdated(item.name, value);
                      }}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              );
            }
            default: {
              return (
                <FormItem>
                  <FieldLabel
                    label={item.label}
                    tips={item.tips}
                    restartRequired={item.restartRequired}
                  />
                  <FormControl>
                    <Input
                      type={item.category}
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      placeholder={item.placeholder}
                      readOnly={fieldReadOnly}
                      disabled={fieldReadOnly}
                      value={(field.value as string) ?? ""}
                      onChange={(e) => {
                        if (fieldReadOnly) {
                          return;
                        }
                        field.onChange(e);
                        let value = e.target.value || "";
                        if (!item.notTrim) {
                          value = value.trim();
                        }
                        onSetUpdated(item.name, value);
                      }}
                      onBlur={field.onBlur}
                      name={field.name}
                      ref={field.ref}
                    />
                  </FormControl>
                  {!fieldReadOnly && item.presets?.length ? (
                    <PresetChips
                      presets={item.presets}
                      currentValue={(field.value as string) ?? ""}
                      onPick={(val) => {
                        form.setValue(item.name, val, {
                          shouldValidate: true,
                        });
                        onSetUpdated(item.name, val);
                      }}
                    />
                  ) : null}
                  <FormMessage />
                </FormItem>
              );
            }
          }
        }}
      />
    </div>
  );
}
