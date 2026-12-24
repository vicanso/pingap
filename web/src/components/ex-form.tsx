import {
  LoaderCircle,
  UnfoldVertical,
  FoldVertical,
  CircleHelp,
  RotateCcw,
  GitCompare,
  AlertTriangle,
} from "lucide-react";
import { ConfigConflictDialog } from "@/components/config-conflict-dialog";
import { ConfigDiffDialog } from "@/components/config-diff-dialog";
import { HoldDeleteButton } from "@/components/hold-delete-button";
import type { EntityReference } from "@/helpers/config-relations";
import useConfigState, {
  type ConfigConflictDetail,
  type ConfigDiffResult,
  isConfigConflictError,
} from "@/states/config";
import { PluginCategoryPicker } from "@/components/plugin-category-picker";
import { Input } from "@/components/ui/input";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { toast } from "sonner";
import { cn } from "@/lib/utils";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Form,
  FormControl,
  FormItem,
  FormLabel,
  FormMessage,
  FormField,
} from "@/components/ui/form";
import { zodResolver } from "@hookform/resolvers/zod";
import { type FieldValues, type Resolver, useForm } from "react-hook-form";
import { z } from "zod";
import { MultiSelect } from "@/components/multi-select";
import { Button } from "@/components/ui/button";
import React from "react";
import { useTranslation } from "react-i18next";
import { formatError } from "@/helpers/util";
import { KvInputs } from "@/components/kv-inputs";
import { SortCheckboxs } from "@/components/sort-checkboxs";
import { ExFormOption, ExFormItemCategory } from "@/constants";
import { Inputs } from "@/components/inputs";
import { CombinedAuths } from "@/components/combined-auths";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { InputSelect } from "./input_select";
import { useIsMobile } from "@/hooks/use-mobile";
import useBasicState from "@/states/basic";
import useUiModeState, { resolveEffectiveUiMode } from "@/states/ui-mode";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { Link, useBlocker } from "react-router-dom";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";

function getOption(
  value: string | number | boolean | null | undefined,
  options?: ExFormOption[],
) {
  const found = options?.find((item) => {
    if (item.value == value) {
      return true;
    }
    return false;
  });
  if (!found) {
    return "";
  }
  return found.option;
}
function getOptionValue(option: string, options?: ExFormOption[]) {
  const found = options?.find((item) => {
    if (item.option == option) {
      return true;
    }
    return false;
  });
  if (!found) {
    return null;
  }
  return found.value;
}

export interface ExFormItem {
  name: string;
  label: string;
  placeholder: string;
  category: ExFormItemCategory;
  readOnly?: boolean;
  width?: number;
  options?: ExFormOption[];
  span: number;
  step?: string | number;
  rows?: number;
  cols?: number[];
  separator?: string;
  notTrim?: boolean;
  nullAsEmpty?: boolean;
  /** Optional group title; rendered as a full-width section header when it changes. */
  section?: string;
  /** Short help shown as a ? tooltip on the label. */
  tips?: string;
  /** One-click preset chips rendered below TEXT / INPUT_SELECT inputs. */
  presets?: { label: string; value: string }[];
  /** Show an inline user:password -> Base64 encoder helper on TEXTS inputs. */
  credentialHelper?: boolean;
  defaultValue: string[] | string | number | boolean | null | undefined;
}

function FieldLabel({ label, tips }: { label: string; tips?: string }) {
  const [pinnedOpen, setPinnedOpen] = React.useState(false);

  if (!tips) {
    return <FormLabel>{label}</FormLabel>;
  }
  // Keep the help control outside <FormLabel> so it is not folded into the
  // input's accessible name ("Threads Help"). Click/tap pins inline text so
  // mobile/touch users can read guidance while typing.
  return (
    <div>
      <div className="flex items-center gap-1.5">
        <FormLabel className="!mt-0">{label}</FormLabel>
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
              aria-label="Help"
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
      </div>
      {pinnedOpen && (
        <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
          {tips}
        </p>
      )}
    </div>
  );
}

function PresetChips({
  presets,
  currentValue,
  onPick,
}: {
  presets: { label: string; value: string }[];
  currentValue?: string;
  onPick: (value: string) => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-1.5 pt-1">
      {presets.map((preset) => {
        const active = currentValue === preset.value;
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

export interface ExFormHandle {
  applyValues: (values: Record<string, unknown>) => void;
}

export type FormContextValue = {
  onSave(data: Record<string, unknown>): Promise<void>;
  onValueChange(data: Record<string, unknown>): void;
  onRemove(): Promise<void>;
};

interface ExFormProps {
  category?: string;
  schema: z.ZodSchema<Record<string, unknown>>;
  items: ExFormItem[];
  defaultShow?: number;
  onlyModified?: boolean;
  allowSave?: boolean;
  cols?: number;
  deleteBlockers?: EntityReference[];
  sectionActions?: Record<string, React.ReactNode>;
  formRef?: React.RefObject<ExFormHandle | null>;
  onSave?: FormContextValue["onSave"];
  onValueChange?: FormContextValue["onValueChange"];
  onRemove?: FormContextValue["onRemove"];
}

export function ExForm({
  category = "",
  schema,
  items,
  defaultShow = 0,
  onlyModified,
  allowSave = false,
  deleteBlockers,
  sectionActions,
  formRef,
  onSave,
  onRemove,
  onValueChange,
  cols = 6,
}: ExFormProps) {
  const { t } = useTranslation();
  const isMobile = useIsMobile();
  // An account that may not change anything has no use for the buttons
  // that do.
  const basicInfo = useBasicState((state) => state.data);
  const restartProcess = useBasicState((state) => state.restart);
  const configData = useConfigState((state) => state.data);
  const explicitUiMode = useUiModeState((state) => state.explicitMode);
  const uiMode = resolveEffectiveUiMode(explicitUiMode, configData);
  const readOnly = basicInfo.read_only;
  // One column on phones so span-3/6 fields don't squeeze into unreadably
  // narrow halves of a still-six-column grid.
  const effectiveCols = isMobile ? 1 : cols;
  const maxCount = items.length;
  let showAllKey = "";
  if (category) {
    showAllKey = `${category}.showAll`;
  }
  const computeInitialShowCount = (mode: "simple" | "pro") => {
    if (mode === "pro") {
      return maxCount;
    }
    if (showAllKey && localStorage.getItem(showAllKey)) {
      return maxCount;
    }
    return defaultShow;
  };

  const [prevUiMode, setPrevUiMode] = React.useState(uiMode);
  const [showCount, setShowCount] = React.useState(() =>
    computeInitialShowCount(uiMode),
  );
  if (uiMode !== prevUiMode) {
    setPrevUiMode(uiMode);
    setShowCount(computeInitialShowCount(uiMode));
  }
  const [processing, setProcessing] = React.useState(false);
  const [previewing, setPreviewing] = React.useState(false);
  const [removeOpen, setRemoveOpen] = React.useState(false);
  const [diffOpen, setDiffOpen] = React.useState(false);
  const [diffResult, setDiffResult] = React.useState<ConfigDiffResult | null>(
    null,
  );
  const [conflictOpen, setConflictOpen] = React.useState(false);
  const [conflictBusy, setConflictBusy] = React.useState(false);
  const [conflictState, setConflictState] = React.useState<{
    detail: ConfigConflictDetail;
    action: "save" | "remove";
    localPayload?: Record<string, unknown>;
  } | null>(null);
  const captureDryRun = useConfigState((state) => state.captureDryRun);
  const reloadLatest = useConfigState((state) => state.reloadLatest);
  const runForceWrite = useConfigState((state) => state.runForceWrite);
  const runCreateOnly = useConfigState((state) => state.runCreateOnly);
  const isCreateForm = Boolean(category && category !== "basic" && !onRemove);
  const [updatedValues, setUpdatedValues] = React.useState(
    {} as Record<string, unknown>,
  );
  const updatedValuesRef = React.useRef<Record<string, unknown>>({});
  const [updatedCount, setUpdatedCount] = React.useState(0);
  const [resetNonce, setResetNonce] = React.useState(0);
  const defaultValues: Record<string, unknown> = {};
  const originalValues: Record<string, unknown> = {};
  items.forEach((item) => {
    let { defaultValue } = item;
    originalValues[item.name] = defaultValue;
    if (defaultValue == null) {
      switch (item.category) {
        case ExFormItemCategory.NUMBER:
        case ExFormItemCategory.TEXTAREA:
        case ExFormItemCategory.PASSWORD:
        case ExFormItemCategory.TEXT: {
          defaultValue = "";
          break;
        }
      }
    } else {
      switch (item.category) {
        case ExFormItemCategory.NUMBER: {
          defaultValue = defaultValue.toString();
          break;
        }
      }
    }
    defaultValues[item.name] = defaultValue;
  });
  const setUpdated = (key: string, value: unknown) => {
    if (readOnly) {
      return;
    }
    // Compute from a ref so rapid edits never race on a stale closure, while
    // keeping sibling state setters and `onValueChange` outside any state
    // updater (React 19 forbids cross-component updates during render).
    const nextValues = { ...updatedValuesRef.current };
    if (Object.is(originalValues[key], value)) {
      delete nextValues[key];
    } else {
      nextValues[key] = value;
    }
    updatedValuesRef.current = nextValues;
    setUpdatedValues(nextValues);
    setUpdatedCount(Object.keys(nextValues).length);
    onValueChange?.(nextValues);
  };
  const form = useForm<FieldValues>({
    resolver: zodResolver(schema as never) as unknown as Resolver<FieldValues>,
    defaultValues,
  });
  React.useImperativeHandle(formRef, () => ({
    applyValues(values: Record<string, unknown>) {
      if (readOnly) {
        return;
      }
      const nextValues = { ...updatedValuesRef.current };
      for (const [key, value] of Object.entries(values)) {
        form.setValue(key, value, {
          shouldValidate: form.formState.isSubmitted,
        });
        if (Object.is(originalValues[key], value)) {
          delete nextValues[key];
        } else {
          nextValues[key] = value;
        }
      }
      updatedValuesRef.current = nextValues;
      setUpdatedValues(nextValues);
      setUpdatedCount(Object.keys(nextValues).length);
      onValueChange?.(nextValues);
    },
  }));
  const dirty = !readOnly && updatedCount > 0;
  // Saving and removing navigate on their way out (to the saved entity, or back
  // to the list). Those redirects run before the dirty count is cleared, so the
  // guard has to know to stand down for them. A ref, because useBlocker reads it
  // at navigation time rather than at render time.
  const leavingOnPurpose = React.useRef(false);

  // Closing the tab or reloading: the browser shows its own confirmation.
  React.useEffect(() => {
    if (!dirty) {
      return;
    }
    const confirmClose = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", confirmClose);
    return () => window.removeEventListener("beforeunload", confirmClose);
  }, [dirty]);

  // Navigating inside the app: react-router hands us the decision.
  const blocker = useBlocker(
    ({ currentLocation, nextLocation }) =>
      dirty &&
      !leavingOnPurpose.current &&
      currentLocation.pathname + currentLocation.search !==
        nextLocation.pathname + nextLocation.search,
  );

  const buildPayload = () => {
    if (!onlyModified) {
      return Object.assign({}, originalValues, updatedValues);
    }
    return Object.assign({}, updatedValues);
  };

  const invokeSave = async (payload: Record<string, unknown>) => {
    if (!onSave) {
      return;
    }
    if (isCreateForm) {
      await runCreateOnly(() => onSave(payload), category);
    } else {
      await onSave(payload);
    }
  };

  // 2. Define a submit handler.
  async function onSubmit(
    knownDiff?: ConfigDiffResult | null,
  ): Promise<boolean> {
    if (!onSave || processing) {
      return false;
    }
    const data = buildPayload();
    setProcessing(true);
    leavingOnPurpose.current = true;
    try {
      const preview =
        knownDiff !== undefined
          ? knownDiff
          : category
            ? await captureDryRun(() => invokeSave(data))
            : null;
      await invokeSave(data);
      updatedValuesRef.current = {};
      setUpdatedValues({});
      setUpdatedCount(0);
      if (
        preview &&
        (preview.restart_required ||
          (preview.left_for_restart?.length ?? 0) > 0)
      ) {
        const itemsList = (preview.left_for_restart || [])
          .slice(0, 2)
          .join(", ");
        toast.warning(t("saveRestartRequiredTitle"), {
          description: itemsList
            ? t("saveRestartRequiredDescription", { items: itemsList })
            : t("diffDialog.restartRequiredDesc"),
          action: !basicInfo.restart_unsupported
            ? {
                label: t("restart"),
                onClick: () => {
                  const toastId = toast.loading(t("restartPending"));
                  restartProcess()
                    .then(() =>
                      toast.success(t("restartSuccess"), { id: toastId }),
                    )
                    .catch((err) =>
                      toast.error(t("restartFail"), {
                        id: toastId,
                        description: formatError(err),
                      }),
                    );
                },
              }
            : undefined,
        });
      } else {
        toast.success(t("saveSuccessTitle"), {
          description: preview
            ? t("diffDialog.hotReloadOk")
            : t("saveSuccessDescription"),
        });
      }
      return true;
    } catch (err) {
      if (isConfigConflictError(err)) {
        setDiffOpen(false);
        setConflictState({
          detail: err.data,
          action: "save",
          localPayload: data,
        });
        setConflictOpen(true);
        return false;
      }
      toast.error(t("saveConfigFail"), {
        description: formatError(err),
      });
      return false;
    } finally {
      leavingOnPurpose.current = false;
      setProcessing(false);
    }
  }

  function onInvalid(errors: Record<string, unknown>) {
    const errorKeys = Object.keys(errors);
    if (
      defaultShow > 0 &&
      showCount < maxCount &&
      errorKeys.some((key) => {
        const idx = items.findIndex((item) => item.name === key);
        return idx >= showCount;
      })
    ) {
      setShowCount(maxCount);
    }
    toast.error(t("validation.checkFields"));
  }

  const shortcutSubmitRef = React.useRef<() => void>(() => {});
  React.useEffect(() => {
    shortcutSubmitRef.current = () => {
      if (
        !onSave ||
        readOnly ||
        (updatedCount === 0 && !allowSave) ||
        processing ||
        previewing ||
        diffOpen ||
        conflictOpen
      ) {
        return;
      }
      void form.handleSubmit(() => onSubmit(), onInvalid)();
    };
  });

  React.useEffect(() => {
    if (!onSave || readOnly) {
      return;
    }
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        shortcutSubmitRef.current();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [onSave, readOnly]);

  async function handlePreviewDiff() {
    if (!onSave || processing || previewing) {
      return;
    }
    const valid = await form.trigger();
    if (!valid) {
      onInvalid(form.formState.errors);
      return;
    }
    const data = buildPayload();
    setPreviewing(true);
    try {
      const result = await captureDryRun(() => invokeSave(data));
      if (result) {
        setDiffResult(result);
        setDiffOpen(true);
      } else {
        await onSubmit(null);
      }
    } catch (err) {
      if (isConfigConflictError(err)) {
        setConflictState({
          detail: err.data,
          action: "save",
          localPayload: data,
        });
        setConflictOpen(true);
        return;
      }
      toast.error(t("diffDialog.previewFail"), {
        description: formatError(err),
      });
    } finally {
      setPreviewing(false);
    }
  }

  async function handleRemove() {
    if (!onRemove || processing) {
      return;
    }
    setProcessing(true);
    leavingOnPurpose.current = true;
    try {
      await onRemove();
      toast.success(t("removeSuccessTitle"), {
        description: t("removeSuccessDescription"),
      });
    } catch (err) {
      if (isConfigConflictError(err)) {
        setConflictState({
          detail: err.data,
          action: "remove",
        });
        setConflictOpen(true);
        return;
      }
      toast.error(t("removeFailTitle"), {
        description: formatError(err),
      });
    } finally {
      leavingOnPurpose.current = false;
      setProcessing(false);
    }
  }

  async function handleReloadConflict() {
    if (conflictBusy) {
      return;
    }
    setConflictBusy(true);
    leavingOnPurpose.current = true;
    try {
      updatedValuesRef.current = {};
      setUpdatedValues({});
      setUpdatedCount(0);
      await reloadLatest();
      setConflictOpen(false);
      setConflictState(null);
      toast.success(t("conflictDialog.reloadedToast"));
    } catch (err) {
      toast.error(t("fetchFail"), {
        description: formatError(err),
      });
    } finally {
      leavingOnPurpose.current = false;
      setConflictBusy(false);
    }
  }

  async function handleForceConflict() {
    if (!conflictState || conflictBusy) {
      return;
    }
    setConflictBusy(true);
    leavingOnPurpose.current = true;
    try {
      await runForceWrite(async () => {
        if (conflictState.action === "save" && onSave) {
          await onSave(conflictState.localPayload || {});
          updatedValuesRef.current = {};
          setUpdatedValues({});
          setUpdatedCount(0);
          toast.success(t("saveSuccessTitle"), {
            description: t("saveSuccessDescription"),
          });
        } else if (conflictState.action === "remove" && onRemove) {
          await onRemove();
          toast.success(t("removeSuccessTitle"), {
            description: t("removeSuccessDescription"),
          });
        }
      });
      setConflictOpen(false);
      setConflictState(null);
    } catch (err) {
      toast.error(
        conflictState.action === "remove"
          ? t("removeFailTitle")
          : t("saveConfigFail"),
        {
          description: formatError(err),
        },
      );
    } finally {
      leavingOnPurpose.current = false;
      setConflictBusy(false);
    }
  }

  const sectionGroups: {
    title?: string;
    fields: React.JSX.Element[];
  }[] = [];
  let currentSectionTitle: string | undefined;

  items.map((item, index) => {
    if (defaultShow > 0) {
      if (index > showCount - 1) {
        return;
      }
    }

    let group = sectionGroups[sectionGroups.length - 1];
    if (!group || (item.section && item.section !== currentSectionTitle)) {
      if (item.section) {
        currentSectionTitle = item.section;
      }
      group = {
        title: item.section || currentSectionTitle,
        fields: [],
      };
      sectionGroups.push(group);
    }

    let fieldClass = "";
    if (item.span) {
      fieldClass = `col-span-${isMobile ? 1 : item.span}`;
    }
    const field = (
      <div key={item.name} className={fieldClass}>
        <FormField
          name={item.name}
          control={form.control}
          render={({ field }) => {
            switch (item.category) {
              case ExFormItemCategory.PLUGIN_CATEGORY: {
                const selectedValue =
                  (field.value as string | undefined) ??
                  (item.defaultValue as string) ??
                  "";
                return (
                  <FormItem>
                    <FieldLabel label={item.label} tips={item.tips} />
                    <FormControl>
                      <PluginCategoryPicker
                        options={item.options || []}
                        disabled={item.readOnly || false}
                        value={selectedValue}
                        onChange={(value) => {
                          form.setValue(item.name, value);
                          setUpdated(item.name, value);
                        }}
                      />
                    </FormControl>
                  </FormItem>
                );
              }
              case ExFormItemCategory.RADIOS: {
                const rawValue =
                  field.value !== undefined ? field.value : item.defaultValue;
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
                          item.readOnly && "pointer-events-none opacity-60",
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
                    <FieldLabel label={item.label} tips={item.tips} />
                    <FormControl>
                      <RadioGroup
                        disabled={item.readOnly || false}
                        value={selectedOption}
                        className="flex flex-wrap items-center gap-2 pt-1.5"
                        onValueChange={(option) => {
                          const value = getOptionValue(option, item.options);
                          form.setValue(item.name, value);
                          setUpdated(item.name, value);
                        }}
                      >
                        {radios}
                      </RadioGroup>
                    </FormControl>
                  </FormItem>
                );
              }
              case ExFormItemCategory.MULTI_SELECT: {
                const options = item.options?.map((opt) => {
                  return {
                    value: opt.option,
                    label: opt.label,
                  };
                });

                return (
                  <FormItem>
                    <FieldLabel label={item.label} tips={item.tips} />
                    <FormControl>
                      <MultiSelect
                        defaultValue={(item.defaultValue || []) as string[]}
                        options={options || []}
                        onValueChange={(values) => {
                          form.setValue(item.name, values, {
                            shouldValidate: form.formState.isSubmitted,
                          });
                          setUpdated(item.name, values);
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
                  field.value !== undefined ? field.value : item.defaultValue;
                const selectedOption =
                  getOption(
                    rawValue as string | number | boolean | null | undefined,
                    item.options,
                  ) || "";
                const options = item.options?.map((opt) => {
                  return (
                    <SelectItem
                      key={`${item.name}-${opt.value}`}
                      value={opt.option}
                    >
                      {opt.label}
                    </SelectItem>
                  );
                });
                return (
                  <FormItem>
                    <FieldLabel label={item.label} tips={item.tips} />
                    <FormControl>
                      <Select
                        disabled={item.readOnly || false}
                        value={selectedOption}
                        onValueChange={(option) => {
                          const value = getOptionValue(option, item.options);
                          form.setValue(item.name, value);
                          setUpdated(item.name, value);
                        }}
                      >
                        <SelectTrigger className="w-full">
                          <SelectValue placeholder={item.placeholder} />
                        </SelectTrigger>
                        <SelectContent>{options}</SelectContent>
                      </Select>
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                );
              }
              case ExFormItemCategory.INPUT_SELECT: {
                const placeholders = item.placeholder.split(" : ");
                return (
                  <FormItem>
                    <FieldLabel label={item.label} tips={item.tips} />
                    <FormControl>
                      <InputSelect
                        defaultValue={item.defaultValue as string}
                        value={(field.value as string) ?? ""}
                        name={item.name}
                        selectPlaceholder={placeholders[0]}
                        inputPlaceholder={placeholders[1]}
                        onValueChange={(option) => {
                          form.setValue(item.name, option, {
                            shouldValidate: form.formState.isSubmitted,
                          });
                          setUpdated(item.name, option);
                        }}
                        options={item.options}
                      />
                    </FormControl>
                    {!readOnly && !item.readOnly && item.presets?.length ? (
                      <PresetChips
                        presets={item.presets}
                        currentValue={(field.value as string) ?? ""}
                        onPick={(val) => {
                          form.setValue(item.name, val, {
                            shouldValidate: true,
                          });
                          setUpdated(item.name, val);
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
                    <FieldLabel label={item.label} tips={item.tips} />
                    <FormControl>
                      <Textarea
                        placeholder={item.placeholder}
                        rows={item.rows}
                        readOnly={item.readOnly}
                        defaultValue={(item.defaultValue as string) || ""}
                        onChange={(e) => {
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
                          setUpdated(item.name, value);
                        }}
                      />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                );
              }
              case ExFormItemCategory.NUMBER: {
                return (
                  <FormItem>
                    <FieldLabel label={item.label} tips={item.tips} />
                    <FormControl>
                      <Input
                        placeholder={item.placeholder}
                        readOnly={item.readOnly}
                        type="number"
                        step={item.step}
                        value={field.value as string}
                        onChange={(e) => {
                          field.onChange(e);
                          const value = e.target.value || "";
                          if (!value) {
                            setUpdated(item.name, null);
                          } else {
                            setUpdated(item.name, Number(value));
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
                    <FieldLabel label={item.label} tips={item.tips} />
                    <FormControl>
                      <KvInputs
                        cols={item.cols}
                        separator={item.separator}
                        defaultValue={(item.defaultValue || []) as string[]}
                        keyPlaceholder={placeholders[0]}
                        valuePlaceholder={placeholders[1]}
                        onValueChange={(values) => {
                          setUpdated(item.name, values);
                          form.setValue(item.name, values);
                        }}
                      />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                );
              }
              case ExFormItemCategory.TEXTS: {
                return (
                  <FormItem>
                    <FieldLabel label={item.label} tips={item.tips} />
                    <FormControl>
                      <Inputs
                        defaultValue={(item.defaultValue || []) as string[]}
                        placeholder={item.placeholder}
                        credentialHelper={item.credentialHelper}
                        onValueChange={(values) => {
                          form.setValue(item.name, values, {
                            shouldValidate: form.formState.isSubmitted,
                          });
                          setUpdated(item.name, values);
                        }}
                      />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                );
              }
              case ExFormItemCategory.SORT_CHECKBOXS: {
                const options = item.options?.map((item) => {
                  return {
                    label: item.label,
                    value: item.value as string,
                    badge: item.badge,
                  };
                });
                return (
                  <FormItem>
                    <FieldLabel label={item.label} tips={item.tips} />
                    <FormControl>
                      <SortCheckboxs
                        options={options || []}
                        defaultValue={(item.defaultValue || []) as string[]}
                        onValueChange={(values) => {
                          form.setValue(item.name, values, {
                            shouldValidate: form.formState.isSubmitted,
                          });
                          setUpdated(item.name, values);
                        }}
                      />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                );
              }
              case ExFormItemCategory.LABEL: {
                const text =
                  item.defaultValue !== undefined &&
                  item.defaultValue !== null &&
                  item.defaultValue !== ""
                    ? String(item.defaultValue)
                    : "—";
                return (
                  <FormItem>
                    <FieldLabel label={item.label} tips={item.tips} />
                    <div className="machine flex min-h-9 min-w-0 items-center rounded-md border border-border bg-muted/40 px-3 py-1.5 text-[13px] break-all text-foreground">
                      {text}
                    </div>
                  </FormItem>
                );
              }
              case ExFormItemCategory.COMBINED_AUTHS: {
                return (
                  <FormItem>
                    <FieldLabel label={item.label} tips={item.tips} />
                    <FormControl>
                      <CombinedAuths
                        defaultValue={item.defaultValue as []}
                        onValueChange={(value) => {
                          form.setValue(item.name, value, {
                            shouldValidate: form.formState.isSubmitted,
                          });
                          setUpdated(item.name, value);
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
                    <FieldLabel label={item.label} tips={item.tips} />
                    <FormControl>
                      <Input
                        type={item.category}
                        placeholder={item.placeholder}
                        readOnly={item.readOnly}
                        value={field.value as string}
                        onChange={(e) => {
                          field.onChange(e);
                          let value = e.target.value || "";
                          if (!item.notTrim) {
                            value = value.trim();
                          }
                          setUpdated(item.name, value);
                        }}
                        onBlur={field.onBlur}
                        name={field.name}
                        ref={field.ref}
                      />
                    </FormControl>
                    {!readOnly && !item.readOnly && item.presets?.length ? (
                      <PresetChips
                        presets={item.presets}
                        currentValue={(field.value as string) ?? ""}
                        onPick={(val) => {
                          form.setValue(item.name, val, {
                            shouldValidate: true,
                          });
                          setUpdated(item.name, val);
                        }}
                      />
                    ) : null}
                    <FormMessage />
                  </FormItem>
                );
              }
            }
          }}
        ></FormField>
      </div>
    );

    sectionGroups[sectionGroups.length - 1]?.fields.push(field);
  });

  let showButton: React.JSX.Element | null = null;
  if (defaultShow > 0 && defaultShow < maxCount) {
    const expanded = showCount > defaultShow;
    const hiddenCount = Math.max(0, maxCount - showCount);
    const tips = expanded
      ? t("lessSettings")
      : t("showAdvancedSettings", { count: hiddenCount });
    showButton = (
      <Button
        type="button"
        variant="ghost"
        size="sm"
        className="cursor-pointer text-xs text-muted-foreground hover:text-foreground sm:text-sm"
        title={tips}
        onClick={(e) => {
          if (expanded) {
            localStorage.removeItem(showAllKey);
            setShowCount(defaultShow);
          } else {
            setShowCount(maxCount);
            localStorage.setItem(showAllKey, "all");
          }
          e.preventDefault();
        }}
      >
        {expanded ? (
          <FoldVertical className="h-4 w-4" />
        ) : (
          <UnfoldVertical className="h-4 w-4" />
        )}
        <span className="ml-1.5">{tips}</span>
      </Button>
    );
  }

  return (
    <Form {...form}>
      {/* 因为col-span是动态生成，因此先引入，否则tailwind并未编译该类 */}
      <span className="col-span-1 col-span-2 col-span-3 col-span-4 col-span-5 col-span-6 col-span-full" />
      <form
        // Built inside the handler, not during render: onSubmit now touches a
        // ref, and calling handleSubmit() while rendering would read it there.
        onSubmit={(e) => form.handleSubmit(() => onSubmit(), onInvalid)(e)}
        className="relative space-y-0"
      >
        <div key={resetNonce} className="space-y-4">
          {/*
            The template is inline, not `grid-cols-${cols}`: that class is built
            at runtime so tailwind never emits a rule for it, leaving the grid
            with no explicit columns. Spans then created implicit columns of
            uneven width, and `col-span-full` (grid-column: 1/-1) resolved
            against the empty explicit grid, so section headers spanned one
            column instead of the row.
          */}
          {sectionGroups.map((group, groupIdx) => (
            <section
              key={group.title || `section-${groupIdx}`}
              className="overflow-hidden rounded-lg border border-border bg-card"
            >
              {group.title && (
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-subtle px-5 py-3">
                  <h3 className="region-label">{group.title}</h3>
                  {sectionActions?.[group.title]}
                </div>
              )}
              <div
                className="grid gap-x-8 gap-y-5 p-5 sm:p-6"
                style={{
                  gridTemplateColumns: `repeat(${effectiveCols}, minmax(0, 1fr))`,
                }}
              >
                {group.fields}
              </div>
            </section>
          ))}
        </div>

        {(onSave || onRemove || showButton) && (
          <div
            className={cn(
              "sticky bottom-2 z-10 mt-4 flex flex-wrap items-center gap-2 rounded-lg border border-border bg-card/90 px-3 py-2.5 backdrop-blur-md sm:gap-3 sm:px-4 sm:py-3",
              // Keep the bar clear of the home indicator on notched phones.
              "pb-[max(0.625rem,env(safe-area-inset-bottom))] sm:pb-[max(0.75rem,env(safe-area-inset-bottom))]",
              dirty && "border-primary/45 shadow-sm ring-1 ring-primary/20",
            )}
          >
            {dirty && (
              <div className="machine hidden items-center rounded-full border border-primary/30 bg-primary/12 px-2.5 py-0.5 text-[11.5px] font-medium text-primary sm:inline-flex">
                {updatedCount} {t("modified") || "modified"}
              </div>
            )}
            {readOnly && (onSave || onRemove) && (
              <span className="text-sm text-muted-foreground">
                {t("readOnlyTips")}
              </span>
            )}
            {onSave && !readOnly && updatedCount > 0 && (
              <Button
                type="button"
                variant="outline"
                className="h-8 cursor-pointer px-2.5 text-xs has-[>svg]:px-2.5 sm:h-9 sm:px-4 sm:text-sm sm:has-[>svg]:px-3"
                disabled={processing || previewing}
                onClick={() => {
                  form.reset(defaultValues);
                  updatedValuesRef.current = {};
                  setUpdatedValues({});
                  setUpdatedCount(0);
                  setResetNonce((prev) => prev + 1);
                  onValueChange?.({});
                }}
              >
                <RotateCcw className="mr-1 size-3 sm:mr-1.5 sm:size-3.5" />
                {t("formControls.reset")}
              </Button>
            )}
            {onSave && !readOnly && updatedCount > 0 && category && (
              <Button
                type="button"
                variant="outline"
                className="h-8 cursor-pointer px-2.5 text-xs has-[>svg]:px-2.5 sm:h-9 sm:px-4 sm:text-sm sm:has-[>svg]:px-3"
                disabled={processing || previewing}
                onClick={() => {
                  void handlePreviewDiff();
                }}
              >
                {previewing ? (
                  <LoaderCircle className="mr-1 size-3 animate-spin sm:mr-1.5 sm:size-3.5" />
                ) : (
                  <GitCompare className="mr-1 size-3 sm:mr-1.5 sm:size-3.5" />
                )}
                {t("diffDialog.previewButton")}
              </Button>
            )}
            {onSave && !readOnly && (
              <Button
                className="h-8 cursor-pointer px-2.5 text-xs has-[>svg]:px-2.5 sm:h-9 sm:min-w-[120px] sm:px-4 sm:text-sm sm:has-[>svg]:px-3"
                type="submit"
                disabled={
                  (updatedCount === 0 && !allowSave) || processing || previewing
                }
              >
                {processing && (
                  <LoaderCircle className="mr-1.5 inline h-3.5 w-3.5 animate-spin sm:mr-2 sm:h-4 sm:w-4" />
                )}
                {t("save")}
                {updatedCount > 0 && (
                  <span className="ml-1.5 rounded bg-primary-foreground/20 px-1.5 text-xs">
                    {updatedCount}
                  </span>
                )}
                {(updatedCount > 0 || allowSave) &&
                  !processing &&
                  !previewing && (
                    <kbd className="machine ml-1.5 hidden rounded bg-primary-foreground/15 px-1 py-0.5 text-[10px] font-normal sm:inline">
                      ⌘S
                    </kbd>
                  )}
              </Button>
            )}
            {onRemove && !readOnly && (
              <Popover open={removeOpen} onOpenChange={setRemoveOpen}>
                <PopoverTrigger asChild>
                  <Button
                    variant="outline"
                    type="button"
                    className="h-8 cursor-pointer px-2.5 text-xs text-destructive hover:bg-destructive/10 hover:text-destructive has-[>svg]:px-2.5 sm:h-9 sm:min-w-[100px] sm:px-4 sm:text-sm sm:has-[>svg]:px-3"
                  >
                    {processing && (
                      <LoaderCircle className="mr-1.5 inline h-3.5 w-3.5 animate-spin sm:mr-2 sm:h-4 sm:w-4" />
                    )}
                    {t("remove")}
                  </Button>
                </PopoverTrigger>
                <PopoverContent className="w-72" align="start">
                  {deleteBlockers && deleteBlockers.length > 0 ? (
                    <div className="grid gap-2.5">
                      <div className="flex items-start gap-2">
                        <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
                        <div className="space-y-1">
                          <h4 className="text-sm font-medium leading-none">
                            {t("removeBlockedTitle")}
                          </h4>
                          <p className="text-xs leading-relaxed text-muted-foreground">
                            {t("removeBlockedTips")}
                          </p>
                        </div>
                      </div>
                      <div className="max-h-40 space-y-1 overflow-y-auto overscroll-contain rounded-md border border-border bg-surface-subtle p-1.5">
                        {deleteBlockers.map((ref) => (
                          <Link
                            key={`${ref.category}:${ref.name}`}
                            to={ref.to}
                            onClick={() => setRemoveOpen(false)}
                            className="flex items-center justify-between gap-2 rounded px-2 py-1 text-xs transition-colors hover:bg-accent"
                          >
                            <span className="machine min-w-0 truncate font-medium text-foreground">
                              {ref.name}
                            </span>
                            <span className="shrink-0 rounded border border-border bg-card px-1.5 py-0.5 text-[10px] text-muted-foreground">
                              {ref.category}
                            </span>
                          </Link>
                        ))}
                      </div>
                    </div>
                  ) : (
                    <div className="grid gap-3">
                      <div className="space-y-1">
                        <h4 className="text-sm font-medium leading-none">
                          {t("removeConfirm")}
                        </h4>
                        <p className="text-xs leading-relaxed text-muted-foreground">
                          {t("holdToRemoveTips")}
                        </p>
                      </div>
                      <HoldDeleteButton
                        label={t("holdToRemove")}
                        holdingLabel={t("holdingToRemove")}
                        loading={processing}
                        onConfirm={async () => {
                          await handleRemove();
                          setRemoveOpen(false);
                        }}
                      />
                    </div>
                  )}
                </PopoverContent>
              </Popover>
            )}
            {showButton && <div className="ml-auto">{showButton}</div>}
          </div>
        )}
      </form>

      <AlertDialog
        open={blocker.state === "blocked"}
        onOpenChange={(open) => {
          if (!open) {
            blocker.reset?.();
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("unsavedTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("unsavedDescription")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel
              className="cursor-pointer"
              onClick={() => blocker.reset?.()}
            >
              {t("cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="cursor-pointer"
              onClick={() => blocker.proceed?.()}
            >
              {t("leave")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <ConfigDiffDialog
        open={diffOpen}
        onOpenChange={setDiffOpen}
        result={diffResult}
        confirmLabel={t("diffDialog.confirmSave")}
        applying={processing}
        onConfirm={async () => {
          const ok = await onSubmit(diffResult);
          if (ok) {
            setDiffOpen(false);
          }
        }}
      />

      <ConfigConflictDialog
        open={conflictOpen}
        onOpenChange={(open) => {
          if (!conflictBusy) {
            setConflictOpen(open);
          }
        }}
        conflict={conflictState?.detail || null}
        action={conflictState?.action || "save"}
        pendingPayload={conflictState?.localPayload}
        busy={conflictBusy}
        onReload={handleReloadConflict}
        onForce={handleForceConflict}
      />
    </Form>
  );
}
