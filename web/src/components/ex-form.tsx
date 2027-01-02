import {
  AlertTriangle,
  FoldVertical,
  GitCompare,
  LoaderCircle,
  RotateCcw,
  UnfoldVertical,
} from "lucide-react";
import React from "react";
import { type FieldValues, type Resolver, useForm } from "react-hook-form";
import { useTranslation } from "react-i18next";
import { Link, useBlocker } from "react-router-dom";
import { toast } from "sonner";
import { z } from "zod";
import { useShallow } from "zustand/react/shallow";
import { zodResolver } from "@hookform/resolvers/zod";
import { ConfigConflictDialog } from "@/components/config-conflict-dialog";
import { ConfigDiffDialog } from "@/components/config-diff-dialog";
import { ExFormFieldControl } from "@/components/ex-form-field";
import { HoldDeleteButton } from "@/components/hold-delete-button";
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
import { Button } from "@/components/ui/button";
import { Form } from "@/components/ui/form";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { ExFormItemCategory, type ExFormOption } from "@/constants";
import type { EntityReference } from "@/helpers/config-relations";
import {
  findMatchingFieldFromErrorMessage,
  isFieldEqual,
  toFormFieldValue,
} from "@/helpers/ex-form-utils";
import HTTPError from "@/helpers/http-error";
import { formatError } from "@/helpers/util";
import { useIsMobile } from "@/hooks/use-mobile";
import { cn } from "@/lib/utils";
import useBasicState from "@/states/basic";
import useConfigState, {
  isConfigConflictError,
  type ConfigConflictDetail,
  type ConfigDiffResult,
} from "@/states/config";
import useUiModeState, { resolveEffectiveUiMode } from "@/states/ui-mode";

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
  /** Show a subtle badge indicating changes to this field require a restart. */
  restartRequired?: boolean;
  /** Forward half-filled KV_LIST rows instead of omitting them so Zod can validate. */
  emitIncomplete?: boolean;
  /** Allow KV_LIST rows with a non-empty key and empty value to be treated as complete. */
  optionalValue?: boolean;
  defaultValue: string[] | string | number | boolean | null | undefined;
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
  const [basicInfo, restartProcess, fetchBasicInfo] = useBasicState(
    useShallow((state) => [state.data, state.restart, state.fetch]),
  );
  const configData = useConfigState((state) => state.data);
  const explicitUiMode = useUiModeState((state) => state.explicitMode);
  const uiMode = resolveEffectiveUiMode(explicitUiMode, configData);
  const readOnly = basicInfo.read_only;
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
  const [prevDefaultShow, setPrevDefaultShow] = React.useState(defaultShow);
  const [showCount, setShowCount] = React.useState(() =>
    computeInitialShowCount(uiMode),
  );
  if (uiMode !== prevUiMode) {
    setPrevUiMode(uiMode);
    if (prevUiMode === "pro" && uiMode === "simple" && showAllKey) {
      localStorage.removeItem(showAllKey);
    }
    setShowCount(computeInitialShowCount(uiMode));
  } else if (defaultShow !== prevDefaultShow) {
    setPrevDefaultShow(defaultShow);
    if (defaultShow > showCount) {
      setShowCount(defaultShow);
    }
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
  const recordDiffResult = useConfigState((state) => state.recordDiffResult);
  const clearPendingRestart = useConfigState(
    (state) => state.clearPendingRestart,
  );
  const reloadLatest = useConfigState((state) => state.reloadLatest);
  const runForceWrite = useConfigState((state) => state.runForceWrite);
  const runCreateOnly = useConfigState((state) => state.runCreateOnly);
  const isCreateForm = Boolean(category && category !== "basic" && !onRemove);
  const [updatedValues, setUpdatedValues] = React.useState(
    {} as Record<string, unknown>,
  );
  const [incompleteKvFields, setIncompleteKvFields] = React.useState<
    Record<string, boolean>
  >({});
  const setKvIncomplete = React.useCallback(
    (name: string, incomplete: boolean) => {
      setIncompleteKvFields((prev) => {
        const had = Boolean(prev[name]);
        if (had === incomplete) {
          return prev;
        }
        const next = { ...prev };
        if (incomplete) {
          next[name] = true;
        } else {
          delete next[name];
        }
        return next;
      });
    },
    [],
  );
  const hasIncompleteKv = Object.keys(incompleteKvFields).length > 0;
  const updatedValuesRef = React.useRef<Record<string, unknown>>({});
  const formElRef = React.useRef<HTMLFormElement>(null);
  const [widthTier, setWidthTier] = React.useState<
    "narrow" | "compact" | "wide" | null
  >(null);
  React.useEffect(() => {
    const el = formElRef.current;
    if (!el || typeof ResizeObserver === "undefined") {
      return;
    }
    const observer = new ResizeObserver((entries) => {
      const width = entries[0]?.contentRect.width;
      if (typeof width !== "number" || width <= 0) {
        return;
      }
      const nextTier: "narrow" | "compact" | "wide" =
        width < 640 ? "narrow" : width < 860 ? "compact" : "wide";
      setWidthTier((prev) => (prev === nextTier ? prev : nextTier));
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  const resolvedTier: "narrow" | "compact" | "wide" =
    widthTier ?? (isMobile ? "narrow" : "wide");
  const effectiveCols = resolvedTier === "narrow" ? 1 : cols;
  const gridGapXClass =
    resolvedTier === "compact" ? "gap-x-4" : "gap-x-6 lg:gap-x-8";
  const [updatedCount, setUpdatedCount] = React.useState(0);
  const [resetNonce, setResetNonce] = React.useState(0);
  const [overrideDefaults, setOverrideDefaults] = React.useState<
    Record<string, unknown>
  >({});
  const [presetAppliedValues, setPresetAppliedValues] = React.useState<
    Record<string, number>
  >({});
  const defaultValues: Record<string, unknown> = {};
  const originalValues: Record<string, unknown> = {};
  items.forEach((item) => {
    const { defaultValue } = item;
    originalValues[item.name] = defaultValue;
    defaultValues[item.name] = toFormFieldValue(item.category, defaultValue);
  });
  const clearUpdatedValues = () => {
    updatedValuesRef.current = {};
    setUpdatedValues({});
    setUpdatedCount(0);
    setIncompleteKvFields({});
    onValueChange?.({});
  };

  const setUpdated = (key: string, value: unknown) => {
    if (readOnly) {
      return;
    }
    const nextValues = { ...updatedValuesRef.current };
    if (isFieldEqual(originalValues[key], value)) {
      delete nextValues[key];
      setOverrideDefaults((prev) => {
        if (!Object.prototype.hasOwnProperty.call(prev, key)) {
          return prev;
        }
        const copy = { ...prev };
        delete copy[key];
        return copy;
      });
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
      const appliedKeys = Object.keys(values);
      if (
        defaultShow > 0 &&
        showCount < maxCount &&
        appliedKeys.some((key) => {
          const idx = items.findIndex((item) => item.name === key);
          return idx >= showCount;
        })
      ) {
        setShowCount(maxCount);
      }
      const nextValues = { ...updatedValuesRef.current };
      for (const [key, value] of Object.entries(values)) {
        const item = items.find((i) => i.name === key);
        form.setValue(key, toFormFieldValue(item?.category, value), {
          shouldValidate: form.formState.isSubmitted,
        });
        if (isFieldEqual(originalValues[key], value)) {
          delete nextValues[key];
        } else {
          nextValues[key] = value;
        }
      }
      updatedValuesRef.current = nextValues;
      setUpdatedValues(nextValues);
      setUpdatedCount(Object.keys(nextValues).length);
      setIncompleteKvFields({});
      setOverrideDefaults({ ...nextValues });
      setPresetAppliedValues({});
      setResetNonce((prev) => prev + 1);
      onValueChange?.(nextValues);
    },
  }));
  const dirty = !readOnly && updatedCount > 0;
  const stickyFooter = !readOnly && (dirty || hasIncompleteKv);
  const leavingOnPurpose = React.useRef(false);

  React.useEffect(() => {
    if (!dirty) {
      return;
    }
    const confirmClose = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", confirmClose);
    return () => window.removeEventListener("beforeunload", confirmClose);
  }, [dirty]);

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

  const notifySaveResult = (preview?: ConfigDiffResult | null) => {
    const needsRestart = recordDiffResult(preview);
    if (needsRestart && preview) {
      const itemsList = (preview.left_for_restart || []).slice(0, 2).join(", ");
      toast.warning(t("saveRestartRequiredTitle"), {
        description: itemsList
          ? t("saveRestartRequiredDescription", { items: itemsList })
          : t("diffDialog.restartRequiredDesc"),
        action:
          !basicInfo.read_only && !basicInfo.restart_unsupported
            ? {
                label: t("restart"),
                onClick: () => {
                  const toastId = toast.loading(t("restartPending"));
                  restartProcess()
                    .then(async () => {
                      clearPendingRestart();
                      await fetchBasicInfo().catch(() => undefined);
                      toast.success(t("restartSuccess"), { id: toastId });
                    })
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
  };

  const focusFieldByName = (fieldName: string, focusSelector?: string) => {
    const idx = items.findIndex((item) => item.name === fieldName);
    if (defaultShow > 0 && showCount < maxCount && idx >= showCount) {
      setShowCount(maxCount);
    }
    window.requestAnimationFrame(() => {
      const container = formElRef.current;
      const wrapper = container?.querySelector<HTMLElement>(
        `[data-field-name="${CSS.escape(fieldName)}"]`,
      );
      const focusable =
        (focusSelector
          ? wrapper?.querySelector<HTMLElement>(focusSelector)
          : null) ??
        wrapper?.querySelector<HTMLElement>(
          'input:not([disabled]), textarea:not([disabled]), select:not([disabled]), button:not([disabled]), [role="combobox"]:not([disabled]), [role="radio"]:not([disabled])',
        );
      if (focusable) {
        focusable.focus();
        focusable.scrollIntoView({ block: "nearest" });
      } else {
        wrapper?.scrollIntoView({ block: "nearest" });
        form.setFocus(fieldName);
      }
    });
  };

  const guardIncompleteKvFields = (): boolean => {
    const firstIncomplete = items.find(
      (item) => !item.emitIncomplete && incompleteKvFields[item.name],
    );
    if (!firstIncomplete) {
      return false;
    }
    toast.error(t("kvIncompleteSaveError", { field: firstIncomplete.label }));
    focusFieldByName(
      firstIncomplete.name,
      'input[data-kv-missing="true"]:not([disabled])',
    );
    return true;
  };

  async function onSubmit(
    knownDiff?: ConfigDiffResult | null,
  ): Promise<boolean> {
    if (!onSave || processing) {
      return false;
    }
    if (guardIncompleteKvFields()) {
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
      clearUpdatedValues();
      notifySaveResult(preview);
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
      const message = formatError(err);
      if (
        (err instanceof HTTPError && err.status === 400) ||
        !(err instanceof HTTPError)
      ) {
        const matched = findMatchingFieldFromErrorMessage(items, message);
        if (matched) {
          focusFieldByName(matched.name);
        }
      }
      toast.error(t("saveConfigFail"), {
        description: message,
      });
      return false;
    } finally {
      leavingOnPurpose.current = false;
      setProcessing(false);
    }
  }

  function onInvalid(errors: Record<string, unknown>) {
    const errorKeys = Object.keys(errors);
    toast.error(t("validation.checkFields"));
    const firstKey =
      items.find((item) => errorKeys.includes(item.name))?.name ?? errorKeys[0];
    if (firstKey) {
      focusFieldByName(firstKey);
    }
  }

  const shortcutSubmitRef = React.useRef<() => void>(() => {});
  React.useEffect(() => {
    shortcutSubmitRef.current = () => {
      if (
        !onSave ||
        readOnly ||
        (updatedCount === 0 && !allowSave && !hasIncompleteKv) ||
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
    if (guardIncompleteKvFields()) {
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
      await reloadLatest();
      clearUpdatedValues();
      setOverrideDefaults({});
      setPresetAppliedValues({});
      form.reset(defaultValues);
      setResetNonce((prev) => prev + 1);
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
      if (conflictState.action === "save" && onSave) {
        const payload = conflictState.localPayload || {};
        const preview = category
          ? await captureDryRun(() =>
              runForceWrite(async () => {
                await onSave(payload);
              }),
            ).catch(() => null)
          : null;
        await runForceWrite(async () => {
          await onSave(payload);
          clearUpdatedValues();
        });
        notifySaveResult(preview);
      } else if (conflictState.action === "remove" && onRemove) {
        await runForceWrite(async () => {
          await onRemove();
          toast.success(t("removeSuccessTitle"), {
            description: t("removeSuccessDescription"),
          });
        });
      }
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
    startIndex: number;
    fields: React.JSX.Element[];
  }[] = [];
  let currentSectionTitle: string | undefined;

  items.map((item, index) => {
    if (defaultShow > 0 && index > showCount - 1) {
      return;
    }

    let group = sectionGroups[sectionGroups.length - 1];
    if (!group || (item.section && item.section !== currentSectionTitle)) {
      if (item.section) {
        currentSectionTitle = item.section;
      }
      group = {
        title: item.section || currentSectionTitle,
        startIndex: index,
        fields: [],
      };
      sectionGroups.push(group);
    }

    let fieldClass = "";
    if (item.span) {
      const resolvedSpan =
        resolvedTier === "narrow"
          ? 1
          : resolvedTier === "compact" && item.span === 2
            ? 3
            : Math.min(item.span, effectiveCols);
      fieldClass = `col-span-${resolvedSpan}`;
    }
    const fieldReadOnly = Boolean(readOnly || item.readOnly);
    const effectiveDefaultValue = Object.prototype.hasOwnProperty.call(
      updatedValues,
      item.name,
    )
      ? updatedValues[item.name]
      : Object.prototype.hasOwnProperty.call(overrideDefaults, item.name)
        ? overrideDefaults[item.name]
        : item.defaultValue;

    group.fields.push(
      <ExFormFieldControl
        key={item.name}
        item={item}
        fieldClass={fieldClass}
        fieldReadOnly={fieldReadOnly}
        effectiveDefaultValue={effectiveDefaultValue}
        resetNonce={resetNonce}
        presetNonce={presetAppliedValues[item.name] ?? 0}
        form={form}
        onSetUpdated={setUpdated}
        onSetKvIncomplete={setKvIncomplete}
        onBumpPresetNonce={(name) =>
          setPresetAppliedValues((prev) => ({
            ...prev,
            [name]: (prev[name] ?? 0) + 1,
          }))
        }
      />,
    );
  });

  const hasToggle = defaultShow > 0 && defaultShow < maxCount;
  const expanded = hasToggle && showCount > defaultShow;
  let showButton: React.JSX.Element | null = null;
  if (hasToggle) {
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
  const firstAdvancedGroupIdx = expanded
    ? sectionGroups.findIndex((group) => group.startIndex >= defaultShow)
    : -1;
  const boundaryToggleStrip = showButton ? (
    <div className="flex items-center gap-3 py-0.5">
      <div className="h-px flex-1 bg-border" />
      {showButton}
      <div className="h-px flex-1 bg-border" />
    </div>
  ) : null;
  const showFooterToggle = expanded && firstAdvancedGroupIdx >= 0;

  return (
    <Form {...form}>
      {/* 因为col-span是动态生成，因此先引入，否则tailwind并未编译该类 */}
      <span className="col-span-1 col-span-2 col-span-3 col-span-4 col-span-5 col-span-6 col-span-full" />
      <form
        ref={formElRef}
        onSubmit={(e) => form.handleSubmit(() => onSubmit(), onInvalid)(e)}
        className="relative space-y-0"
      >
        <div key={resetNonce} className="space-y-4">
          {sectionGroups.map((group, groupIdx) => (
            <React.Fragment key={group.title || `section-${groupIdx}`}>
              {expanded && groupIdx === firstAdvancedGroupIdx
                ? boundaryToggleStrip
                : null}
              <section
                data-section-title={group.title || undefined}
                className="overflow-hidden rounded-lg border border-border bg-card"
              >
                {group.title && (
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-subtle px-5 py-3">
                    <div className="flex items-center gap-2">
                      <span
                        className="h-3.5 w-1 shrink-0 rounded-full bg-signal"
                        aria-hidden="true"
                      />
                      <h3 className="region-label">{group.title}</h3>
                    </div>
                    {sectionActions?.[group.title]}
                  </div>
                )}
                <div
                  className={cn("grid gap-y-5 p-5 sm:p-6", gridGapXClass)}
                  style={{
                    gridTemplateColumns: `repeat(${effectiveCols}, minmax(0, 1fr))`,
                  }}
                >
                  {group.fields}
                </div>
              </section>
            </React.Fragment>
          ))}
          {hasToggle && (!expanded || firstAdvancedGroupIdx === -1)
            ? boundaryToggleStrip
            : null}
        </div>

        {(onSave || onRemove || showFooterToggle) && (
          <div
            className={cn(
              stickyFooter
                ? "sticky bottom-0 z-10 mt-4 bg-canvas pt-2 pb-[max(0.5rem,env(safe-area-inset-bottom))]"
                : "mt-4",
            )}
          >
            <div
              className={cn(
                "flex flex-wrap items-center gap-2 rounded-lg border border-border bg-card px-3 py-2.5 sm:gap-3 sm:px-4 sm:py-3",
                !stickyFooter &&
                  "pb-[max(0.625rem,env(safe-area-inset-bottom))] sm:pb-[max(0.75rem,env(safe-area-inset-bottom))]",
                stickyFooter && "border-signal/50 ring-1 ring-signal/25",
              )}
            >
              {dirty && (
                <div className="machine hidden items-center gap-1.5 rounded border border-signal/50 bg-surface-subtle px-2.5 py-0.5 text-[11.5px] font-medium text-foreground dark:bg-input-surface sm:inline-flex">
                  <span className="size-1.5 shrink-0 rounded-full bg-signal" />
                  <span>
                    {updatedCount} {t("modified") || "modified"}
                  </span>
                </div>
              )}
              {readOnly && (onSave || onRemove) && (
                <span className="text-sm text-muted-foreground">
                  {t("readOnlyTips")}
                </span>
              )}
              {onSave && !readOnly && (updatedCount > 0 || hasIncompleteKv) && (
                <Button
                  type="button"
                  variant="outline"
                  className="h-8 cursor-pointer px-2.5 text-xs has-[>svg]:px-2.5 sm:h-9 sm:px-4 sm:text-sm sm:has-[>svg]:px-3"
                  disabled={processing || previewing}
                  onClick={() => {
                    setOverrideDefaults({});
                    setPresetAppliedValues({});
                    form.reset(defaultValues);
                    clearUpdatedValues();
                    setResetNonce((prev) => prev + 1);
                  }}
                >
                  <RotateCcw className="mr-1 size-3 sm:mr-1.5 sm:size-3.5" />
                  {t("formControls.reset")}
                </Button>
              )}
              {onSave &&
                !readOnly &&
                (updatedCount > 0 || hasIncompleteKv) &&
                category && (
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
                    (updatedCount === 0 && !allowSave && !hasIncompleteKv) ||
                    processing ||
                    previewing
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
                  {(updatedCount > 0 || allowSave || hasIncompleteKv) &&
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
              {showFooterToggle && showButton && (
                <div className="ml-auto">{showButton}</div>
              )}
            </div>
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
