import useConfigState, {
  getBackupRestartState,
  type Basic,
  type ConfigConflictDetail,
  type ConfigDiffResult,
  type ConfigSnapshotItem,
  isConfigConflictError,
} from "@/states/config";
import { copyToClipboard, formatError } from "@/helpers/util";
import HTTPError from "@/helpers/http-error";
import { useAsync } from "react-async-hook";
import { toast } from "sonner";
import { useTranslation } from "react-i18next";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useShallow } from "zustand/react/shallow";
import {
  AlertTriangle,
  Archive,
  Camera,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  ClipboardCopy,
  Clock,
  Download,
  FileUp,
  Folder,
  GitCompare,
  HardDriveDownload,
  KeyRound,
  LoaderCircle,
  Lock,
  LockOpen,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldCheck,
  Sparkles,
  Upload,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import request from "@/helpers/request";
import { cn } from "@/lib/utils";
import { Textarea } from "@/components/ui/textarea";
import { PageShell } from "@/components/page-shell";
import { recordStoredLastBackupAt } from "@/helpers/onboarding";
import React from "react";
import { useBlocker, useSearchParams } from "react-router-dom";
import useBasicState from "@/states/basic";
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
import { ConfigConflictDialog } from "@/components/config-conflict-dialog";
import { ConfigDiffDialog } from "@/components/config-diff-dialog";
import { Loading } from "@/components/loading";

type ImportSourceFormat = "toml" | "hcl" | "kdl" | "nginx" | "caddy";
type ConfigTabValue =
  "original" | "full" | "hcl" | "kdl" | "snapshots" | "import" | "backup";

interface AutoBackupFileInfo {
  name: string;
  size: number;
  modified_at: number;
}

interface AutoBackupStatus {
  enabled: boolean;
  interval: string | null;
  interval_secs: number | null;
  dir: string;
  max_count: number;
  encrypted: boolean;
  last_backup_at: number | null;
  last_backup_file: string | null;
  last_error: string | null;
  files: AutoBackupFileInfo[];
}

const AUTO_BACKUP_PRESET_INTERVALS = ["12h", "24h", "7d"] as const;

function formatBackupBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 1024) {
    return `${Math.max(0, Math.round(bytes))} B`;
  }
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(value >= 10 ? 1 : 2)} ${units[idx]}`;
}

function normalizeAutoBackupIntervalSelect(interval?: string | null): string {
  const trimmed = (interval || "").trim();
  if (!trimmed || trimmed === "0" || trimmed === "0s") {
    return "off";
  }
  return trimmed;
}

function isMaskedPassphrase(value?: string | null): boolean {
  if (!value) {
    return false;
  }
  return value === "******" || value.startsWith("crc32:");
}

function showConfigRestartWarningToast({
  t,
  items,
  readOnly,
  restartUnsupported,
  restartProcess,
  fetchBasicInfo,
  clearPendingRestart,
  toastId,
}: {
  t: ReturnType<typeof useTranslation>["t"];
  items: string[];
  readOnly: boolean;
  restartUnsupported: string;
  restartProcess: () => Promise<void>;
  fetchBasicInfo: () => Promise<unknown>;
  clearPendingRestart: () => void;
  toastId?: string | number;
}) {
  const itemsList = items.slice(0, 2).join(", ");
  toast.warning(t("saveRestartRequiredTitle"), {
    ...(toastId !== undefined ? { id: toastId } : {}),
    description: itemsList
      ? t("saveRestartRequiredDescription", { items: itemsList })
      : t("diffDialog.restartRequiredDesc"),
    action:
      !readOnly && !restartUnsupported
        ? {
            label: t("restart"),
            onClick: () => {
              const restartToastId = toast.loading(t("restartPending"));
              restartProcess()
                .then(async () => {
                  clearPendingRestart();
                  await fetchBasicInfo().catch(() => undefined);
                  toast.success(t("restartSuccess"), { id: restartToastId });
                })
                .catch((err) =>
                  toast.error(t("restartFail"), {
                    id: restartToastId,
                    description: formatError(err),
                  }),
                );
            },
          }
        : undefined,
  });
}

function AutoBackupCard({
  basic,
  readOnly,
  restorePassphrase,
  onConfigUpdated,
  onRestored,
  onDirtyChange,
}: {
  basic: Basic;
  readOnly: boolean;
  restorePassphrase?: string;
  onConfigUpdated: () => Promise<void> | void;
  onRestored?: () => Promise<void> | void;
  onDirtyChange?: (dirty: boolean) => void;
}) {
  const { t } = useTranslation();
  const [
    updateConfig,
    reloadLatest,
    runForceWrite,
    markPendingRestart,
    clearPendingRestart,
  ] = useConfigState(
    useShallow((state) => [
      state.update,
      state.reloadLatest,
      state.runForceWrite,
      state.markPendingRestart,
      state.clearPendingRestart,
    ]),
  );
  const [basicInfo, restartProcess, fetchBasicInfo] = useBasicState(
    useShallow((state) => [state.data, state.restart, state.fetch]),
  );

  const [status, setStatus] = React.useState<AutoBackupStatus | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [runningNow, setRunningNow] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [downloadingFile, setDownloadingFile] = React.useState<string | null>(
    null,
  );
  const [previewingRestoreFile, setPreviewingRestoreFile] = React.useState<
    string | null
  >(null);
  const [restoringFile, setRestoringFile] = React.useState<string | null>(null);
  const [autoRestoreState, setAutoRestoreState] = React.useState<{
    file: string;
    passphrase: string;
    summary: BackupDryRunSummary | null;
    error: string;
  } | null>(null);

  const [intervalValue, setIntervalValue] = React.useState(() =>
    normalizeAutoBackupIntervalSelect(basic.auto_backup_interval),
  );
  const [dirValue, setDirValue] = React.useState(
    () => basic.auto_backup_dir || "",
  );
  const [maxCountValue, setMaxCountValue] = React.useState(() =>
    basic.auto_backup_max_count != null
      ? String(basic.auto_backup_max_count)
      : "",
  );
  const [passphraseMode, setPassphraseMode] = React.useState<
    "keep" | "set" | "clear"
  >("keep");
  const [passphraseInput, setPassphraseInput] = React.useState("");

  const [conflictOpen, setConflictOpen] = React.useState(false);
  const [conflictBusy, setConflictBusy] = React.useState(false);
  const [conflictState, setConflictState] = React.useState<{
    detail: ConfigConflictDetail;
    localPayload: Record<string, unknown>;
  } | null>(null);

  React.useEffect(() => {
    let active = true;
    request
      .get<AutoBackupStatus>("/backup/auto")
      .then(({ data }) => {
        if (active) {
          setStatus(data);
          setLoadError(null);
        }
      })
      .catch((err) => {
        if (active) {
          setLoadError(formatError(err));
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, []);

  const handleRefresh = async () => {
    if (loading) {
      return;
    }
    setLoading(true);
    try {
      const { data } = await request.get<AutoBackupStatus>("/backup/auto");
      setStatus(data);
      setLoadError(null);
    } catch (err) {
      const msg = formatError(err);
      setLoadError(msg);
      toast.error(t("configPage.autoBackupLoadFail"), {
        description: msg,
      });
    } finally {
      setLoading(false);
    }
  };

  const handleRunNow = async () => {
    if (readOnly || runningNow) {
      return;
    }
    setRunningNow(true);
    try {
      const { data } = await request.post<AutoBackupStatus>("/backup/auto/run");
      setStatus(data);
      setLoadError(null);
      recordStoredLastBackupAt(
        data.last_backup_at ? data.last_backup_at * 1000 : Date.now(),
      );
      toast.success(
        t("configPage.autoBackupRunSuccess", {
          file: data.last_backup_file || "backup.json",
        }),
      );
    } catch (err) {
      toast.error(t("configPage.autoBackupRunFail"), {
        description: formatError(err),
      });
      request
        .get<AutoBackupStatus>("/backup/auto")
        .then(({ data }) => setStatus(data))
        .catch(() => {});
    } finally {
      setRunningNow(false);
    }
  };

  const buildNextBasicPayload = (): Record<string, unknown> | null => {
    const nextBasic: Record<string, unknown> = { ...basic };
    if (!intervalValue || intervalValue === "off") {
      delete nextBasic.auto_backup_interval;
    } else {
      nextBasic.auto_backup_interval = intervalValue;
    }

    const trimmedDir = dirValue.trim();
    if (!trimmedDir) {
      delete nextBasic.auto_backup_dir;
    } else {
      nextBasic.auto_backup_dir = trimmedDir;
    }

    const trimmedMax = maxCountValue.trim();
    if (!trimmedMax) {
      delete nextBasic.auto_backup_max_count;
    } else {
      const parsed = Number(trimmedMax);
      if (!Number.isInteger(parsed) || parsed < 1) {
        toast.error(t("configPage.autoBackupMaxCountInvalid"));
        return null;
      }
      nextBasic.auto_backup_max_count = parsed;
    }

    if (passphraseMode === "clear") {
      delete nextBasic.auto_backup_passphrase;
    } else if (
      passphraseMode === "set" &&
      passphraseInput.length > 0 &&
      !isMaskedPassphrase(passphraseInput)
    ) {
      nextBasic.auto_backup_passphrase = passphraseInput;
    } else if (basic.auto_backup_passphrase === "") {
      delete nextBasic.auto_backup_passphrase;
    }

    return nextBasic;
  };

  const handleSaveSchedule = async () => {
    if (readOnly || saving) {
      return;
    }
    const payload = buildNextBasicPayload();
    if (!payload) {
      return;
    }
    setSaving(true);
    try {
      await updateConfig("pingap", "basic", payload);
      await onConfigUpdated();
      toast.success(t("configPage.autoBackupSaveSuccess"));
    } catch (err) {
      if (isConfigConflictError(err)) {
        setConflictState({
          detail: err.data,
          localPayload: payload,
        });
        setConflictOpen(true);
        return;
      }
      toast.error(t("configPage.autoBackupSaveFail"), {
        description: formatError(err),
      });
    } finally {
      setSaving(false);
    }
  };

  const handleReloadConflict = async () => {
    if (conflictBusy) {
      return;
    }
    setConflictBusy(true);
    try {
      await reloadLatest();
      setConflictOpen(false);
      setConflictState(null);
      toast.success(t("conflictDialog.reloadedToast"));
    } catch (err) {
      toast.error(t("fetchFail"), {
        description: formatError(err),
      });
    } finally {
      setConflictBusy(false);
    }
  };

  const handleForceConflict = async () => {
    if (!conflictState || conflictBusy) {
      return;
    }
    setConflictBusy(true);
    try {
      await runForceWrite(async () => {
        await updateConfig("pingap", "basic", conflictState.localPayload);
      });
      await onConfigUpdated();
      setConflictOpen(false);
      setConflictState(null);
      toast.success(t("configPage.autoBackupSaveSuccess"));
    } catch (err) {
      toast.error(t("configPage.autoBackupSaveFail"), {
        description: formatError(err),
      });
    } finally {
      setConflictBusy(false);
    }
  };

  const handleDownloadAutoBackup = async (fileName: string) => {
    if (readOnly || downloadingFile) {
      return;
    }
    setDownloadingFile(fileName);
    try {
      const res = await request.get<Blob>(
        `/backup/auto/download?file=${encodeURIComponent(fileName)}`,
        { responseType: "blob" },
      );
      const url = URL.createObjectURL(res.data);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = fileName;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(url);
    } catch (err) {
      let description = formatError(err);
      if (err instanceof HTTPError && err.data instanceof Blob) {
        try {
          const text = await err.data.text();
          const parsed = JSON.parse(text) as { message?: string };
          if (parsed?.message) {
            description = parsed.message;
          }
        } catch {
          // ignore blob decode failure
        }
      }
      toast.error(t("configPage.backupExportFail"), { description });
    } finally {
      setDownloadingFile(null);
    }
  };

  const runAutoRestoreDryRun = async (
    fileName: string,
    passphraseValue: string,
  ) => {
    if (readOnly || previewingRestoreFile || restoringFile) {
      return;
    }
    setPreviewingRestoreFile(fileName);
    try {
      const res = await request.post<BackupDryRunSummary>(
        "/backup/auto/restore?dry_run=1",
        {
          file: fileName,
          passphrase: passphraseValue || undefined,
        },
      );
      setAutoRestoreState({
        file: fileName,
        passphrase: passphraseValue,
        summary: res.data,
        error: "",
      });
    } catch (err) {
      const msg = formatError(err);
      if (
        status?.encrypted ||
        msg.toLowerCase().includes("passphrase") ||
        msg.toLowerCase().includes("decrypt")
      ) {
        setAutoRestoreState({
          file: fileName,
          passphrase: passphraseValue,
          summary: null,
          error: msg,
        });
      } else {
        toast.error(t("configPage.restorePreviewFail"), {
          description: msg,
        });
      }
    } finally {
      setPreviewingRestoreFile(null);
    }
  };

  const handleConfirmAutoRestore = async () => {
    if (!autoRestoreState || readOnly || restoringFile) {
      return;
    }
    setRestoringFile(autoRestoreState.file);
    const toastId = toast.loading(t("configPage.restoring"));
    try {
      const res = await request.post<BackupDryRunSummary>(
        "/backup/auto/restore",
        {
          file: autoRestoreState.file,
          passphrase: autoRestoreState.passphrase || undefined,
        },
      );
      const summary = res.data ?? autoRestoreState.summary;
      const backupRestart = getBackupRestartState(summary);
      if (backupRestart.restartRequired) {
        markPendingRestart(backupRestart.items);
      }
      await onRestored?.();
      await handleRefresh();
      setAutoRestoreState(null);
      if (backupRestart.restartRequired) {
        showConfigRestartWarningToast({
          t,
          items: backupRestart.items,
          readOnly,
          restartUnsupported: basicInfo.restart_unsupported,
          restartProcess,
          fetchBasicInfo,
          clearPendingRestart,
          toastId,
        });
      } else {
        toast.success(t("configPage.restoreSuccess"), { id: toastId });
      }
    } catch (err) {
      toast.error(t("configPage.restoreFail"), {
        id: toastId,
        description: formatError(err),
      });
    } finally {
      setRestoringFile(null);
    }
  };

  const hasConfiguredPassphrase =
    Boolean(basic.auto_backup_passphrase) || Boolean(status?.encrypted);
  const hasCustomInterval =
    intervalValue !== "off" &&
    !AUTO_BACKUP_PRESET_INTERVALS.includes(
      intervalValue as (typeof AUTO_BACKUP_PRESET_INTERVALS)[number],
    );
  const baselineInterval = normalizeAutoBackupIntervalSelect(
    basic.auto_backup_interval,
  );
  const baselineDir = basic.auto_backup_dir || "";
  const baselineMaxCount =
    basic.auto_backup_max_count != null
      ? String(basic.auto_backup_max_count)
      : "";
  const autoBackupDirty =
    !readOnly &&
    (intervalValue !== baselineInterval ||
      dirValue.trim() !== baselineDir.trim() ||
      maxCountValue.trim() !== baselineMaxCount.trim() ||
      passphraseMode === "clear" ||
      (passphraseMode === "set" &&
        passphraseInput.length > 0 &&
        !isMaskedPassphrase(passphraseInput)));

  React.useEffect(() => {
    onDirtyChange?.(autoBackupDirty);
    return () => {
      onDirtyChange?.(false);
    };
  }, [autoBackupDirty, onDirtyChange]);
  const retainedFiles = status?.files || [];

  return (
    <>
      <Card className="border-border">
        <CardHeader className="border-b px-4 py-3 sm:px-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="region-label flex items-center gap-2">
              <Clock className="size-3.5 text-primary" />
              <span>{t("configPage.autoBackupTitle")}</span>
            </CardTitle>
            <div className="flex flex-wrap items-center gap-1.5">
              {status && (
                <>
                  <Badge
                    variant="outline"
                    className={cn(
                      "text-[11px] font-medium",
                      status.enabled
                        ? "border-ok/30 bg-ok/10 text-ok"
                        : "border-border bg-muted/60 text-muted-foreground",
                    )}
                  >
                    {status.enabled
                      ? t("configPage.autoBackupEnabled")
                      : t("configPage.autoBackupDisabled")}
                  </Badge>
                  <Badge variant="outline" className="gap-1 text-[11px]">
                    {status.encrypted ? (
                      <Lock className="size-3 text-ok" />
                    ) : (
                      <LockOpen className="size-3 text-muted-foreground" />
                    )}
                    {status.encrypted
                      ? t("configPage.autoBackupEncrypted")
                      : t("configPage.autoBackupPlain")}
                  </Badge>
                </>
              )}
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={loading}
                className="h-7 cursor-pointer gap-1 px-2 text-xs"
                onClick={() => void handleRefresh()}
              >
                <RefreshCw
                  className={cn("size-3", loading && "animate-spin")}
                />
                {t("configPage.autoBackupRefresh")}
              </Button>
              {!readOnly && (
                <Button
                  type="button"
                  size="sm"
                  disabled={runningNow}
                  className="h-7 cursor-pointer gap-1.5 px-2.5 text-xs"
                  onClick={() => void handleRunNow()}
                >
                  {runningNow ? (
                    <LoaderCircle className="size-3.5 animate-spin" />
                  ) : (
                    <HardDriveDownload className="size-3.5" />
                  )}
                  {runningNow
                    ? t("configPage.autoBackupRunning")
                    : t("configPage.autoBackupRunNowButton")}
                </Button>
              )}
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4 p-4 sm:p-5">
          <p className="text-xs leading-relaxed text-muted-foreground">
            {t("configPage.autoBackupDesc")}
          </p>

          {loadError && (
            <div className="flex items-start gap-2 rounded-md border border-down/30 bg-down/5 p-3 text-xs text-down">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <div className="min-w-0 break-all">{loadError}</div>
            </div>
          )}

          {status?.last_error && (
            <div className="flex items-start gap-2 rounded-md border border-warn/40 bg-warn/10 p-3 text-xs text-foreground">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
              <div className="min-w-0 space-y-0.5">
                <div className="font-medium">
                  {t("configPage.autoBackupLastError")}
                </div>
                <div className="machine break-all text-muted-foreground">
                  {status.last_error}
                </div>
              </div>
            </div>
          )}

          {status && (
            <div className="grid grid-cols-1 gap-3 rounded-lg border border-border bg-surface-subtle/50 p-3.5 text-xs sm:grid-cols-2 lg:grid-cols-4">
              <div className="min-w-0 space-y-1">
                <div className="text-muted-foreground">
                  {t("configPage.autoBackupStatusInterval")}
                </div>
                <div className="machine font-medium text-foreground">
                  {status.enabled && status.interval
                    ? status.interval
                    : t("configPage.autoBackupDisabled")}
                </div>
              </div>
              <div className="min-w-0 space-y-1">
                <div className="text-muted-foreground">
                  {t("configPage.autoBackupStatusRetention")}
                </div>
                <div className="figure font-medium text-foreground">
                  {t("configPage.autoBackupStatusRetentionValue", {
                    count: status.max_count,
                  })}
                </div>
              </div>
              <div className="min-w-0 space-y-1">
                <div className="text-muted-foreground">
                  {t("configPage.autoBackupStatusLastRun")}
                </div>
                <div className="figure font-medium text-foreground">
                  {status.last_backup_at
                    ? new Date(status.last_backup_at * 1000).toLocaleString()
                    : t("configPage.autoBackupStatusNever")}
                </div>
              </div>
              <div className="min-w-0 space-y-1">
                <div className="text-muted-foreground">
                  {t("configPage.autoBackupStatusDir")}
                </div>
                <div
                  title={status.dir}
                  className="machine flex items-center gap-1 truncate font-medium text-foreground"
                >
                  <Folder className="size-3 shrink-0 text-muted-foreground" />
                  <span className="truncate">{status.dir}</span>
                </div>
              </div>
            </div>
          )}

          {!readOnly && (
            <div className="space-y-3 rounded-lg border border-border p-3.5">
              <div className="text-xs font-medium text-foreground">
                {t("configPage.autoBackupScheduleSection")}
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="space-y-1.5">
                  <Label className="text-xs text-muted-foreground">
                    {t("configPage.autoBackupScheduleLabel")}
                  </Label>
                  <Select
                    value={intervalValue}
                    onValueChange={setIntervalValue}
                  >
                    <SelectTrigger className="w-full cursor-pointer">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="off">
                        {t("configPage.autoBackupScheduleOff")}
                      </SelectItem>
                      <SelectItem value="12h">
                        {t("configPage.autoBackupSchedule12h")}
                      </SelectItem>
                      <SelectItem value="24h">
                        {t("configPage.autoBackupSchedule24h")}
                      </SelectItem>
                      <SelectItem value="7d">
                        {t("configPage.autoBackupSchedule7d")}
                      </SelectItem>
                      {hasCustomInterval && (
                        <SelectItem value={intervalValue}>
                          {t("configPage.autoBackupScheduleCustom", {
                            interval: intervalValue,
                          })}
                        </SelectItem>
                      )}
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-1.5">
                  <Label
                    htmlFor="auto-backup-dir"
                    className="text-xs text-muted-foreground"
                  >
                    {t("configPage.autoBackupDirLabel")}
                  </Label>
                  <Input
                    id="auto-backup-dir"
                    type="text"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    className="machine text-base sm:text-sm"
                    value={dirValue}
                    onChange={(e) => setDirValue(e.target.value)}
                    placeholder={t("configPage.autoBackupDirPlaceholder")}
                  />
                </div>

                <div className="space-y-1.5">
                  <Label
                    htmlFor="auto-backup-max-count"
                    className="text-xs text-muted-foreground"
                  >
                    {t("configPage.autoBackupMaxCountLabel")}
                  </Label>
                  <Input
                    id="auto-backup-max-count"
                    type="number"
                    min={1}
                    step={1}
                    className="figure text-base sm:text-sm"
                    value={maxCountValue}
                    onChange={(e) => setMaxCountValue(e.target.value)}
                    placeholder={t("configPage.autoBackupMaxCountPlaceholder")}
                  />
                </div>
              </div>

              <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
                <div className="min-w-0 flex-1 space-y-1.5">
                  <Label
                    htmlFor="auto-backup-passphrase"
                    className="flex items-center gap-1.5 text-xs text-muted-foreground"
                  >
                    <KeyRound className="size-3" />
                    <span>{t("configPage.autoBackupPassphraseLabel")}</span>
                  </Label>
                  <Input
                    id="auto-backup-passphrase"
                    type="password"
                    autoComplete="new-password"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    disabled={passphraseMode === "clear"}
                    className="machine text-base sm:text-sm"
                    value={passphraseMode === "set" ? passphraseInput : ""}
                    onChange={(e) => {
                      const val = e.target.value;
                      if (!val) {
                        setPassphraseInput("");
                        setPassphraseMode("keep");
                      } else {
                        setPassphraseInput(val);
                        setPassphraseMode("set");
                      }
                    }}
                    placeholder={
                      hasConfiguredPassphrase
                        ? t("configPage.autoBackupPassphrasePlaceholderKeep")
                        : t("configPage.autoBackupPassphrasePlaceholderNew")
                    }
                  />
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {hasConfiguredPassphrase && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="cursor-pointer"
                      onClick={() => {
                        setPassphraseInput("");
                        setPassphraseMode((prev) =>
                          prev === "clear" ? "keep" : "clear",
                        );
                      }}
                    >
                      {passphraseMode === "clear"
                        ? t("configPage.autoBackupPassphraseUndoClear")
                        : t("configPage.autoBackupPassphraseClear")}
                    </Button>
                  )}
                  <Button
                    type="button"
                    variant="secondary"
                    disabled={saving}
                    className="cursor-pointer gap-1.5"
                    onClick={() => void handleSaveSchedule()}
                  >
                    {saving ? (
                      <LoaderCircle className="size-4 animate-spin" />
                    ) : (
                      <Save className="size-4" />
                    )}
                    {saving
                      ? t("configPage.autoBackupSaving")
                      : t("configPage.autoBackupSaveButton")}
                  </Button>
                </div>
              </div>

              {passphraseMode === "clear" && (
                <p className="text-xs text-warn">
                  {t("configPage.autoBackupPassphraseWillClear")}
                </p>
              )}
            </div>
          )}

          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-foreground">
                {t("configPage.autoBackupFilesTitle", {
                  count: retainedFiles.length,
                })}
              </span>
              {status?.last_backup_file && (
                <span
                  title={status.last_backup_file}
                  className="machine hidden max-w-[260px] truncate text-muted-foreground sm:inline"
                >
                  {t("configPage.autoBackupStatusLastFile")}:{" "}
                  {status.last_backup_file}
                </span>
              )}
            </div>

            {loading && !status ? (
              <div className="flex items-center gap-2 py-4 text-xs text-muted-foreground">
                <LoaderCircle className="size-3.5 animate-spin" />
                <span>{t("configPage.autoBackupLoading")}</span>
              </div>
            ) : retainedFiles.length === 0 ? (
              <div className="rounded-md border border-dashed border-border px-3 py-4 text-center text-xs text-muted-foreground">
                {t("configPage.autoBackupFilesEmpty")}
              </div>
            ) : (
              <div className="overflow-hidden rounded-md border border-border">
                <div
                  className={cn(
                    "hidden gap-3 border-b border-border bg-surface-subtle px-3 py-2 text-[11px] font-medium text-muted-foreground sm:grid",
                    readOnly
                      ? "grid-cols-[minmax(0,1fr)_auto_auto]"
                      : "grid-cols-[minmax(0,1fr)_auto_auto_auto]",
                  )}
                >
                  <span>{t("configPage.autoBackupFileName")}</span>
                  <span className="text-right">
                    {t("configPage.autoBackupFileSize")}
                  </span>
                  <span className="text-right">
                    {t("configPage.autoBackupFileModified")}
                  </span>
                  {!readOnly && (
                    <span className="text-right">
                      {t("diagnostics.colActions")}
                    </span>
                  )}
                </div>
                <ul className="divide-y divide-border-subtle">
                  {retainedFiles.map((file) => {
                    const effectivePassphrase =
                      (passphraseMode === "set" ? passphraseInput : "") ||
                      restorePassphrase ||
                      "";
                    const isDownloading = downloadingFile === file.name;
                    const isPreviewing = previewingRestoreFile === file.name;
                    const isRestoring = restoringFile === file.name;
                    return (
                      <li
                        key={file.name}
                        className={cn(
                          "flex flex-col gap-2 px-3 py-2.5 text-xs sm:grid sm:items-center sm:gap-3",
                          readOnly
                            ? "sm:grid-cols-[minmax(0,1fr)_auto_auto]"
                            : "sm:grid-cols-[minmax(0,1fr)_auto_auto_auto]",
                        )}
                      >
                        <span
                          title={file.name}
                          className="machine min-w-0 truncate font-medium text-foreground"
                        >
                          {file.name}
                        </span>
                        <div className="flex flex-wrap items-center justify-between gap-2 sm:contents">
                          <span className="figure text-right text-muted-foreground">
                            {formatBackupBytes(file.size)}
                          </span>
                          <span className="figure text-right text-muted-foreground">
                            {new Date(file.modified_at * 1000).toLocaleString()}
                          </span>
                        </div>
                        {!readOnly && (
                          <div className="flex flex-wrap items-center justify-end gap-1.5">
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              disabled={Boolean(downloadingFile)}
                              className="h-7 cursor-pointer gap-1 px-2 text-xs"
                              onClick={() =>
                                void handleDownloadAutoBackup(file.name)
                              }
                            >
                              {isDownloading ? (
                                <LoaderCircle className="size-3 animate-spin" />
                              ) : (
                                <Download className="size-3" />
                              )}
                              {t("autoBackupDownload", {
                                defaultValue: "Download",
                              })}
                            </Button>
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              disabled={
                                Boolean(previewingRestoreFile) ||
                                Boolean(restoringFile)
                              }
                              className="h-7 cursor-pointer gap-1 px-2 text-xs"
                              onClick={() =>
                                void runAutoRestoreDryRun(
                                  file.name,
                                  effectivePassphrase,
                                )
                              }
                            >
                              {isPreviewing || isRestoring ? (
                                <LoaderCircle className="size-3 animate-spin" />
                              ) : (
                                <RotateCcw className="size-3" />
                              )}
                              {t("autoBackupRestore", {
                                defaultValue: "Restore",
                              })}
                            </Button>
                          </div>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </div>
            )}
          </div>
        </CardContent>
      </Card>

      <AlertDialog
        open={Boolean(autoRestoreState)}
        onOpenChange={(open) => {
          if (!open && !restoringFile && !previewingRestoreFile) {
            setAutoRestoreState(null);
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("configPage.restoreConfirmButton")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              <span className="machine block break-all font-medium text-foreground">
                {autoRestoreState?.file}
              </span>
            </AlertDialogDescription>
          </AlertDialogHeader>
          {autoRestoreState && (
            <div className="space-y-3">
              {(status?.encrypted || autoRestoreState.error) && (
                <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <Label
                      htmlFor="auto-backup-restore-passphrase"
                      className="text-xs font-medium text-muted-foreground"
                    >
                      {t("configPage.restorePassphraseLabel")}
                    </Label>
                    <Input
                      id="auto-backup-restore-passphrase"
                      type="password"
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      className="machine text-base sm:text-sm"
                      value={autoRestoreState.passphrase}
                      onChange={(e) =>
                        setAutoRestoreState((prev) =>
                          prev ? { ...prev, passphrase: e.target.value } : prev,
                        )
                      }
                      placeholder={t("configPage.restorePassphrasePlaceholder")}
                    />
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={Boolean(previewingRestoreFile)}
                    className="cursor-pointer gap-1.5"
                    onClick={() =>
                      void runAutoRestoreDryRun(
                        autoRestoreState.file,
                        autoRestoreState.passphrase,
                      )
                    }
                  >
                    {previewingRestoreFile === autoRestoreState.file ? (
                      <LoaderCircle className="size-3.5 animate-spin" />
                    ) : (
                      <GitCompare className="size-3.5" />
                    )}
                    {t("configPage.restorePreviewButton")}
                  </Button>
                </div>
              )}
              {autoRestoreState.error && (
                <p className="text-xs break-words text-down">
                  {autoRestoreState.error}
                </p>
              )}
              {autoRestoreState.summary && (
                <div className="grid grid-cols-2 gap-2.5 rounded-md border border-border bg-surface-subtle/50 p-3 text-xs sm:grid-cols-3">
                  <div>
                    <div className="text-muted-foreground">
                      {t("configPage.restoreItemsAdded")}
                    </div>
                    <div className="figure font-medium text-ok">
                      {autoRestoreState.summary.items_added.toLocaleString()}
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">
                      {t("configPage.restoreItemsUpdated")}
                    </div>
                    <div className="figure font-medium text-warn">
                      {autoRestoreState.summary.items_updated.toLocaleString()}
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">
                      {t("configPage.restoreItemsRemoved")}
                    </div>
                    <div className="figure font-medium text-down">
                      {(
                        autoRestoreState.summary.items_removed ?? 0
                      ).toLocaleString()}
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">
                      {t("configPage.restoreItemsUnchanged")}
                    </div>
                    <div className="figure font-medium text-foreground">
                      {autoRestoreState.summary.items_unchanged.toLocaleString()}
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">
                      {t("configPage.restoreAcmeFiles")}
                    </div>
                    <div className="figure font-medium text-foreground">
                      {autoRestoreState.summary.acme_files_count.toLocaleString()}
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">
                      {t("configPage.restoreLocalCaFiles")}
                    </div>
                    <div className="figure font-medium text-foreground">
                      {(
                        autoRestoreState.summary.local_ca_files_count ?? 0
                      ).toLocaleString()}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}
          <AlertDialogFooter>
            <AlertDialogCancel
              className="cursor-pointer"
              disabled={Boolean(restoringFile)}
            >
              {t("cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="cursor-pointer"
              disabled={Boolean(restoringFile) || !autoRestoreState?.summary}
              onClick={(e) => {
                e.preventDefault();
                void handleConfirmAutoRestore();
              }}
            >
              {restoringFile && (
                <LoaderCircle className="mr-1.5 size-3.5 animate-spin" />
              )}
              {t("configPage.restoreConfirmButton")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <ConfigConflictDialog
        open={conflictOpen}
        onOpenChange={(open) => {
          if (!conflictBusy) {
            setConflictOpen(open);
          }
        }}
        conflict={conflictState?.detail || null}
        action="save"
        pendingPayload={conflictState?.localPayload}
        busy={conflictBusy}
        onReload={handleReloadConflict}
        onForce={handleForceConflict}
      />
    </>
  );
}

interface BackupDryRunSummary {
  dry_run?: boolean;
  applied?: boolean;
  categories_changed: string[] | number;
  items_added: number;
  items_updated: number;
  items_removed?: number;
  items_unchanged: number;
  acme_files_count: number;
  local_ca_files_count?: number;
  has_traffic_snapshot: boolean;
  restart_required?: boolean;
  left_for_restart?: string[];
}

function downloadTextFile(
  filename: string,
  content: string,
  mimeType = "text/plain;charset=utf-8",
) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

/**
 * Module scope, not inside Config: a component created during render is a new
 * type on every render, so React would unmount and remount the whole panel —
 * losing the <pre> scroll position on each keystroke in the import tab.
 */
function CodePanel({
  content,
  loading,
  downloadFilename,
  onCopy,
}: {
  content: string;
  loading?: boolean;
  downloadFilename?: string;
  onCopy?: () => Promise<boolean> | void;
}) {
  const { t } = useTranslation();
  const [copied, setCopied] = React.useState(false);
  const timerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const linesCount = content ? content.split("\n").length : 0;

  return (
    <Card className="relative flex min-h-0 flex-1 flex-col gap-0 overflow-hidden border-border py-0">
      <div className="flex shrink-0 items-center justify-between border-b border-border bg-surface-subtle px-4 py-1.5 text-xs text-muted-foreground">
        <span className="figure flex items-center gap-1.5">
          {loading && !content && (
            <LoaderCircle className="size-3.5 animate-spin" />
          )}
          {t("configPage.linesCount", { count: linesCount })}
        </span>
        <div className="flex items-center gap-1">
          {downloadFilename && content && (
            <Button
              className="h-7 cursor-pointer gap-1.5 px-2 text-xs"
              variant="ghost"
              size="sm"
              aria-label={t("configPage.download")}
              title={t("configPage.download")}
              onClick={(e) => {
                e.preventDefault();
                downloadTextFile(downloadFilename, content);
              }}
            >
              <Download className="h-3.5 w-3.5" />
            </Button>
          )}
          {onCopy && content && (
            <Button
              className="h-7 cursor-pointer gap-1.5 px-2 text-xs"
              variant="ghost"
              size="sm"
              aria-label={t("header.copy")}
              title={t("header.copy")}
              onClick={async (e) => {
                e.preventDefault();
                const ok = await onCopy();
                if (ok !== false) {
                  setCopied(true);
                  if (timerRef.current !== null) {
                    window.clearTimeout(timerRef.current);
                  }
                  timerRef.current = window.setTimeout(() => {
                    setCopied(false);
                  }, 1500);
                }
              }}
            >
              {copied ? (
                <Check className="h-3.5 w-3.5 text-ok" />
              ) : (
                <ClipboardCopy className="h-3.5 w-3.5" />
              )}
            </Button>
          )}
        </div>
      </div>
      <CardContent className="min-h-0 flex-1 overflow-hidden p-0">
        {loading && !content ? (
          <div className="h-full min-h-[min(50dvh,420px)] overflow-auto overscroll-contain p-5">
            <Loading />
          </div>
        ) : (
          <pre className="h-full min-h-[min(50dvh,420px)] overflow-auto overscroll-contain p-4 font-mono text-[13px] leading-relaxed break-words whitespace-pre-wrap sm:text-sm">
            {content || <span className="text-muted-foreground">—</span>}
          </pre>
        )}
      </CardContent>
    </Card>
  );
}

export default function Config() {
  const { t } = useTranslation();
  const [searchParams, setSearchParams] = useSearchParams();
  const [importing, setImporting] = React.useState(false);
  const [previewingImport, setPreviewingImport] = React.useState(false);
  const [converting, setConverting] = React.useState(false);
  const [sourceText, setSourceText] = React.useState("");
  const [uploadedFiles, setUploadedFiles] = React.useState<
    Record<string, string>
  >({});
  const [convertWarnings, setConvertWarnings] = React.useState<string[]>([]);
  const [importText, setImportText] = React.useState("");

  const [importDiffResult, setImportDiffResult] =
    React.useState<ConfigDiffResult | null>(null);
  const [importDiffOpen, setImportDiffOpen] = React.useState(false);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const folderInputRef = React.useRef<HTMLInputElement | null>(null);

  const [snapshots, setSnapshots] = React.useState<ConfigSnapshotItem[]>([]);
  const [loadingSnapshots, setLoadingSnapshots] = React.useState(true);
  const [creatingSnapshot, setCreatingSnapshot] = React.useState(false);
  const [snapshotRemark, setSnapshotRemark] = React.useState("");
  const [expandedSnapshotId, setExpandedSnapshotId] = React.useState<
    string | null
  >(null);
  const [copiedSnapshotId, setCopiedSnapshotId] = React.useState<string | null>(
    null,
  );
  const [previewingSnapshotId, setPreviewingSnapshotId] = React.useState<
    string | null
  >(null);
  const [rollbackSnapshot, setRollbackSnapshot] =
    React.useState<ConfigSnapshotItem | null>(null);
  const [rollbackDiffResult, setRollbackDiffResult] =
    React.useState<ConfigDiffResult | null>(null);
  const [rollbackDiffOpen, setRollbackDiffOpen] = React.useState(false);
  const [rollingBack, setRollingBack] = React.useState(false);
  const snapshotCopyTimerRef = React.useRef<number | null>(null);

  // Full Backup & Restore state
  const [backupPassphrase, setBackupPassphrase] = React.useState("");
  const [exportingBackup, setExportingBackup] = React.useState(false);
  const [restorePassphrase, setRestorePassphrase] = React.useState("");
  const [restoreFileName, setRestoreFileName] = React.useState("");
  const [restorePayload, setRestorePayload] = React.useState<unknown>(null);
  const [previewingRestore, setPreviewingRestore] = React.useState(false);
  const [restoreDiff, setRestoreDiff] =
    React.useState<BackupDryRunSummary | null>(null);
  const [restoringBackup, setRestoringBackup] = React.useState(false);
  const restoreFileInputRef = React.useRef<HTMLInputElement | null>(null);
  const backupCardRef = React.useRef<HTMLDivElement | null>(null);

  React.useEffect(() => {
    return () => {
      if (snapshotCopyTimerRef.current !== null) {
        window.clearTimeout(snapshotCopyTimerRef.current);
      }
    };
  }, []);

  // An import replaces the configuration: not for an account that may
  // only look.
  const [basicInfo, restartProcess, fetchBasicInfo] = useBasicState(
    useShallow((state) => [state.data, state.restart, state.fetch]),
  );
  const readOnly = basicInfo.read_only;
  const validTabs: ConfigTabValue[] = readOnly
    ? ["original", "full", "hcl", "kdl", "snapshots", "backup"]
    : ["original", "full", "hcl", "kdl", "snapshots", "import", "backup"];
  const tabParam = searchParams.get("tab") as ConfigTabValue | null;
  const activeTab: ConfigTabValue =
    tabParam && validTabs.includes(tabParam) ? tabParam : "original";

  React.useEffect(() => {
    if (activeTab === "backup") {
      backupCardRef.current?.scrollIntoView({ block: "nearest" });
      backupCardRef.current?.focus({ preventScroll: true });
    }
  }, [activeTab]);
  const setActiveTab = React.useCallback(
    (next: ConfigTabValue) => {
      setSearchParams(
        (prev) => {
          const updated = new URLSearchParams(prev);
          updated.set("tab", next);
          return updated;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  const validFormats: ImportSourceFormat[] = [
    "toml",
    "hcl",
    "kdl",
    "nginx",
    "caddy",
  ];
  const formatParam = searchParams.get("format") as ImportSourceFormat | null;
  const importFormat: ImportSourceFormat =
    formatParam && validFormats.includes(formatParam) ? formatParam : "toml";
  const setImportFormat = React.useCallback(
    (next: ImportSourceFormat) => {
      setSearchParams(
        (prev) => {
          const updated = new URLSearchParams(prev);
          updated.set("format", next);
          return updated;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );
  const [
    configData,
    configVersion,
    reloadLatest,
    getCertificateInfos,
    fetchFullConfig,
    importToml,
    previewImportDiff,
    recordDiffResult,
    markPendingRestart,
    clearPendingRestart,
    getSnapshots,
    createSnapshot,
    fullToml,
    originalToml,
    hcl,
    kdl,
  ] = useConfigState(
    useShallow((state) => [
      state.data,
      state.version,
      state.reloadLatest,
      state.getCertificateInfos,
      state.fetchFullConfig,
      state.importToml,
      state.previewImportDiff,
      state.recordDiffResult,
      state.markPendingRestart,
      state.clearPendingRestart,
      state.getSnapshots,
      state.createSnapshot,
      state.fullToml,
      state.originalToml,
      state.hcl,
      state.kdl,
    ]),
  );
  const [loadingFullConfig, setLoadingFullConfig] = React.useState(
    () => !originalToml && !fullToml && !hcl && !kdl,
  );

  const loadSnapshots = React.useCallback(async () => {
    setLoadingSnapshots(true);
    try {
      const list = await getSnapshots();
      setSnapshots(list);
    } catch (err) {
      toast.error(t("fetchFail"), {
        description: formatError(err),
      });
    } finally {
      setLoadingSnapshots(false);
    }
  }, [getSnapshots, t]);

  const refreshAfterRestore = async () => {
    await reloadLatest();
    await getCertificateInfos().catch(() => undefined);
    await fetchFullConfig();
    await loadSnapshots();
  };

  useAsync(async () => {
    await Promise.all([
      (async () => {
        try {
          await fetchFullConfig();
        } catch (err) {
          toast.error(t("fetchFail"), {
            description: formatError(err),
          });
        } finally {
          setLoadingFullConfig(false);
        }
      })(),
      loadSnapshots(),
    ]);
  }, []);

  const copyContent = async (value: string) => {
    const ok = await copyToClipboard(value);
    if (ok) {
      toast.success(t("copyConfigSuccess"));
    } else {
      toast.error(t("copyConfigFail"));
    }
    return ok;
  };
  const copyToml = () => copyContent(originalToml);
  const copyFullToml = () => copyContent(fullToml);
  const copyHcl = () => copyContent(hcl);
  const copyKdl = () => copyContent(kdl);

  const hasLoadedConfig = Boolean(originalToml || fullToml || hcl || kdl);
  const handleExportBundle = () => {
    const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
    const bundle = {
      version: 1,
      exported_at: new Date().toISOString(),
      original_toml: originalToml,
      full_toml: fullToml,
      hcl,
      kdl,
    };
    downloadTextFile(
      `pingap-snapshot-${timestamp}.json`,
      JSON.stringify(bundle, null, 2),
      "application/json;charset=utf-8",
    );
  };

  const handleConvertConfig = async () => {
    if (converting || !sourceText.trim()) {
      return;
    }
    setConverting(true);
    try {
      const res = await request.post<{ toml: string; warnings: string[] }>(
        "/convert-config",
        {
          format: importFormat === "caddy" ? "caddyfile" : importFormat,
          content: sourceText,
          files:
            Object.keys(uploadedFiles).length > 0 ? uploadedFiles : undefined,
        },
      );
      setImportText(res.data.toml || "");
      setConvertWarnings(res.data.warnings || []);
    } catch (err) {
      toast.error(t("configPage.convertFail"), {
        description: formatError(err),
      });
    } finally {
      setConverting(false);
    }
  };

  const effectiveImportFormat: "toml" | "hcl" | "kdl" =
    importFormat === "nginx" || importFormat === "caddy"
      ? "toml"
      : importFormat;

  const handlePreviewImportDiff = async () => {
    if (previewingImport || importing) {
      return;
    }
    const trimmed = importText.trim();
    if (!trimmed) {
      toast.error(t("importFail"), {
        description: t("importEmpty"),
      });
      return;
    }
    setPreviewingImport(true);
    try {
      const result = await previewImportDiff(trimmed, effectiveImportFormat);
      setImportDiffResult(result);
      setImportDiffOpen(true);
    } catch (err) {
      toast.error(t("diffDialog.previewFail"), {
        description: formatError(err),
      });
    } finally {
      setPreviewingImport(false);
    }
  };

  const [autoBackupDirty, setAutoBackupDirty] = React.useState(false);
  const importDirty =
    !readOnly && (importText.trim().length > 0 || sourceText.trim().length > 0);
  const pageDirty = importDirty || autoBackupDirty;
  const leavingImportRef = React.useRef(false);

  React.useEffect(() => {
    if (!pageDirty) {
      return;
    }
    const confirmClose = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", confirmClose);
    return () => window.removeEventListener("beforeunload", confirmClose);
  }, [pageDirty]);

  const blocker = useBlocker(
    ({ currentLocation, nextLocation }) =>
      pageDirty &&
      !leavingImportRef.current &&
      currentLocation.pathname !== nextLocation.pathname,
  );

  const [loadingCurrentImport, setLoadingCurrentImport] = React.useState(false);

  const handleLoadCurrentConfig = async () => {
    if (
      loadingCurrentImport ||
      (importFormat !== "toml" &&
        importFormat !== "hcl" &&
        importFormat !== "kdl")
    ) {
      return;
    }
    const pickText = (state: {
      originalToml: string;
      hcl: string;
      kdl: string;
    }) => {
      if (importFormat === "hcl") {
        return state.hcl;
      }
      if (importFormat === "kdl") {
        return state.kdl;
      }
      return state.originalToml;
    };
    let nextText = pickText(useConfigState.getState());
    if (!nextText) {
      setLoadingCurrentImport(true);
      try {
        await fetchFullConfig();
        nextText = pickText(useConfigState.getState());
      } catch (err) {
        toast.error(t("fetchFail"), {
          description: formatError(err),
        });
        return;
      } finally {
        setLoadingCurrentImport(false);
      }
    }
    if (!nextText) {
      return;
    }
    setUploadedFiles({});
    setConvertWarnings([]);
    setImportText(nextText);
    toast.success(
      t("configPage.loadedCurrentConfig", {
        format: importFormat.toUpperCase(),
      }),
    );
  };

  const handleConfirmImport = async () => {
    if (importing) {
      return;
    }
    const trimmed = importText.trim();
    if (!trimmed) {
      toast.error(t("importFail"), {
        description: t("importEmpty"),
      });
      return;
    }
    setImporting(true);
    leavingImportRef.current = true;
    try {
      const diffForRestart =
        importDiffResult ??
        (await previewImportDiff(trimmed, effectiveImportFormat).catch(
          () => null,
        ));
      await importToml(trimmed, effectiveImportFormat);
      const needsRestart = recordDiffResult(diffForRestart);
      setImportDiffOpen(false);
      setImportDiffResult(null);
      setImportText("");
      setSourceText("");
      setUploadedFiles({});
      setConvertWarnings([]);
      await refreshAfterRestore().catch(() => undefined);
      setActiveTab("original");
      if (needsRestart) {
        showConfigRestartWarningToast({
          t,
          items: diffForRestart?.left_for_restart || [],
          readOnly,
          restartUnsupported: basicInfo.restart_unsupported,
          restartProcess,
          fetchBasicInfo,
          clearPendingRestart,
        });
      } else {
        toast.success(t("importSuccess"), {
          description: t("importSuccessDescription"),
        });
      }
    } catch (err) {
      toast.error(t("importFail"), {
        description: formatError(err),
      });
    } finally {
      leavingImportRef.current = false;
      setImporting(false);
    }
  };

  const isIgnoredImportPath = (relPath: string, hasEnabledDirs: boolean) => {
    const normalized = relPath.replace(/\\/g, "/");
    const segments = normalized.split("/").filter(Boolean);
    const fileName = segments[segments.length - 1] || "";
    const lowerName = fileName.toLowerCase();
    if (!fileName) {
      return true;
    }
    if (
      hasEnabledDirs &&
      segments.some(
        (seg) => seg === "sites-available" || seg === "modules-available",
      )
    ) {
      return true;
    }
    if (segments.some((seg) => seg.startsWith(".") && seg !== ".htpasswd")) {
      return true;
    }
    if (
      [
        "mime.types",
        "fastcgi_params",
        "fastcgi.conf",
        "uwsgi_params",
        "scgi_params",
        "koi-utf",
        "koi-win",
        "win-utf",
      ].includes(lowerName)
    ) {
      return true;
    }
    const ignoredSuffixes = [
      "~",
      ".bak",
      ".old",
      ".orig",
      ".swp",
      ".swo",
      ".save",
      ".sample",
      ".default",
      ".pem",
      ".crt",
      ".cer",
      ".key",
      ".der",
      ".pfx",
      ".p12",
      ".csr",
      ".srl",
      ".crl",
      ".log",
      ".pid",
      ".sock",
      ".html",
      ".htm",
      ".png",
      ".jpg",
      ".jpeg",
      ".gif",
      ".webp",
      ".ico",
      ".svg",
      ".woff",
      ".woff2",
    ];
    return ignoredSuffixes.some((suffix) => lowerName.endsWith(suffix));
  };

  const handleLoadImportFiles = async (
    e: React.ChangeEvent<HTMLInputElement>,
    fromFolder = false,
  ) => {
    const picked = Array.from(e.target.files ?? []);
    e.target.value = "";
    if (picked.length === 0) {
      return;
    }
    try {
      setConvertWarnings([]);
      if (!fromFolder && picked.length === 1) {
        setUploadedFiles({});
        const file = picked[0];
        const content = await file.text();
        const lowerName = file.name.toLowerCase();

        if (lowerName.endsWith(".json")) {
          const parsed = JSON.parse(content) as {
            original_toml?: unknown;
            full_toml?: unknown;
            toml?: unknown;
          };
          const extracted =
            (typeof parsed.original_toml === "string" && parsed.original_toml) ||
            (typeof parsed.full_toml === "string" && parsed.full_toml) ||
            (typeof parsed.toml === "string" && parsed.toml) ||
            "";
          if (!extracted.trim()) {
            throw new Error(
              "JSON bundle does not contain original_toml, full_toml, or toml.",
            );
          }
          setImportFormat("toml");
          setImportText(extracted);
          return;
        }
        if (lowerName.endsWith(".hcl")) {
          setImportFormat("hcl");
          setImportText(content);
          return;
        }
        if (lowerName.endsWith(".kdl")) {
          setImportFormat("kdl");
          setImportText(content);
          return;
        }
        if (lowerName.endsWith(".toml")) {
          setImportFormat("toml");
          setImportText(content);
          return;
        }
        if (lowerName.endsWith(".conf") || lowerName.includes("nginx")) {
          setImportFormat("nginx");
          setSourceText(content);
          setImportText("");
          return;
        }
        if (lowerName.includes("caddy")) {
          setImportFormat("caddy");
          setSourceText(content);
          setImportText("");
          return;
        }
        if (importFormat === "nginx" || importFormat === "caddy") {
          setSourceText(content);
        } else {
          setImportText(content);
        }
        return;
      }

      const rawPaths = picked.map((f) => {
        const rel = (f as File & { webkitRelativePath?: string })
          .webkitRelativePath;
        if (!rel) {
          return f.name;
        }
        const slash = rel.indexOf("/");
        return slash >= 0 ? rel.slice(slash + 1) : rel;
      });
      const hasEnabledDirs = rawPaths.some(
        (p) => p.includes("sites-enabled/") || p.includes("modules-enabled/"),
      );
      const filesMap: Record<string, string> = {};
      for (let i = 0; i < picked.length; i += 1) {
        const relPath = rawPaths[i];
        if (!relPath || isIgnoredImportPath(relPath, hasEnabledDirs)) {
          continue;
        }
        filesMap[relPath] = await picked[i].text();
      }
      const keys = Object.keys(filesMap).sort();
      if (keys.length === 0) {
        throw new Error("No readable configuration files found.");
      }
      setUploadedFiles(filesMap);
      setImportText("");
      if (keys.includes("nginx.conf")) {
        setImportFormat("nginx");
        setSourceText(filesMap["nginx.conf"]);
        return;
      }
      if (keys.includes("Caddyfile")) {
        setImportFormat("caddy");
        setSourceText(filesMap["Caddyfile"]);
        return;
      }
      const hasCaddy = keys.some(
        (k) =>
          k.toLowerCase().includes("caddy") ||
          k.toLowerCase().endsWith(".caddy"),
      );
      setImportFormat(hasCaddy ? "caddy" : "nginx");
      const combined = keys
        .filter((k) => !k.endsWith(".htpasswd") && !k.endsWith(".passwd"))
        .map((k) => `# --- ${k} ---\n${filesMap[k]}`)
        .join("\n\n");
      setSourceText(combined);
    } catch (err) {
      toast.error(t("configPage.loadFileFail"), {
        description: formatError(err),
      });
    }
  };

  const handleCreateSnapshot = async () => {
    if (creatingSnapshot || readOnly) {
      return;
    }
    setCreatingSnapshot(true);
    try {
      await createSnapshot(snapshotRemark.trim() || undefined);
      setSnapshotRemark("");
      await loadSnapshots();
      toast.success(t("configPage.snapshotCreated"));
    } catch (err) {
      toast.error(t("configPage.snapshotCreateFail"), {
        description: formatError(err),
      });
    } finally {
      setCreatingSnapshot(false);
    }
  };

  const handlePreviewRollback = async (snap: ConfigSnapshotItem) => {
    if (previewingSnapshotId || rollingBack) {
      return;
    }
    setPreviewingSnapshotId(snap.id);
    try {
      const diff = await previewImportDiff(snap.toml, "toml");
      setRollbackSnapshot(snap);
      setRollbackDiffResult(diff);
      setRollbackDiffOpen(true);
    } catch (err) {
      toast.error(t("diffDialog.previewFail"), {
        description: formatError(err),
      });
    } finally {
      setPreviewingSnapshotId(null);
    }
  };

  const handleConfirmRollback = async () => {
    if (!rollbackSnapshot || rollingBack) {
      return;
    }
    setRollingBack(true);
    try {
      const diffForRestart =
        rollbackDiffResult ??
        (await previewImportDiff(rollbackSnapshot.toml, "toml").catch(
          () => null,
        ));
      await importToml(rollbackSnapshot.toml, "toml");
      const needsRestart = recordDiffResult(diffForRestart);
      await fetchFullConfig();
      await loadSnapshots();
      setRollbackDiffOpen(false);
      setRollbackSnapshot(null);
      setRollbackDiffResult(null);
      if (needsRestart) {
        showConfigRestartWarningToast({
          t,
          items: diffForRestart?.left_for_restart || [],
          readOnly,
          restartUnsupported: basicInfo.restart_unsupported,
          restartProcess,
          fetchBasicInfo,
          clearPendingRestart,
        });
      } else {
        toast.success(t("configPage.snapshotRollbackSuccess"));
      }
    } catch (err) {
      toast.error(t("importFail"), {
        description: formatError(err),
      });
    } finally {
      setRollingBack(false);
    }
  };

  const snapshotSourceLabel = (source: string) => {
    switch (source) {
      case "manual":
        return t("configPage.snapshotSourceManual");
      case "before_update":
        return t("configPage.snapshotSourceBeforeUpdate");
      case "before_delete":
        return t("configPage.snapshotSourceBeforeDelete");
      case "before_import":
        return t("configPage.snapshotSourceBeforeImport");
      case "before_quick_site":
        return t("configPage.snapshotSourceBeforeQuickSite");
      case "before_preset":
        return t("configPage.snapshotSourceBeforePreset");
      case "before_restore":
        return t("configPage.snapshotSourceBeforeRestore");
      case "before_batch":
        return t("configPage.snapshotSourceBeforeBatch");
      default:
        return source;
    }
  };

  const handleExportFullBackup = async () => {
    if (readOnly || exportingBackup) {
      return;
    }
    setExportingBackup(true);
    const toastId = toast.loading(t("configPage.backupExporting"));
    try {
      const res = await request.post<unknown>("/backup", {
        passphrase: backupPassphrase || undefined,
      });
      const content =
        typeof res.data === "string"
          ? res.data
          : JSON.stringify(res.data, null, 2);
      const rawName = (configData.basic?.name || "pingap")
        .trim()
        .replace(/[^a-zA-Z0-9._-]+/g, "-");
      const prefix = rawName || "pingap";
      downloadTextFile(
        `${prefix}-pingap-backup.json`,
        content,
        "application/json;charset=utf-8",
      );
      recordStoredLastBackupAt();
      toast.success(t("configPage.backupExportSuccess"), { id: toastId });
    } catch (err) {
      toast.error(t("configPage.backupExportFail"), {
        id: toastId,
        description: formatError(err),
      });
    } finally {
      setExportingBackup(false);
    }
  };

  const runRestoreDryRun = async (
    payload: unknown,
    passphraseValue: string,
  ) => {
    if (readOnly || previewingRestore || !payload) {
      return;
    }
    setPreviewingRestore(true);
    try {
      const res = await request.post<BackupDryRunSummary>(
        "/restore?dry_run=1",
        {
          backup: payload,
          passphrase: passphraseValue || undefined,
        },
      );
      setRestoreDiff(res.data);
    } catch (err) {
      setRestoreDiff(null);
      toast.error(t("configPage.restorePreviewFail"), {
        description: formatError(err),
      });
    } finally {
      setPreviewingRestore(false);
    }
  };

  const handlePickBackupFile = async (
    e: React.ChangeEvent<HTMLInputElement>,
  ) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) {
      return;
    }
    try {
      const raw = await file.text();
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      setRestoreFileName(file.name);
      setRestorePayload(parsed);
      setRestoreDiff(null);
      if (!parsed.encrypted) {
        await runRestoreDryRun(parsed, restorePassphrase);
      }
    } catch (err) {
      toast.error(t("configPage.loadFileFail"), {
        description: formatError(err),
      });
    }
  };

  const handleConfirmRestoreBackup = async () => {
    if (readOnly || restoringBackup || !restorePayload) {
      return;
    }
    setRestoringBackup(true);
    const toastId = toast.loading(t("configPage.restoring"));
    try {
      const res = await request.post<BackupDryRunSummary>("/restore", {
        backup: restorePayload,
        passphrase: restorePassphrase || undefined,
      });
      const summary = res.data ?? restoreDiff;
      const backupRestart = getBackupRestartState(summary);
      if (backupRestart.restartRequired) {
        markPendingRestart(backupRestart.items);
      }
      await refreshAfterRestore();
      setRestoreDiff(null);
      setRestorePayload(null);
      setRestoreFileName("");
      setRestorePassphrase("");
      if (backupRestart.restartRequired) {
        showConfigRestartWarningToast({
          t,
          items: backupRestart.items,
          readOnly,
          restartUnsupported: basicInfo.restart_unsupported,
          restartProcess,
          fetchBasicInfo,
          clearPendingRestart,
          toastId,
        });
      } else {
        toast.success(t("configPage.restoreSuccess"), { id: toastId });
      }
    } catch (err) {
      toast.error(t("configPage.restoreFail"), {
        id: toastId,
        description: formatError(err),
      });
    } finally {
      setRestoringBackup(false);
    }
  };

  const different = fullToml !== originalToml;

  const nativeFormatPlaceholder =
    importFormat === "hcl"
      ? t("configPage.hclPlaceholder")
      : importFormat === "kdl"
        ? t("configPage.kdlPlaceholder")
        : t("configPage.tomlPlaceholder");

  // Absolute fill: keeps TabsList out of the scroll region so it never scrolls away.
  const panelClass =
    "mt-0 absolute inset-0 flex flex-col data-[state=inactive]:hidden";

  return (
    <PageShell
      title={t("tomlTitle")}
      description={t("tomlDescription")}
      fill
      actions={
        hasLoadedConfig ? (
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="cursor-pointer gap-1.5"
            onClick={handleExportBundle}
          >
            <Download className="h-3.5 w-3.5" />
            {t("configPage.downloadBundle")}
          </Button>
        ) : undefined
      }
    >
      <Tabs
        value={activeTab}
        onValueChange={(value) => {
          const nextTab = value as ConfigTabValue;
          setActiveTab(nextTab);
          if (nextTab === "snapshots") {
            void loadSnapshots();
          }
        }}
        className="flex min-h-0 flex-1 flex-col overflow-hidden"
      >
        <TabsList className="mb-3 grid h-auto w-full shrink-0 grid-cols-2 gap-1 sm:flex sm:h-auto sm:w-fit sm:max-w-full sm:flex-wrap">
          <TabsTrigger
            value="original"
            title={t("original")}
            className="min-w-0 max-w-full cursor-pointer px-2 text-xs sm:flex-none sm:px-3.5 sm:text-[13px]"
          >
            <span className="max-sm:min-w-0 max-sm:truncate">
              {t("original")}
            </span>
          </TabsTrigger>
          {different && (
            <TabsTrigger
              value="full"
              title={t("full")}
              className="min-w-0 max-w-full cursor-pointer gap-1.5 px-2 text-xs sm:flex-none sm:px-3.5 sm:text-[13px]"
            >
              <span className="max-sm:min-w-0 max-sm:truncate">
                {t("full")}
              </span>
              <span
                className="size-1.5 shrink-0 rounded-full bg-warn"
                title={t("configDiffHint")}
                aria-label={t("configDiffHint")}
              />
            </TabsTrigger>
          )}
          <TabsTrigger
            value="hcl"
            title="HCL"
            className="min-w-0 max-w-full cursor-pointer px-2 text-xs sm:flex-none sm:px-3.5 sm:text-[13px]"
          >
            <span className="max-sm:min-w-0 max-sm:truncate">HCL</span>
          </TabsTrigger>
          <TabsTrigger
            value="kdl"
            title={t("configPage.kdl")}
            className="min-w-0 max-w-full cursor-pointer px-2 text-xs sm:flex-none sm:px-3.5 sm:text-[13px]"
          >
            <span className="max-sm:min-w-0 max-sm:truncate">
              {t("configPage.kdl")}
            </span>
          </TabsTrigger>
          <TabsTrigger
            value="snapshots"
            title={t("configPage.snapshots")}
            className="min-w-0 max-w-full cursor-pointer gap-1.5 px-2 text-xs sm:flex-none sm:px-3.5 sm:text-[13px]"
          >
            <span className="max-sm:min-w-0 max-sm:truncate">
              {t("configPage.snapshots")}
            </span>
            {snapshots.length > 0 && (
              <span className="figure shrink-0 rounded bg-muted px-1.5 text-[11px] text-muted-foreground">
                {snapshots.length}
              </span>
            )}
          </TabsTrigger>
          {!readOnly && (
            <TabsTrigger
              value="import"
              title={t("import")}
              className="min-w-0 max-w-full cursor-pointer px-2 text-xs sm:flex-none sm:px-3.5 sm:text-[13px]"
            >
              <span className="max-sm:min-w-0 max-sm:truncate">
                {t("import")}
              </span>
            </TabsTrigger>
          )}
          <TabsTrigger
            value="backup"
            title={t("configPage.backupTab")}
            className="min-w-0 max-w-full cursor-pointer px-2 text-xs sm:flex-none sm:px-3.5 sm:text-[13px]"
          >
            <span className="max-sm:min-w-0 max-sm:truncate">
              {t("configPage.backupTab")}
            </span>
          </TabsTrigger>
        </TabsList>

        {/* Fill remaining height under tabs; only the panel body scrolls */}
        <div className="relative min-h-0 flex-1">
          <TabsContent value="full" className={panelClass}>
            <CodePanel
              content={fullToml}
              loading={loadingFullConfig}
              downloadFilename="pingap-full.toml"
              onCopy={copyFullToml}
            />
          </TabsContent>
          <TabsContent value="original" className={panelClass}>
            <CodePanel
              content={originalToml}
              loading={loadingFullConfig}
              downloadFilename="pingap-original.toml"
              onCopy={copyToml}
            />
          </TabsContent>
          <TabsContent value="hcl" className={panelClass}>
            <CodePanel
              content={hcl}
              loading={loadingFullConfig}
              downloadFilename="pingap.hcl"
              onCopy={copyHcl}
            />
          </TabsContent>
          <TabsContent value="kdl" className={panelClass}>
            <CodePanel
              content={kdl}
              loading={loadingFullConfig}
              downloadFilename="pingap.kdl"
              onCopy={copyKdl}
            />
          </TabsContent>
          <TabsContent value="snapshots" className={panelClass}>
            <Card className="flex h-full min-h-0 flex-col gap-0 overflow-hidden border-border py-0">
              <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border bg-surface-subtle px-4 py-3">
                {!readOnly && (
                  <>
                    <Input
                      className="h-9 w-full min-w-[200px] text-base sm:h-8 sm:w-64 sm:text-sm md:w-80"
                      placeholder={t("configPage.snapshotRemarkPlaceholder")}
                      value={snapshotRemark}
                      onChange={(e) => setSnapshotRemark(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          void handleCreateSnapshot();
                        }
                      }}
                    />
                    <Button
                      type="button"
                      size="sm"
                      className="h-8 cursor-pointer gap-1.5"
                      disabled={creatingSnapshot}
                      onClick={() => {
                        void handleCreateSnapshot();
                      }}
                    >
                      {creatingSnapshot ? (
                        <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Camera className="h-3.5 w-3.5" />
                      )}
                      {t("configPage.snapshotCreate")}
                    </Button>
                  </>
                )}
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="ml-auto h-8 cursor-pointer gap-1.5"
                  disabled={loadingSnapshots}
                  onClick={() => {
                    void loadSnapshots();
                  }}
                >
                  <RefreshCw
                    className={cn(
                      "h-3.5 w-3.5",
                      loadingSnapshots && "animate-spin",
                    )}
                  />
                  {t("diagnostics.refresh")}
                </Button>
              </div>
              <CardContent className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-4">
                {loadingSnapshots && snapshots.length === 0 ? (
                  <Loading className="mt-4" />
                ) : snapshots.length === 0 ? (
                  <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border bg-muted/20 px-4 py-12 text-center">
                    <p className="max-w-md text-sm text-muted-foreground">
                      {t("configPage.snapshotEmpty")}
                    </p>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {snapshots.map((snap) => {
                      const isExpanded = expandedSnapshotId === snap.id;
                      const isCopied = copiedSnapshotId === snap.id;
                      const isPreviewing = previewingSnapshotId === snap.id;
                      return (
                        <div
                          key={snap.id}
                          className="rounded-lg border border-border bg-card p-4"
                        >
                          <div className="flex flex-col gap-2.5 sm:flex-row sm:items-start sm:justify-between">
                            <div className="min-w-0 flex-1 space-y-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="figure text-sm font-medium">
                                  {new Date(
                                    snap.created_at * 1000,
                                  ).toLocaleString()}
                                </span>
                                <Badge
                                  variant="outline"
                                  className="font-normal"
                                >
                                  {snapshotSourceLabel(snap.source)}
                                </Badge>
                                <span className="machine rounded bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">
                                  {snap.hash}
                                </span>
                                <span className="figure text-xs text-muted-foreground">
                                  {t("configPage.linesCount", {
                                    count: snap.lines,
                                  })}
                                </span>
                              </div>
                              <div className="machine min-w-0 break-all text-xs text-muted-foreground">
                                {snap.id}
                              </div>
                              {snap.remark && (
                                <p className="mt-0.5 break-words text-xs text-muted-foreground">
                                  {snap.remark}
                                </p>
                              )}
                            </div>
                            <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                              <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                className="h-7 cursor-pointer gap-1 px-2 text-xs"
                                onClick={() => {
                                  setExpandedSnapshotId(
                                    isExpanded ? null : snap.id,
                                  );
                                }}
                              >
                                {isExpanded ? (
                                  <ChevronUp className="h-3.5 w-3.5" />
                                ) : (
                                  <ChevronDown className="h-3.5 w-3.5" />
                                )}
                                {isExpanded
                                  ? t("configPage.hideContent")
                                  : t("configPage.showContent")}
                              </Button>
                              <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                className="h-7 cursor-pointer px-2 text-xs"
                                aria-label={t("header.copy")}
                                title={t("header.copy")}
                                onClick={async () => {
                                  const ok = await copyContent(snap.toml);
                                  if (ok) {
                                    setCopiedSnapshotId(snap.id);
                                    if (snapshotCopyTimerRef.current !== null) {
                                      window.clearTimeout(
                                        snapshotCopyTimerRef.current,
                                      );
                                    }
                                    snapshotCopyTimerRef.current =
                                      window.setTimeout(() => {
                                        setCopiedSnapshotId(null);
                                      }, 1500);
                                  }
                                }}
                              >
                                {isCopied ? (
                                  <Check className="h-3.5 w-3.5 text-ok" />
                                ) : (
                                  <ClipboardCopy className="h-3.5 w-3.5" />
                                )}
                              </Button>
                              <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                className="h-7 cursor-pointer px-2 text-xs"
                                aria-label={t("configPage.download")}
                                title={t("configPage.download")}
                                onClick={() => {
                                  downloadTextFile(
                                    `pingap-snapshot-${snap.id}.toml`,
                                    snap.toml,
                                  );
                                }}
                              >
                                <Download className="h-3.5 w-3.5" />
                              </Button>
                              {!readOnly && (
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  className="h-7 cursor-pointer gap-1.5 px-2.5 text-xs"
                                  disabled={
                                    Boolean(previewingSnapshotId) || rollingBack
                                  }
                                  onClick={() => {
                                    void handlePreviewRollback(snap);
                                  }}
                                >
                                  {isPreviewing ? (
                                    <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                                  ) : (
                                    <RotateCcw className="h-3.5 w-3.5" />
                                  )}
                                  {t("configPage.snapshotRollback")}
                                </Button>
                              )}
                            </div>
                          </div>
                          {isExpanded && (
                            <pre className="machine mt-3 max-h-64 overflow-auto overscroll-contain rounded-md border border-border bg-muted/30 p-3 text-xs leading-relaxed whitespace-pre-wrap">
                              {snap.toml}
                            </pre>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>
          <TabsContent value="import" className={panelClass}>
            <Card className="flex h-full min-h-0 flex-col overflow-hidden border-border">
              <CardHeader className="flex shrink-0 flex-row flex-wrap items-center justify-between gap-3 border-b px-4 py-2.5 sm:px-5">
                <CardTitle className="region-label">{t("import")}</CardTitle>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    ref={fileInputRef}
                    type="file"
                    multiple
                    accept=".toml,.hcl,.kdl,.json,.conf,.txt,.caddy"
                    className="hidden"
                    onChange={(e) => {
                      void handleLoadImportFiles(e, false);
                    }}
                  />
                  <input
                    ref={(el) => {
                      folderInputRef.current = el;
                      if (el) {
                        el.setAttribute("webkitdirectory", "");
                      }
                    }}
                    type="file"
                    multiple
                    className="hidden"
                    onChange={(e) => {
                      void handleLoadImportFiles(e, true);
                    }}
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-8 cursor-pointer gap-1.5 text-xs"
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <FileUp className="h-3.5 w-3.5" />
                    {t("configPage.loadFile")}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-8 cursor-pointer gap-1.5 text-xs"
                    onClick={() => folderInputRef.current?.click()}
                  >
                    <Folder className="h-3.5 w-3.5" />
                    {t("configPage.loadFolder")}
                  </Button>
                  {(importFormat === "toml" ||
                    importFormat === "hcl" ||
                    importFormat === "kdl") && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-8 cursor-pointer gap-1.5 text-xs"
                      disabled={loadingCurrentImport}
                      onClick={() => {
                        void handleLoadCurrentConfig();
                      }}
                    >
                      {loadingCurrentImport ? (
                        <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Download className="h-3.5 w-3.5" />
                      )}
                      {t("configPage.loadCurrentConfig")}
                    </Button>
                  )}
                  <Label className="text-xs text-muted-foreground">
                    {t("configPage.importFormat")}
                  </Label>
                  <Select
                    value={importFormat}
                    onValueChange={(value) => {
                      const fmt = value as ImportSourceFormat;
                      setImportFormat(fmt);
                      setConvertWarnings([]);
                      if (fmt === "toml" || fmt === "hcl" || fmt === "kdl") {
                        setUploadedFiles({});
                      }
                    }}
                  >
                    <SelectTrigger className="h-8 w-44 cursor-pointer text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="toml">Pingap TOML</SelectItem>
                      <SelectItem value="hcl">Pingap HCL</SelectItem>
                      <SelectItem value="kdl">Pingap KDL</SelectItem>
                      <SelectItem value="nginx">Nginx (nginx.conf)</SelectItem>
                      <SelectItem value="caddy">Caddyfile</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </CardHeader>
              <CardContent className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto overscroll-contain p-4 sm:p-5 lg:overflow-hidden">
                {importFormat === "toml" ||
                importFormat === "hcl" ||
                importFormat === "kdl" ? (
                  <Textarea
                    autoFocus
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    className="min-h-[160px] flex-1 resize-none font-mono text-base sm:text-sm lg:min-h-0"
                    placeholder={nativeFormatPlaceholder}
                    value={importText}
                    onChange={(e) => {
                      setImportText(e.target.value);
                    }}
                  />
                ) : (
                  <div className="grid shrink-0 grid-cols-1 gap-3 lg:min-h-0 lg:flex-1 lg:grid-cols-2">
                    <div className="flex min-h-0 flex-col gap-2">
                      <div className="flex min-h-7 flex-wrap items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-2">
                          <Label className="text-xs font-medium text-muted-foreground">
                            {importFormat === "nginx"
                              ? "nginx.conf"
                              : "Caddyfile"}
                          </Label>
                          {Object.keys(uploadedFiles).length > 0 && (
                            <span
                              className="truncate text-[11px] text-muted-foreground"
                              title={Object.keys(uploadedFiles).join(", ")}
                            >
                              {t("configPage.loadedFolderHint", {
                                count: Object.keys(uploadedFiles).length,
                              })}
                            </span>
                          )}
                        </div>
                        <Button
                          type="button"
                          size="sm"
                          variant="secondary"
                          className="h-7 cursor-pointer gap-1.5 text-xs"
                          disabled={converting || !sourceText.trim()}
                          onClick={handleConvertConfig}
                        >
                          {converting ? (
                            <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Sparkles className="h-3.5 w-3.5" />
                          )}
                          {converting
                            ? t("configPage.converting")
                            : t("configPage.convertPreview")}
                        </Button>
                      </div>
                      <Textarea
                        autoFocus
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="min-h-[160px] flex-1 resize-none font-mono text-base sm:text-sm lg:min-h-0"
                        placeholder={
                          importFormat === "nginx"
                            ? t("configPage.nginxPlaceholder")
                            : t("configPage.caddyPlaceholder")
                        }
                        value={sourceText}
                        onChange={(e) => setSourceText(e.target.value)}
                      />
                    </div>
                    <div className="flex min-h-0 flex-col gap-2">
                      <div className="flex min-h-7 items-center">
                        <Label className="text-xs font-medium text-muted-foreground">
                          {t("configPage.convertedTomlPreview")}
                        </Label>
                      </div>
                      <Textarea
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="min-h-[160px] flex-1 resize-none font-mono text-base sm:text-sm lg:min-h-0"
                        placeholder={t("configPage.previewPlaceholder")}
                        value={importText}
                        onChange={(e) => setImportText(e.target.value)}
                      />
                    </div>
                  </div>
                )}
                {convertWarnings.length > 0 && (
                  <div className="max-h-28 shrink-0 overflow-y-auto overscroll-contain rounded-md border border-warn/35 bg-warn/[0.08] px-3 py-2 text-xs text-foreground">
                    <div className="mb-1 flex items-center gap-1.5 font-medium text-warn">
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-warn" />
                      {t("configPage.convertWarnings", {
                        count: convertWarnings.length,
                      })}
                    </div>
                    <ul className="list-disc space-y-0.5 pl-4">
                      {convertWarnings.map((warning, idx) => (
                        <li key={idx}>{warning}</li>
                      ))}
                    </ul>
                  </div>
                )}
                <Button
                  type="button"
                  className="w-full shrink-0 cursor-pointer gap-2 sm:w-auto sm:self-start"
                  disabled={previewingImport || importing || !importText.trim()}
                  onClick={() => {
                    void handlePreviewImportDiff();
                  }}
                >
                  {previewingImport || importing ? (
                    <LoaderCircle className="h-4 w-4 animate-spin" />
                  ) : (
                    <GitCompare className="h-4 w-4" />
                  )}
                  {t("configPage.previewAndImport")}
                </Button>
              </CardContent>
            </Card>
          </TabsContent>
          <TabsContent value="backup" className={panelClass}>
            <div className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain pr-0.5">
              <div ref={backupCardRef} tabIndex={-1} className="outline-none">
                <AutoBackupCard
                  key={configVersion}
                  basic={configData.basic}
                  readOnly={readOnly}
                  restorePassphrase={restorePassphrase}
                  onConfigUpdated={() => fetchFullConfig()}
                  onRestored={refreshAfterRestore}
                  onDirtyChange={setAutoBackupDirty}
                />
              </div>

              {!readOnly && (
                <>
                  <Card className="border-border">
                    <CardHeader className="border-b px-4 py-3 sm:px-5">
                      <CardTitle className="region-label flex items-center gap-2">
                        <Archive className="size-3.5 text-primary" />
                        <span>{t("configPage.backupExportTitle")}</span>
                      </CardTitle>
                    </CardHeader>
                    <CardContent className="space-y-3 p-4 sm:p-5">
                      <p className="text-xs leading-relaxed text-muted-foreground">
                        {t("configPage.backupExportDesc")}
                      </p>
                      <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
                        <div className="min-w-0 flex-1 space-y-1.5">
                          <Label
                            htmlFor="backup-export-passphrase"
                            className="text-xs font-medium text-muted-foreground"
                          >
                            {t("configPage.backupPassphraseLabel")}
                          </Label>
                          <Input
                            id="backup-export-passphrase"
                            type="password"
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            className="machine text-base sm:text-sm"
                            value={backupPassphrase}
                            onChange={(e) =>
                              setBackupPassphrase(e.target.value)
                            }
                            placeholder={t(
                              "configPage.backupPassphrasePlaceholder",
                            )}
                          />
                        </div>
                        <Button
                          type="button"
                          disabled={exportingBackup}
                          className="cursor-pointer gap-1.5"
                          onClick={() => void handleExportFullBackup()}
                        >
                          {exportingBackup ? (
                            <LoaderCircle className="size-4 animate-spin" />
                          ) : (
                            <Download className="size-4" />
                          )}
                          {t("configPage.backupExportButton")}
                        </Button>
                      </div>
                    </CardContent>
                  </Card>

                  <Card className="border-border">
                    <CardHeader className="border-b px-4 py-3 sm:px-5">
                      <CardTitle className="region-label flex items-center gap-2">
                        <Upload className="size-3.5 text-primary" />
                        <span>{t("configPage.backupRestoreTitle")}</span>
                      </CardTitle>
                    </CardHeader>
                    <CardContent className="space-y-4 p-4 sm:p-5">
                      <p className="text-xs leading-relaxed text-muted-foreground">
                        {t("configPage.backupRestoreDesc")}
                      </p>

                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          ref={restoreFileInputRef}
                          type="file"
                          accept=".json,application/json"
                          className="hidden"
                          onChange={(e) => {
                            void handlePickBackupFile(e);
                          }}
                        />
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="cursor-pointer gap-1.5"
                          onClick={() => restoreFileInputRef.current?.click()}
                        >
                          <FileUp className="size-3.5" />
                          {t("configPage.backupSelectFile")}
                        </Button>
                        {restoreFileName && (
                          <span
                            title={restoreFileName}
                            className="machine min-w-0 truncate rounded border border-border bg-surface-subtle px-2.5 py-1 text-xs text-foreground"
                          >
                            {restoreFileName}
                          </span>
                        )}
                      </div>

                      <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
                        <div className="min-w-0 flex-1 space-y-1.5">
                          <Label
                            htmlFor="backup-restore-passphrase"
                            className="text-xs font-medium text-muted-foreground"
                          >
                            {t("configPage.restorePassphraseLabel")}
                          </Label>
                          <Input
                            id="backup-restore-passphrase"
                            type="password"
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            className="machine text-base sm:text-sm"
                            value={restorePassphrase}
                            onChange={(e) =>
                              setRestorePassphrase(e.target.value)
                            }
                            placeholder={t(
                              "configPage.restorePassphrasePlaceholder",
                            )}
                          />
                        </div>
                        <Button
                          type="button"
                          variant="outline"
                          disabled={!restorePayload || previewingRestore}
                          className="cursor-pointer gap-1.5"
                          onClick={() =>
                            void runRestoreDryRun(
                              restorePayload,
                              restorePassphrase,
                            )
                          }
                        >
                          {previewingRestore ? (
                            <LoaderCircle className="size-4 animate-spin" />
                          ) : (
                            <GitCompare className="size-4" />
                          )}
                          {t("configPage.restorePreviewButton")}
                        </Button>
                      </div>

                      {restoreDiff && (
                        <div className="space-y-3 rounded-lg border border-border bg-surface-subtle/50 p-4">
                          <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                            <CheckCircle2 className="size-4 shrink-0 text-ok" />
                            <span>{t("configPage.restoreDiffTitle")}</span>
                          </div>
                          <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-3">
                            <div>
                              <div className="text-muted-foreground">
                                {t("configPage.restoreItemsAdded")}
                              </div>
                              <div className="figure text-base font-medium text-ok">
                                {restoreDiff.items_added.toLocaleString()}
                              </div>
                            </div>
                            <div>
                              <div className="text-muted-foreground">
                                {t("configPage.restoreItemsUpdated")}
                              </div>
                              <div className="figure text-base font-medium text-warn">
                                {restoreDiff.items_updated.toLocaleString()}
                              </div>
                            </div>
                            <div>
                              <div className="text-muted-foreground">
                                {t("configPage.restoreItemsRemoved")}
                              </div>
                              <div className="figure text-base font-medium text-down">
                                {(
                                  restoreDiff.items_removed ?? 0
                                ).toLocaleString()}
                              </div>
                            </div>
                            <div>
                              <div className="text-muted-foreground">
                                {t("configPage.restoreItemsUnchanged")}
                              </div>
                              <div className="figure text-base font-medium text-foreground">
                                {restoreDiff.items_unchanged.toLocaleString()}
                              </div>
                            </div>
                            <div>
                              <div className="text-muted-foreground">
                                {t("configPage.restoreAcmeFiles")}
                              </div>
                              <div className="figure text-base font-medium text-foreground">
                                {restoreDiff.acme_files_count.toLocaleString()}
                              </div>
                            </div>
                            <div>
                              <div className="text-muted-foreground">
                                {t("configPage.restoreLocalCaFiles")}
                              </div>
                              <div className="figure text-base font-medium text-foreground">
                                {(
                                  restoreDiff.local_ca_files_count ?? 0
                                ).toLocaleString()}
                              </div>
                            </div>
                            <div>
                              <div className="text-muted-foreground">
                                {t("configPage.restoreTrafficSnapshot")}
                              </div>
                              <div className="text-sm font-medium text-foreground">
                                {restoreDiff.has_traffic_snapshot
                                  ? t("home.yes")
                                  : t("home.no")}
                              </div>
                            </div>
                            <div>
                              <div className="text-muted-foreground">
                                {t("configPage.restoreCategoriesChanged")}
                              </div>
                              <div className="figure text-sm font-medium text-foreground">
                                {Array.isArray(restoreDiff.categories_changed)
                                  ? restoreDiff.categories_changed.length.toLocaleString()
                                  : Number(
                                      restoreDiff.categories_changed ?? 0,
                                    ).toLocaleString()}
                              </div>
                            </div>
                          </div>
                          {Array.isArray(restoreDiff.categories_changed) &&
                            restoreDiff.categories_changed.length > 0 && (
                              <div className="flex flex-wrap gap-1.5">
                                {restoreDiff.categories_changed.map((cat) => (
                                  <Badge key={cat} variant="secondary">
                                    {cat}
                                  </Badge>
                                ))}
                              </div>
                            )}
                          <div className="flex justify-end pt-1">
                            <Button
                              type="button"
                              disabled={restoringBackup}
                              className="cursor-pointer gap-1.5"
                              onClick={() => void handleConfirmRestoreBackup()}
                            >
                              {restoringBackup ? (
                                <LoaderCircle className="size-4 animate-spin" />
                              ) : (
                                <ShieldCheck className="size-4" />
                              )}
                              {t("configPage.restoreConfirmButton")}
                            </Button>
                          </div>
                        </div>
                      )}
                    </CardContent>
                  </Card>
                </>
              )}
            </div>
          </TabsContent>
        </div>
      </Tabs>

      <ConfigDiffDialog
        open={importDiffOpen}
        onOpenChange={setImportDiffOpen}
        result={importDiffResult}
        title={t("configPage.importConfirmTitle")}
        description={t("configPage.importConfirmDescription")}
        confirmLabel={t("diffDialog.confirmImport")}
        applying={importing}
        onConfirm={handleConfirmImport}
      />

      <ConfigDiffDialog
        open={rollbackDiffOpen}
        onOpenChange={setRollbackDiffOpen}
        result={rollbackDiffResult}
        title={t("configPage.snapshotRollback")}
        description={
          rollbackSnapshot
            ? `${new Date(rollbackSnapshot.created_at * 1000).toLocaleString()} (${rollbackSnapshot.hash})`
            : undefined
        }
        confirmLabel={t("diffDialog.confirmRollback")}
        applying={rollingBack}
        onConfirm={handleConfirmRollback}
      />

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
    </PageShell>
  );
}
