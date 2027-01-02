import React from "react";
import {
  AlertTriangle,
  Clock,
  Download,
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
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import { ConfigConflictDialog } from "@/components/config-conflict-dialog";
import { showConfigRestartWarningToast } from "@/components/config/restart-toast";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  AUTO_BACKUP_PRESET_INTERVALS,
  buildAutoBackupBasicPayload,
  formatBackupBytes,
  isAutoBackupDirty,
  normalizeAutoBackupIntervalSelect,
  type AutoBackupStatus,
  type BackupDryRunSummary,
} from "@/helpers/config-import-backup";
import HTTPError from "@/helpers/http-error";
import { recordStoredLastBackupAt } from "@/helpers/onboarding";
import request from "@/helpers/request";
import { formatError } from "@/helpers/util";
import { cn } from "@/lib/utils";
import useBasicState from "@/states/basic";
import useConfigState, {
  getBackupRestartState,
  isConfigConflictError,
  type Basic,
  type ConfigConflictDetail,
} from "@/states/config";

export function AutoBackupCard({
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

  const handleSaveSchedule = async () => {
    if (readOnly || saving) {
      return;
    }
    const built = buildAutoBackupBasicPayload({
      basic,
      intervalValue,
      dirValue,
      maxCountValue,
      passphraseMode,
      passphraseInput,
    });
    if ("error" in built) {
      toast.error(t("configPage.autoBackupMaxCountInvalid"));
      return;
    }
    setSaving(true);
    try {
      await updateConfig("pingap", "basic", built.payload);
      await onConfigUpdated();
      toast.success(t("configPage.autoBackupSaveSuccess"));
    } catch (err) {
      if (isConfigConflictError(err)) {
        setConflictState({
          detail: err.data,
          localPayload: built.payload,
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
  const autoBackupDirty = isAutoBackupDirty({
    readOnly,
    basic,
    intervalValue,
    dirValue,
    maxCountValue,
    passphraseMode,
    passphraseInput,
  });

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
