import React from "react";
import { Download } from "lucide-react";
import { useAsync } from "react-async-hook";
import { useTranslation } from "react-i18next";
import { useBlocker, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import { CodePanel } from "@/components/config/code-panel";
import { ConfigBackupTab } from "@/components/config/config-backup-tab";
import { ConfigImportTab } from "@/components/config/config-import-tab";
import { ConfigSnapshotsTab } from "@/components/config/config-snapshots-tab";
import {
  downloadTextFile,
  showConfigRestartWarningToast,
} from "@/components/config/restart-toast";
import { ConfigDiffDialog } from "@/components/config-diff-dialog";
import { PageShell } from "@/components/page-shell";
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  assembleFolderImportPlan,
  classifySingleImportFile,
  resolveConfigTab,
  resolveImportFormat,
  sanitizeBackupFilenamePrefix,
  type BackupDryRunSummary,
  type ConfigTabValue,
  type ImportSourceFormat,
} from "@/helpers/config-import-backup";
import { recordStoredLastBackupAt } from "@/helpers/onboarding";
import request from "@/helpers/request";
import { copyToClipboard, formatError } from "@/helpers/util";
import useBasicState from "@/states/basic";
import useConfigState, {
  getBackupRestartState,
  type ConfigDiffResult,
  type ConfigSnapshotItem,
} from "@/states/config";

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
  const [loadingCurrentImport, setLoadingCurrentImport] = React.useState(false);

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

  const [backupPassphrase, setBackupPassphrase] = React.useState("");
  const [exportingBackup, setExportingBackup] = React.useState(false);
  const [restorePassphrase, setRestorePassphrase] = React.useState("");
  const [restoreFileName, setRestoreFileName] = React.useState("");
  const [restorePayload, setRestorePayload] = React.useState<unknown>(null);
  const [previewingRestore, setPreviewingRestore] = React.useState(false);
  const [restoreDiff, setRestoreDiff] =
    React.useState<BackupDryRunSummary | null>(null);
  const [restoringBackup, setRestoringBackup] = React.useState(false);
  const backupCardRef = React.useRef<HTMLDivElement | null>(null);

  React.useEffect(() => {
    return () => {
      if (snapshotCopyTimerRef.current !== null) {
        window.clearTimeout(snapshotCopyTimerRef.current);
      }
    };
  }, []);

  const [basicInfo, restartProcess, fetchBasicInfo] = useBasicState(
    useShallow((state) => [state.data, state.restart, state.fetch]),
  );
  const readOnly = basicInfo.read_only;
  const activeTab = resolveConfigTab(searchParams.get("tab"), readOnly);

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

  const importFormat = resolveImportFormat(searchParams.get("format"));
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
        const result = classifySingleImportFile(
          file.name,
          content,
          importFormat,
        );
        if (result.format) {
          setImportFormat(result.format);
        }
        if (result.sourceText !== undefined) {
          setSourceText(result.sourceText);
        }
        if (result.clearImportText) {
          setImportText("");
        } else if (result.importText !== undefined) {
          setImportText(result.importText);
        }
        return;
      }

      const entries = await Promise.all(
        picked.map(async (f) => {
          const rel = (f as File & { webkitRelativePath?: string })
            .webkitRelativePath;
          const relPath = !rel
            ? f.name
            : rel.indexOf("/") >= 0
              ? rel.slice(rel.indexOf("/") + 1)
              : rel;
          return {
            path: relPath,
            content: await f.text(),
          };
        }),
      );
      const plan = assembleFolderImportPlan(entries);
      setUploadedFiles(plan.filesMap);
      setImportText("");
      setImportFormat(plan.format);
      setSourceText(plan.sourceText);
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
      const prefix = sanitizeBackupFilenamePrefix(configData.basic?.name);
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

        <div className="relative min-h-0 flex-1">
          <TabsContent value="full" className={panelClass}>
            <CodePanel
              content={fullToml}
              loading={loadingFullConfig}
              downloadFilename="pingap-full.toml"
              onCopy={() => copyContent(fullToml)}
            />
          </TabsContent>
          <TabsContent value="original" className={panelClass}>
            <CodePanel
              content={originalToml}
              loading={loadingFullConfig}
              downloadFilename="pingap-original.toml"
              onCopy={() => copyContent(originalToml)}
            />
          </TabsContent>
          <TabsContent value="hcl" className={panelClass}>
            <CodePanel
              content={hcl}
              loading={loadingFullConfig}
              downloadFilename="pingap.hcl"
              onCopy={() => copyContent(hcl)}
            />
          </TabsContent>
          <TabsContent value="kdl" className={panelClass}>
            <CodePanel
              content={kdl}
              loading={loadingFullConfig}
              downloadFilename="pingap.kdl"
              onCopy={() => copyContent(kdl)}
            />
          </TabsContent>
          <TabsContent value="snapshots" className={panelClass}>
            <ConfigSnapshotsTab
              readOnly={readOnly}
              snapshots={snapshots}
              loadingSnapshots={loadingSnapshots}
              creatingSnapshot={creatingSnapshot}
              snapshotRemark={snapshotRemark}
              expandedSnapshotId={expandedSnapshotId}
              copiedSnapshotId={copiedSnapshotId}
              previewingSnapshotId={previewingSnapshotId}
              rollingBack={rollingBack}
              onSnapshotRemarkChange={setSnapshotRemark}
              onCreateSnapshot={() => void handleCreateSnapshot()}
              onRefreshSnapshots={() => void loadSnapshots()}
              onToggleExpand={setExpandedSnapshotId}
              onCopySnapshot={async (snap) => {
                const ok = await copyContent(snap.toml);
                if (ok) {
                  setCopiedSnapshotId(snap.id);
                  if (snapshotCopyTimerRef.current !== null) {
                    window.clearTimeout(snapshotCopyTimerRef.current);
                  }
                  snapshotCopyTimerRef.current = window.setTimeout(() => {
                    setCopiedSnapshotId(null);
                  }, 1500);
                }
              }}
              onPreviewRollback={(snap) => void handlePreviewRollback(snap)}
            />
          </TabsContent>
          <TabsContent value="import" className={panelClass}>
            <ConfigImportTab
              importFormat={importFormat}
              importText={importText}
              sourceText={sourceText}
              uploadedFiles={uploadedFiles}
              convertWarnings={convertWarnings}
              converting={converting}
              importing={importing}
              previewingImport={previewingImport}
              loadingCurrentImport={loadingCurrentImport}
              onSelectFormat={(fmt) => {
                setImportFormat(fmt);
                setConvertWarnings([]);
                if (fmt === "toml" || fmt === "hcl" || fmt === "kdl") {
                  setUploadedFiles({});
                }
              }}
              onLoadImportFiles={(e, fromFolder) =>
                void handleLoadImportFiles(e, fromFolder)
              }
              onLoadCurrentConfig={() => void handleLoadCurrentConfig()}
              onSourceTextChange={setSourceText}
              onImportTextChange={setImportText}
              onConvertConfig={() => void handleConvertConfig()}
              onPreviewImportDiff={() => void handlePreviewImportDiff()}
            />
          </TabsContent>
          <TabsContent value="backup" className={panelClass}>
            <ConfigBackupTab
              backupCardRef={backupCardRef}
              configVersion={configVersion}
              basic={configData.basic}
              readOnly={readOnly}
              backupPassphrase={backupPassphrase}
              exportingBackup={exportingBackup}
              restorePassphrase={restorePassphrase}
              restoreFileName={restoreFileName}
              restorePayload={restorePayload}
              previewingRestore={previewingRestore}
              restoreDiff={restoreDiff}
              restoringBackup={restoringBackup}
              onConfigUpdated={() => fetchFullConfig()}
              onRestored={refreshAfterRestore}
              onDirtyChange={setAutoBackupDirty}
              onBackupPassphraseChange={setBackupPassphrase}
              onExportFullBackup={() => void handleExportFullBackup()}
              onPickBackupFile={(e) => void handlePickBackupFile(e)}
              onRestorePassphraseChange={setRestorePassphrase}
              onRunRestoreDryRun={() =>
                void runRestoreDryRun(restorePayload, restorePassphrase)
              }
              onConfirmRestoreBackup={() => void handleConfirmRestoreBackup()}
            />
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
