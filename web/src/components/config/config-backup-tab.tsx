import React from "react";
import {
  Archive,
  CheckCircle2,
  Download,
  FileUp,
  GitCompare,
  LoaderCircle,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { AutoBackupCard } from "@/components/config/auto-backup-card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { BackupDryRunSummary } from "@/helpers/config-import-backup";
import type { Basic } from "@/states/config";

export function ConfigBackupTab({
  backupCardRef,
  configVersion,
  basic,
  readOnly,
  backupPassphrase,
  exportingBackup,
  restorePassphrase,
  restoreFileName,
  restorePayload,
  previewingRestore,
  restoreDiff,
  restoringBackup,
  onConfigUpdated,
  onRestored,
  onDirtyChange,
  onBackupPassphraseChange,
  onExportFullBackup,
  onPickBackupFile,
  onRestorePassphraseChange,
  onRunRestoreDryRun,
  onConfirmRestoreBackup,
}: {
  backupCardRef: React.RefObject<HTMLDivElement | null>;
  configVersion: string;
  basic: Basic;
  readOnly: boolean;
  backupPassphrase: string;
  exportingBackup: boolean;
  restorePassphrase: string;
  restoreFileName: string;
  restorePayload: unknown;
  previewingRestore: boolean;
  restoreDiff: BackupDryRunSummary | null;
  restoringBackup: boolean;
  onConfigUpdated: () => Promise<void> | void;
  onRestored: () => Promise<void> | void;
  onDirtyChange: (dirty: boolean) => void;
  onBackupPassphraseChange: (val: string) => void;
  onExportFullBackup: () => void;
  onPickBackupFile: (e: React.ChangeEvent<HTMLInputElement>) => void;
  onRestorePassphraseChange: (val: string) => void;
  onRunRestoreDryRun: () => void;
  onConfirmRestoreBackup: () => void;
}) {
  const { t } = useTranslation();
  const restoreFileInputRef = React.useRef<HTMLInputElement | null>(null);

  return (
    <div className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain pr-0.5">
      <div ref={backupCardRef} tabIndex={-1} className="outline-none">
        <AutoBackupCard
          key={configVersion}
          basic={basic}
          readOnly={readOnly}
          restorePassphrase={restorePassphrase}
          onConfigUpdated={onConfigUpdated}
          onRestored={onRestored}
          onDirtyChange={onDirtyChange}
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
                    onChange={(e) => onBackupPassphraseChange(e.target.value)}
                    placeholder={t("configPage.backupPassphrasePlaceholder")}
                  />
                </div>
                <Button
                  type="button"
                  disabled={exportingBackup}
                  className="cursor-pointer gap-1.5"
                  onClick={onExportFullBackup}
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
                  onChange={onPickBackupFile}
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
                    onChange={(e) => onRestorePassphraseChange(e.target.value)}
                    placeholder={t("configPage.restorePassphrasePlaceholder")}
                  />
                </div>
                <Button
                  type="button"
                  variant="outline"
                  disabled={!restorePayload || previewingRestore}
                  className="cursor-pointer gap-1.5"
                  onClick={onRunRestoreDryRun}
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
                        {(restoreDiff.items_removed ?? 0).toLocaleString()}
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
                      onClick={onConfirmRestoreBackup}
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
  );
}
