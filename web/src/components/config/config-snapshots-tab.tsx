import {
  Camera,
  Check,
  ChevronDown,
  ChevronUp,
  ClipboardCopy,
  Download,
  LoaderCircle,
  RefreshCw,
  RotateCcw,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { Loading } from "@/components/loading";
import { downloadTextFile } from "@/components/config/restart-toast";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import type { ConfigSnapshotItem } from "@/states/config";

export function ConfigSnapshotsTab({
  readOnly,
  snapshots,
  loadingSnapshots,
  creatingSnapshot,
  snapshotRemark,
  expandedSnapshotId,
  copiedSnapshotId,
  previewingSnapshotId,
  rollingBack,
  onSnapshotRemarkChange,
  onCreateSnapshot,
  onRefreshSnapshots,
  onToggleExpand,
  onCopySnapshot,
  onPreviewRollback,
}: {
  readOnly: boolean;
  snapshots: ConfigSnapshotItem[];
  loadingSnapshots: boolean;
  creatingSnapshot: boolean;
  snapshotRemark: string;
  expandedSnapshotId: string | null;
  copiedSnapshotId: string | null;
  previewingSnapshotId: string | null;
  rollingBack: boolean;
  onSnapshotRemarkChange: (val: string) => void;
  onCreateSnapshot: () => void;
  onRefreshSnapshots: () => void;
  onToggleExpand: (id: string | null) => void;
  onCopySnapshot: (snap: ConfigSnapshotItem) => void;
  onPreviewRollback: (snap: ConfigSnapshotItem) => void;
}) {
  const { t } = useTranslation();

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

  return (
    <Card className="flex h-full min-h-0 flex-col gap-0 overflow-hidden border-border py-0">
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border bg-surface-subtle px-4 py-3">
        {!readOnly && (
          <>
            <Input
              className="h-9 w-full min-w-[200px] text-base sm:h-8 sm:w-64 sm:text-sm md:w-80"
              placeholder={t("configPage.snapshotRemarkPlaceholder")}
              value={snapshotRemark}
              onChange={(e) => onSnapshotRemarkChange(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  onCreateSnapshot();
                }
              }}
            />
            <Button
              type="button"
              size="sm"
              className="h-8 cursor-pointer gap-1.5"
              disabled={creatingSnapshot}
              onClick={onCreateSnapshot}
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
          onClick={onRefreshSnapshots}
        >
          <RefreshCw
            className={cn("h-3.5 w-3.5", loadingSnapshots && "animate-spin")}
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
                          {new Date(snap.created_at * 1000).toLocaleString()}
                        </span>
                        <Badge variant="outline" className="font-normal">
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
                        onClick={() =>
                          onToggleExpand(isExpanded ? null : snap.id)
                        }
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
                        onClick={() => onCopySnapshot(snap)}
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
                          onClick={() => onPreviewRollback(snap)}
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
  );
}
