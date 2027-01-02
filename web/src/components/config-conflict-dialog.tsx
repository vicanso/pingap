import * as React from "react";
import { AlertTriangle, LoaderCircle, RefreshCw } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { ConfigConflictDetail } from "@/states/config";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

export interface ConfigConflictDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  conflict: ConfigConflictDetail | null;
  action: "save" | "remove";
  pendingPayload?: Record<string, unknown>;
  busy?: boolean;
  onReload: () => Promise<void> | void;
  onForce: () => Promise<void> | void;
}

function formatJson(value: unknown): string {
  if (value === undefined || value === null) {
    return "";
  }
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function shortDigest(digest?: string | null): string {
  if (!digest) {
    return "—";
  }
  return digest.length > 12 ? digest.slice(0, 12) : digest;
}

export function ConfigConflictDialog({
  open,
  onOpenChange,
  conflict,
  action,
  pendingPayload,
  busy = false,
  onReload,
  onForce,
}: ConfigConflictDialogProps) {
  const { t } = useTranslation();
  const [activeAction, setActiveAction] = React.useState<
    "reload" | "force" | null
  >(null);
  const reloadSpinning = busy && activeAction === "reload";
  const forceSpinning = busy && activeAction === "force";

  const target = conflict
    ? conflict.category === "basic"
      ? "basic"
      : `${conflict.category}/${conflict.name}`
    : "";
  const latestText = formatJson(conflict?.current_config);
  const pendingText = action === "save" ? formatJson(pendingPayload) : "";

  return (
    <Dialog
      open={open}
      onOpenChange={(nextOpen) => {
        if (!busy) {
          onOpenChange(nextOpen);
        }
      }}
    >
      <DialogContent className="flex max-h-[85dvh] flex-col gap-4 sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <AlertTriangle className="size-4 text-warn" />
            <span>{t("conflictDialog.title")}</span>
          </DialogTitle>
          <DialogDescription>
            {t("conflictDialog.description", { target })}
          </DialogDescription>
        </DialogHeader>

        {conflict && (
          <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto overscroll-contain">
            <div className="flex flex-wrap items-center gap-2 border-b border-border pb-2.5 text-xs">
              <Badge variant="outline" className="machine font-normal">
                {target}
              </Badge>
              <span className="text-muted-foreground">
                {t("conflictDialog.expectedDigest")}:
              </span>
              <Badge variant="secondary" className="machine font-normal">
                {conflict.expected_digest === ""
                  ? t("conflictDialog.absent")
                  : shortDigest(conflict.expected_digest)}
              </Badge>
              <span className="text-muted-foreground">
                {t("conflictDialog.currentDigest")}:
              </span>
              <Badge variant="outline" className="machine font-normal">
                {conflict.current_digest
                  ? shortDigest(conflict.current_digest)
                  : t("conflictDialog.deleted")}
              </Badge>
            </div>

            <div className="grid min-h-0 flex-1 gap-3 sm:grid-cols-2">
              <div className="flex min-h-0 flex-col gap-1.5">
                <div className="text-xs font-medium text-muted-foreground">
                  {t("conflictDialog.latestStored")}
                </div>
                {latestText ? (
                  <pre className="machine min-h-[100px] max-h-[40vh] overflow-auto overscroll-contain rounded-md border border-border bg-muted/30 p-3 text-[11px] leading-relaxed break-all whitespace-pre-wrap">
                    {latestText}
                  </pre>
                ) : (
                  <div className="rounded-md border border-dashed border-border bg-muted/20 px-3 py-6 text-center text-xs text-muted-foreground">
                    {t("conflictDialog.deletedNotice")}
                  </div>
                )}
              </div>

              {action === "save" && (
                <div className="flex min-h-0 flex-col gap-1.5">
                  <div className="text-xs font-medium text-muted-foreground">
                    {t("conflictDialog.yourChanges")}
                  </div>
                  <pre className="machine min-h-[100px] max-h-[40vh] overflow-auto overscroll-contain rounded-md border border-border bg-muted/30 p-3 text-[11px] leading-relaxed break-all whitespace-pre-wrap">
                    {pendingText}
                  </pre>
                </div>
              )}
            </div>
          </div>
        )}

        <DialogFooter className="gap-2">
          <Button
            type="button"
            variant="outline"
            className="cursor-pointer"
            disabled={busy}
            onClick={() => onOpenChange(false)}
          >
            {t("cancel")}
          </Button>
          <Button
            type="button"
            variant="outline"
            className="cursor-pointer"
            disabled={busy}
            onClick={async () => {
              setActiveAction("reload");
              try {
                await onReload();
              } finally {
                setActiveAction(null);
              }
            }}
          >
            {reloadSpinning ? (
              <LoaderCircle className="mr-2 size-4 animate-spin" />
            ) : (
              <RefreshCw className="mr-2 size-4" />
            )}
            {t("conflictDialog.reloadLatest")}
          </Button>
          <Button
            type="button"
            variant="destructive"
            className="cursor-pointer"
            disabled={busy || !conflict}
            onClick={async () => {
              setActiveAction("force");
              try {
                await onForce();
              } finally {
                setActiveAction(null);
              }
            }}
          >
            {forceSpinning && (
              <LoaderCircle className="mr-2 size-4 animate-spin" />
            )}
            {action === "remove"
              ? t("conflictDialog.forceRemove")
              : t("conflictDialog.forceOverwrite")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
