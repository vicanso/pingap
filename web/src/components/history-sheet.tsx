import useBasicState from "@/states/basic";
import useConfigState, {
  type ConfigDiffResult,
  type History,
  isConfigConflictError,
} from "@/states/config";
import { useShallow } from "zustand/react/shallow";
import { useI18n } from "@/i18n";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { Button } from "@/components/ui/button";
import React from "react";
import { Link } from "react-router-dom";
import { CONFIG } from "@/routers";
import { toast } from "sonner";
import { formatError } from "@/helpers/util";
import { Loading } from "@/components/loading";
import {
  Item,
  ItemContent,
  ItemHeader,
  ItemFooter,
} from "@/components/ui/item";
import {
  Check,
  ClipboardCopy,
  GitCompare,
  History as HistoryIcon,
  Inbox,
  LoaderCircle,
} from "lucide-react";
import { useTranslation } from "react-i18next";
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
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { ConfigDiffDialog } from "@/components/config-diff-dialog";
import { cn } from "@/lib/utils";

type DiffLine = {
  type: "same" | "add" | "del";
  text: string;
};

function computeLineDiff(beforeText: string, afterText: string): DiffLine[] {
  const a = beforeText.split("\n");
  const b = afterText.split("\n");
  const m = a.length;
  const n = b.length;
  if (m * n > 40000) {
    return [
      ...a.map((text): DiffLine => ({ type: "del", text })),
      ...b.map((text): DiffLine => ({ type: "add", text })),
    ];
  }
  const dp: number[][] = Array.from({ length: m + 1 }, () =>
    new Array<number>(n + 1).fill(0),
  );
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      out.push({ type: "same", text: a[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ type: "del", text: a[i] });
      i += 1;
    } else {
      out.push({ type: "add", text: b[j] });
      j += 1;
    }
  }
  while (i < m) {
    out.push({ type: "del", text: a[i] });
    i += 1;
  }
  while (j < n) {
    out.push({ type: "add", text: b[j] });
    j += 1;
  }
  return out;
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to execCommand copy for non-HTTPS environments.
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try {
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    document.body.removeChild(ta);
  }
}

export default function HistorySheet(props: {
  category: string;
  name: string;
  onRestore: (data: Record<string, unknown>) => Promise<void>;
}) {
  const [
    getHistory,
    captureDryRun,
    recordDiffResult,
    clearPendingRestart,
  ] = useConfigState(
    useShallow((state) => [
      state.getHistory,
      state.captureDryRun,
      state.recordDiffResult,
      state.clearPendingRestart,
    ]),
  );
  const [basicInfo, restartProcess, fetchBasicInfo] = useBasicState(
    useShallow((state) => [state.data, state.restart, state.fetch]),
  );
  const [fetching, setFetching] = React.useState(false);
  const [history, setHistory] = React.useState<History[]>([]);
  const [open, setOpen] = React.useState(false);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const [previewingKey, setPreviewingKey] = React.useState<string | null>(null);
  const [diffKeys, setDiffKeys] = React.useState<Record<string, boolean>>({});
  const [restoring, setRestoring] = React.useState(false);
  const [pendingItem, setPendingItem] = React.useState<History | null>(null);
  const [diffResult, setDiffResult] = React.useState<ConfigDiffResult | null>(
    null,
  );
  const [diffOpen, setDiffOpen] = React.useState(false);
  const [fallbackConfirmOpen, setFallbackConfirmOpen] = React.useState(false);
  const copyTimerRef = React.useRef<number | null>(null);
  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);
  const { t } = useTranslation();
  const historyI18n = useI18n("history");
  if (!basicInfo.support_history) {
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <Button
            asChild
            variant="outline"
            size="icon"
            className="size-8 cursor-pointer text-muted-foreground hover:text-foreground"
          >
            <Link
              to={`${CONFIG}?tab=snapshots`}
              aria-label={historyI18n("snapshotsFallbackTitle")}
            >
              <HistoryIcon className="size-4" />
            </Link>
          </Button>
        </TooltipTrigger>
        <TooltipContent side="bottom" className="max-w-xs">
          {historyI18n("snapshotsFallbackTooltip")}
        </TooltipContent>
      </Tooltip>
    );
  }
  const fetchHistory = async () => {
    if (fetching) {
      return;
    }
    setFetching(true);
    setHistory([]);
    setDiffKeys({});
    try {
      const data = await getHistory(props.category, props.name);
      setHistory(data);
    } catch (err) {
      toast.error(formatError(err));
    } finally {
      setFetching(false);
    }
  };
  const handleRestore = async (
    data: Record<string, unknown>,
    knownDiff?: ConfigDiffResult | null,
  ) => {
    if (restoring) {
      return;
    }
    setRestoring(true);
    try {
      const effectiveDiff =
        knownDiff !== undefined
          ? knownDiff
          : await captureDryRun(() => props.onRestore(data)).catch(() => null);
      await props.onRestore(data);
      const needsRestart = recordDiffResult(effectiveDiff);
      if (needsRestart && effectiveDiff) {
        const itemsList = (effectiveDiff.left_for_restart || [])
          .slice(0, 2)
          .join(", ");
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
        toast.success(historyI18n("restoreSuccess"));
      }
      setDiffOpen(false);
      setFallbackConfirmOpen(false);
      setPendingItem(null);
      setDiffResult(null);
      setOpen(false);
    } catch (err) {
      if (isConfigConflictError(err)) {
        setDiffOpen(false);
        setFallbackConfirmOpen(false);
        void useConfigState.getState().reloadLatest();
        toast.error(t("conflictDialog.historyConflictToast"));
        return;
      }
      toast.error(formatError(err));
    } finally {
      setRestoring(false);
    }
  };
  const handlePreviewRestore = async (itemKey: string, item: History) => {
    if (previewingKey !== null || restoring) {
      return;
    }
    setPreviewingKey(itemKey);
    try {
      const result = await captureDryRun(() => props.onRestore(item.data));
      setPendingItem(item);
      setOpen(false);
      if (result) {
        setDiffResult(result);
        setDiffOpen(true);
      } else {
        setFallbackConfirmOpen(true);
      }
    } catch (err) {
      if (isConfigConflictError(err)) {
        void useConfigState.getState().reloadLatest();
        toast.error(t("conflictDialog.historyConflictToast"));
        return;
      }
      toast.error(t("diffDialog.previewFail"), {
        description: formatError(err),
      });
    } finally {
      setPreviewingKey(null);
    }
  };
  const handleCopyJson = async (itemKey: string, jsonText: string) => {
    const ok = await copyText(jsonText);
    if (!ok) {
      toast.error(t("copyConfigFail"));
      return;
    }
    setCopiedKey(itemKey);
    toast.success(historyI18n("copiedJson"));
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedKey(null);
    }, 1500);
  };
  const items = history.map((item, index) => {
    const itemKey = `${item.created_at}-${index}`;
    const date = new Date(item.created_at * 1000).toLocaleString();
    const jsonText = JSON.stringify(item.data, null, 2);
    const prevItem = index < history.length - 1 ? history[index + 1] : null;
    const prevJsonText = prevItem
      ? JSON.stringify(prevItem.data, null, 2)
      : null;
    const showDiff = Boolean(prevJsonText !== null && diffKeys[itemKey]);
    const diffLines =
      showDiff && prevJsonText !== null
        ? computeLineDiff(prevJsonText, jsonText)
        : null;
    const isCopied = copiedKey === itemKey;
    const isPreviewing = previewingKey === itemKey;
    return (
      <Item key={itemKey} variant="outline" className="bg-card">
        <ItemHeader className="flex items-center justify-between gap-2 text-[13px] font-medium">
          <div className="flex min-w-0 items-center gap-2">
            <span className="truncate">{date}</span>
            {index === 0 && (
              <span className="shrink-0 rounded border border-primary/30 bg-primary/10 px-1.5 py-0.5 text-[11px] font-medium text-primary">
                {historyI18n("latest")}
              </span>
            )}
          </div>
          <div className="flex shrink-0 items-center gap-1">
            {prevJsonText !== null && (
              <Button
                type="button"
                variant={showDiff ? "secondary" : "ghost"}
                size="sm"
                aria-pressed={showDiff}
                className="h-7 cursor-pointer gap-1 px-2 text-[11px] text-muted-foreground hover:text-foreground"
                onClick={() =>
                  setDiffKeys((prev) => ({
                    ...prev,
                    [itemKey]: !prev[itemKey],
                  }))
                }
              >
                <GitCompare className="size-3" />
                <span>{t("history.diffToggle", { defaultValue: "Diff" })}</span>
              </Button>
            )}
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="size-7 cursor-pointer text-muted-foreground hover:text-foreground"
              aria-label={historyI18n("copyJson")}
              title={historyI18n("copyJson")}
              onClick={() => {
                void handleCopyJson(itemKey, jsonText);
              }}
            >
              {isCopied ? (
                <Check className="size-3.5 text-ok" />
              ) : (
                <ClipboardCopy className="size-3.5" />
              )}
            </Button>
          </div>
        </ItemHeader>
        <ItemContent>
          {showDiff && diffLines ? (
            <pre className="machine max-h-48 max-w-full overflow-auto overscroll-contain rounded-md border border-border bg-muted/30 p-2.5 text-[11px] leading-relaxed break-all whitespace-pre-wrap">
              {diffLines.map((line, lineIdx) => (
                <div
                  key={lineIdx}
                  className={cn(
                    line.type === "add" && "rounded-xs bg-ok/10 px-1 text-ok",
                    line.type === "del" &&
                      "rounded-xs bg-destructive/10 px-1 text-destructive",
                    line.type === "same" && "text-muted-foreground",
                  )}
                >
                  {line.type === "add"
                    ? `+ ${line.text}`
                    : line.type === "del"
                      ? `- ${line.text}`
                      : `  ${line.text}`}
                </div>
              ))}
            </pre>
          ) : (
            <pre className="max-h-48 max-w-full overflow-auto overscroll-contain rounded-md bg-muted/40 p-2.5 font-mono text-[11px] leading-relaxed break-all whitespace-pre-wrap text-muted-foreground">
              {jsonText}
            </pre>
          )}
        </ItemContent>
        {!basicInfo.read_only && (
          <ItemFooter>
            <Button
              variant="outline"
              size="sm"
              className="w-full cursor-pointer"
              disabled={previewingKey !== null || restoring}
              onClick={() => {
                void handlePreviewRestore(itemKey, item);
              }}
            >
              {isPreviewing && (
                <LoaderCircle className="mr-2 size-3.5 animate-spin" />
              )}
              {historyI18n("restore")}
            </Button>
          </ItemFooter>
        )}
      </Item>
    );
  });
  return (
    <>
      <Sheet open={open} onOpenChange={setOpen}>
        <Tooltip>
          <TooltipTrigger asChild>
            <SheetTrigger asChild>
              <Button
                variant="outline"
                size="icon"
                className="size-8 cursor-pointer text-muted-foreground hover:text-foreground"
                aria-label={historyI18n("title")}
                onClick={() => {
                  void fetchHistory();
                }}
              >
                <HistoryIcon className="size-4" />
              </Button>
            </SheetTrigger>
          </TooltipTrigger>
          <TooltipContent side="bottom">{historyI18n("title")}</TooltipContent>
        </Tooltip>
        <SheetContent className="flex flex-col !p-0">
          <div className="shrink-0 border-b border-border bg-surface-subtle px-5 py-4 pr-12">
            <SheetHeader className="p-0">
              <SheetTitle>{historyI18n("title")}</SheetTitle>
              <SheetDescription>{historyI18n("description")}</SheetDescription>
            </SheetHeader>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 py-4">
            <div className="grid auto-rows-min gap-4 pb-4">
              {fetching && <Loading className="mt-2" />}
              {!fetching && items.length === 0 && (
                <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border bg-card/50 px-4 py-12 text-center">
                  <div className="mb-3 flex size-10 items-center justify-center rounded-md bg-muted text-muted-foreground">
                    <Inbox className="size-5" strokeWidth={1.8} />
                  </div>
                  <p className="text-sm text-muted-foreground">
                    {historyI18n("noHistory")}
                  </p>
                </div>
              )}
              {!fetching && items}
            </div>
          </div>
        </SheetContent>
      </Sheet>

      <ConfigDiffDialog
        open={diffOpen}
        onOpenChange={setDiffOpen}
        result={diffResult}
        title={historyI18n("restoreConfirmTitle")}
        description={historyI18n("restoreConfirmDescription")}
        confirmLabel={t("diffDialog.confirmRestore")}
        applying={restoring}
        onConfirm={async () => {
          if (pendingItem) {
            await handleRestore(pendingItem.data, diffResult);
          }
        }}
      />

      <AlertDialog
        open={fallbackConfirmOpen}
        onOpenChange={setFallbackConfirmOpen}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {historyI18n("restoreConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {historyI18n("restoreConfirmDescription")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="cursor-pointer" disabled={restoring}>
              {t("cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="cursor-pointer"
              disabled={restoring}
              onClick={() => {
                if (pendingItem) {
                  void handleRestore(pendingItem.data, null);
                }
              }}
            >
              {t("confirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
