import React from "react";
import { Check, ClipboardCopy, Download, LoaderCircle } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Loading } from "@/components/loading";
import { downloadTextFile } from "@/components/config/restart-toast";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";

/**
 * Module scope, not inside Config: a component created during render is a new
 * type on every render, so React would unmount and remount the whole panel —
 * losing the <pre> scroll position on each keystroke in the import tab.
 */
export function CodePanel({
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
