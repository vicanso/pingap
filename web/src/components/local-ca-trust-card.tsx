import React from "react";
import {
  ClipboardCopy,
  Download,
  ExternalLink,
  LoaderCircle,
  ShieldCheck,
} from "lucide-react";
import { toast } from "sonner";
import { useI18n } from "@/i18n";
import {
  buildLocalCaTrustCommands,
  triggerPemDownload,
} from "@/helpers/local-ca";
import { fetchLocalCaCertificate } from "@/helpers/local-ca-api";
import { copyToClipboard, formatError } from "@/helpers/util";
import { Button } from "@/components/ui/button";

export function LocalCaTrustCard({ previewUrl }: { previewUrl?: string }) {
  const certificateI18n = useI18n("certificate");
  const rootI18n = useI18n();
  const [downloading, setDownloading] = React.useState(false);

  const trustCommands = React.useMemo(
    () => buildLocalCaTrustCommands("pingap-local-root-ca.pem"),
    [],
  );

  const osLabel = (os: "macos" | "linux" | "windows") => {
    switch (os) {
      case "macos":
        return certificateI18n("localCaTrustOsMac");
      case "linux":
        return certificateI18n("localCaTrustOsLinux");
      case "windows":
        return certificateI18n("localCaTrustOsWindows");
    }
  };

  const handleDownloadPem = async () => {
    if (downloading) {
      return;
    }
    setDownloading(true);
    try {
      const data = await fetchLocalCaCertificate();
      triggerPemDownload(data.pem, "pingap-local-root-ca.pem");
      toast.success(certificateI18n("localCaTrustDownloaded"));
    } catch (err) {
      toast.error(certificateI18n("localCaDownloadFail"), {
        description: formatError(err),
      });
    } finally {
      setDownloading(false);
    }
  };

  const handleCopy = async (text: string) => {
    const ok = await copyToClipboard(text);
    if (ok) {
      toast.success(rootI18n("header.copied"));
    } else {
      toast.error(rootI18n("copyConfigFail"));
    }
  };

  return (
    <div className="space-y-3 rounded-lg border border-border bg-card p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-medium text-foreground">
          <ShieldCheck className="size-4 text-ok" />
          <span>{certificateI18n("localCaTrustSectionTitle")}</span>
        </div>
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={downloading}
          className="h-7 cursor-pointer gap-1.5 text-xs"
          onClick={() => void handleDownloadPem()}
        >
          {downloading ? (
            <LoaderCircle className="size-3.5 animate-spin" />
          ) : (
            <Download className="size-3.5" />
          )}
          <span>{certificateI18n("localCaTrustDownloadBtn")}</span>
        </Button>
      </div>

      {previewUrl && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-surface-subtle/50 px-3 py-2 text-xs">
          <div className="min-w-0 space-y-0.5">
            <div className="text-[11px] text-muted-foreground">
              {certificateI18n("localCaTrustPreviewUrl")}
            </div>
            <a
              href={previewUrl}
              target="_blank"
              rel="noreferrer"
              className="machine inline-flex items-center gap-1 break-all font-medium text-primary hover:underline"
            >
              <span>{previewUrl}</span>
              <ExternalLink className="size-3 shrink-0" />
            </a>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-7 cursor-pointer gap-1 px-2 text-xs"
            onClick={() => void handleCopy(previewUrl)}
          >
            <ClipboardCopy className="size-3" />
            <span>{rootI18n("header.copy")}</span>
          </Button>
        </div>
      )}

      <p className="text-xs leading-relaxed text-muted-foreground">
        {certificateI18n("localCaTrustCommandsHint")}
      </p>

      <div className="space-y-2">
        {trustCommands.map((item) => (
          <div
            key={item.os}
            className="rounded-md border border-border bg-surface-subtle/40 p-2.5"
          >
            <div className="mb-1 flex items-center justify-between gap-2">
              <span className="text-[11px] font-medium text-muted-foreground">
                {osLabel(item.os)}
              </span>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-6 cursor-pointer gap-1 px-2 text-[11px]"
                onClick={() => void handleCopy(item.command)}
              >
                <ClipboardCopy className="size-3" />
                <span>{rootI18n("header.copy")}</span>
              </Button>
            </div>
            <pre className="machine overflow-x-auto text-[11px] leading-relaxed text-foreground">
              <code>{item.command}</code>
            </pre>
          </div>
        ))}
      </div>
    </div>
  );
}
