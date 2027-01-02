import React from "react";
import {
  AlertTriangle,
  Download,
  FileUp,
  Folder,
  GitCompare,
  LoaderCircle,
  Sparkles,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import type { ImportSourceFormat } from "@/helpers/config-import-backup";

export function ConfigImportTab({
  importFormat,
  importText,
  sourceText,
  uploadedFiles,
  convertWarnings,
  converting,
  importing,
  previewingImport,
  loadingCurrentImport,
  onSelectFormat,
  onLoadImportFiles,
  onLoadCurrentConfig,
  onSourceTextChange,
  onImportTextChange,
  onConvertConfig,
  onPreviewImportDiff,
}: {
  importFormat: ImportSourceFormat;
  importText: string;
  sourceText: string;
  uploadedFiles: Record<string, string>;
  convertWarnings: string[];
  converting: boolean;
  importing: boolean;
  previewingImport: boolean;
  loadingCurrentImport: boolean;
  onSelectFormat: (fmt: ImportSourceFormat) => void;
  onLoadImportFiles: (
    e: React.ChangeEvent<HTMLInputElement>,
    fromFolder: boolean,
  ) => void;
  onLoadCurrentConfig: () => void;
  onSourceTextChange: (val: string) => void;
  onImportTextChange: (val: string) => void;
  onConvertConfig: () => void;
  onPreviewImportDiff: () => void;
}) {
  const { t } = useTranslation();
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const folderInputRef = React.useRef<HTMLInputElement | null>(null);

  const nativeFormatPlaceholder =
    importFormat === "hcl"
      ? t("configPage.hclPlaceholder")
      : importFormat === "kdl"
        ? t("configPage.kdlPlaceholder")
        : t("configPage.tomlPlaceholder");

  return (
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
            onChange={(e) => onLoadImportFiles(e, false)}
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
            onChange={(e) => onLoadImportFiles(e, true)}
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
              onClick={onLoadCurrentConfig}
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
            onValueChange={(value) => onSelectFormat(value as ImportSourceFormat)}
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
            onChange={(e) => onImportTextChange(e.target.value)}
          />
        ) : (
          <div className="grid shrink-0 grid-cols-1 gap-3 lg:min-h-0 lg:flex-1 lg:grid-cols-2">
            <div className="flex min-h-0 flex-col gap-2">
              <div className="flex min-h-7 flex-wrap items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2">
                  <Label className="text-xs font-medium text-muted-foreground">
                    {importFormat === "nginx" ? "nginx.conf" : "Caddyfile"}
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
                  onClick={onConvertConfig}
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
                onChange={(e) => onSourceTextChange(e.target.value)}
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
                onChange={(e) => onImportTextChange(e.target.value)}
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
          onClick={onPreviewImportDiff}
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
  );
}
