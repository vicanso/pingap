import React from "react";
import { Eraser, LoaderCircle, ShieldAlert, Trash2 } from "lucide-react";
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
  ALL_BACKENDS_SENTINEL,
  canSubmitCachePurge,
  MANUAL_SENTINEL,
  type CachePluginSummary,
  type PurgeMode,
} from "@/helpers/cache";
import { useI18n } from "@/i18n";

export function CachePurgeTab({
  readOnly,
  canPurgeInCurrentMode,
  purging,
  purgeMode,
  purgePlugin,
  purgeBackend,
  purgeUrl,
  purgeTag,
  purgeNamespace,
  purgeKey,
  pluginOptions,
  backendOptions,
  onPurgeModeChange,
  onSelectPlugin,
  onBackendChange,
  onUrlChange,
  onTagChange,
  onNamespaceChange,
  onKeyChange,
  onSubmit,
}: {
  readOnly: boolean;
  canPurgeInCurrentMode: boolean;
  purging: boolean;
  purgeMode: PurgeMode;
  purgePlugin: string;
  purgeBackend: string;
  purgeUrl: string;
  purgeTag: string;
  purgeNamespace: string;
  purgeKey: string;
  pluginOptions: CachePluginSummary[];
  backendOptions: Array<{ id: string; label: string }>;
  onPurgeModeChange: (mode: PurgeMode) => void;
  onSelectPlugin: (val: string) => void;
  onBackendChange: (val: string) => void;
  onUrlChange: (val: string) => void;
  onTagChange: (val: string) => void;
  onNamespaceChange: (val: string) => void;
  onKeyChange: (val: string) => void;
  onSubmit: (e: React.FormEvent) => void;
}) {
  const cacheI18n = useI18n("cachePage");
  const isMemoryTargetOnly = purgeBackend === "memory://";
  const canSubmit = canSubmitCachePurge({
    canPurgeInCurrentMode,
    purging,
    purgeMode,
    url: purgeUrl,
    tag: purgeTag,
    namespace: purgeNamespace,
    key: purgeKey,
    isMemoryTargetOnly,
  });

  return (
    <Card className="border-border">
      <CardHeader className="border-b px-4 py-2.5 sm:px-5">
        <CardTitle className="region-label flex items-center gap-2">
          <Eraser className="size-3.5 text-primary" />
          <span>{cacheI18n("purgeTitle")}</span>
        </CardTitle>
      </CardHeader>
      <CardContent className="p-4 sm:p-5">
        {readOnly ? (
          <div className="flex items-center gap-2 rounded-md border border-border bg-muted/40 p-4 text-sm text-muted-foreground">
            <ShieldAlert className="size-4 shrink-0" />
            <span>{cacheI18n("purgeReadOnly")}</span>
          </div>
        ) : (
          <form onSubmit={onSubmit} className="space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="space-y-2">
                <Label className="text-[13px] font-medium text-muted-foreground">
                  {cacheI18n("purgeMode")}
                </Label>
                <Select
                  value={purgeMode}
                  onValueChange={(val) => onPurgeModeChange(val as PurgeMode)}
                >
                  <SelectTrigger className="w-full cursor-pointer">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="url">
                      {cacheI18n("purgeModeExactUrl")}
                    </SelectItem>
                    <SelectItem value="prefix">
                      {cacheI18n("purgeModePrefixUrl")}
                    </SelectItem>
                    <SelectItem value="tag">
                      {cacheI18n("purgeModeTag")}
                    </SelectItem>
                    <SelectItem value="namespace">
                      {cacheI18n("purgeModeNamespace")}
                    </SelectItem>
                    <SelectItem value="key">
                      {cacheI18n("purgeModeKey")}
                    </SelectItem>
                    <SelectItem value="clear_all">
                      {cacheI18n("purgeModeClearAll")}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-2">
                <Label className="text-[13px] font-medium text-muted-foreground">
                  {cacheI18n("pluginContext")}
                </Label>
                <Select
                  value={purgePlugin}
                  onValueChange={onSelectPlugin}
                  disabled={purgeMode === "clear_all"}
                >
                  <SelectTrigger className="w-full cursor-pointer">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={MANUAL_SENTINEL}>
                      {cacheI18n("pluginContextManual")}
                    </SelectItem>
                    {pluginOptions.map((p) => (
                      <SelectItem key={p.name} value={p.name}>
                        {p.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-2">
                <Label className="text-[13px] font-medium text-muted-foreground">
                  {cacheI18n("targetBackend")}
                </Label>
                <Select value={purgeBackend} onValueChange={onBackendChange}>
                  <SelectTrigger className="w-full cursor-pointer">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={ALL_BACKENDS_SENTINEL}>
                      {cacheI18n("allBackends")}
                    </SelectItem>
                    {backendOptions.map((b) => (
                      <SelectItem key={b.id} value={b.id}>
                        {b.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>

            {(purgeMode === "url" || purgeMode === "prefix") && (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <div className="space-y-2 sm:col-span-2">
                  <Label
                    htmlFor="purge-url"
                    className="text-[13px] font-medium text-muted-foreground"
                  >
                    {cacheI18n("urlLabel")}
                  </Label>
                  <Input
                    id="purge-url"
                    value={purgeUrl}
                    onChange={(e) => onUrlChange(e.target.value)}
                    placeholder={
                      purgeMode === "prefix"
                        ? cacheI18n("prefixUrlPlaceholder")
                        : cacheI18n("urlPlaceholder")
                    }
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    className="machine"
                  />
                </div>
                <div className="space-y-2">
                  <Label
                    htmlFor="purge-ns-url"
                    className="text-[13px] font-medium text-muted-foreground"
                  >
                    {cacheI18n("namespaceLabel")}
                  </Label>
                  <Input
                    id="purge-ns-url"
                    value={purgeNamespace}
                    onChange={(e) => onNamespaceChange(e.target.value)}
                    placeholder={cacheI18n("namespacePlaceholder")}
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                  />
                </div>
              </div>
            )}

            {purgeMode === "tag" && (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <div className="space-y-2 sm:col-span-2">
                  <Label
                    htmlFor="purge-tag"
                    className="text-[13px] font-medium text-muted-foreground"
                  >
                    {cacheI18n("tagLabel")}
                  </Label>
                  <Input
                    id="purge-tag"
                    value={purgeTag}
                    onChange={(e) => onTagChange(e.target.value)}
                    placeholder={cacheI18n("tagPlaceholder")}
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    className="machine"
                  />
                </div>
                <div className="space-y-2">
                  <Label
                    htmlFor="purge-ns-tag"
                    className="text-[13px] font-medium text-muted-foreground"
                  >
                    {cacheI18n("namespaceLabel")}
                  </Label>
                  <Input
                    id="purge-ns-tag"
                    value={purgeNamespace}
                    onChange={(e) => onNamespaceChange(e.target.value)}
                    placeholder={cacheI18n("namespacePlaceholder")}
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                  />
                </div>
              </div>
            )}

            {purgeMode === "namespace" && (
              <div className="space-y-2">
                <div className="space-y-2">
                  <Label
                    htmlFor="purge-ns-only"
                    className="text-[13px] font-medium text-muted-foreground"
                  >
                    {cacheI18n("namespaceLabel")}
                  </Label>
                  <Input
                    id="purge-ns-only"
                    value={purgeNamespace}
                    onChange={(e) => onNamespaceChange(e.target.value)}
                    placeholder={cacheI18n("namespacePlaceholder")}
                    disabled={isMemoryTargetOnly}
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                  />
                </div>
                {isMemoryTargetOnly && (
                  <p className="text-xs text-warn">
                    {cacheI18n("memoryNoNamespaceTips")}
                  </p>
                )}
              </div>
            )}

            {purgeMode === "key" && (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <div className="space-y-2 sm:col-span-2">
                  <Label
                    htmlFor="purge-key"
                    className="text-[13px] font-medium text-muted-foreground"
                  >
                    {cacheI18n("keyLabel")}
                  </Label>
                  <Input
                    id="purge-key"
                    value={purgeKey}
                    onChange={(e) => onKeyChange(e.target.value)}
                    placeholder={cacheI18n("keyPlaceholder")}
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    className="machine"
                  />
                </div>
                <div className="space-y-2">
                  <Label
                    htmlFor="purge-ns-key"
                    className="text-[13px] font-medium text-muted-foreground"
                  >
                    {cacheI18n("namespaceLabel")}
                  </Label>
                  <Input
                    id="purge-ns-key"
                    value={purgeNamespace}
                    onChange={(e) => onNamespaceChange(e.target.value)}
                    placeholder={cacheI18n("namespacePlaceholder")}
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                  />
                </div>
              </div>
            )}

            {purgeMode === "clear_all" && (
              <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
                {cacheI18n("clearAllWarning")}
              </div>
            )}

            <div className="flex justify-end border-t border-border-subtle pt-4">
              <Button
                type="submit"
                variant={purgeMode === "clear_all" ? "destructive" : "default"}
                disabled={!canSubmit}
                className="cursor-pointer"
              >
                {purging ? (
                  <LoaderCircle className="size-4 animate-spin" />
                ) : (
                  <Trash2 className="size-4" />
                )}
                {purging ? cacheI18n("purging") : cacheI18n("runPurge")}
              </Button>
            </div>
          </form>
        )}
      </CardContent>
    </Card>
  );
}
