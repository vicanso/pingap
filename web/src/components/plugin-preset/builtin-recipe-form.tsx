import React from "react";
import { LoaderCircle } from "lucide-react";
import { useI18n } from "@/i18n";
import type { PresetPluginDef } from "@/states/config";
import type { BuiltinRecipe } from "@/helpers/plugin-presets";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { DialogFooter } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";

export function BuiltinRecipeForm({
  readOnly,
  submitting,
  recipe,
  prefix,
  position,
  allowIpsInput,
  basicAuthInput,
  enableUriBlock,
  uriBlockDryRun,
  enableSecurityHeaders,
  rateMax,
  corsOrigin,
  authKind,
  forwardAuthUrl,
  enableAutoBan,
  overwritePlugins,
  saveAsTemplate,
  templateName,
  templateDesc,
  locationNames,
  selectedLocations,
  builtPlugins,
  onRecipeChange,
  onPrefixChange,
  onPositionChange,
  onAllowIpsChange,
  onBasicAuthChange,
  onEnableUriBlockChange,
  onUriBlockDryRunChange,
  onEnableSecurityHeadersChange,
  onRateMaxChange,
  onCorsOriginChange,
  onAuthKindChange,
  onForwardAuthUrlChange,
  onEnableAutoBanChange,
  onOverwritePluginsChange,
  onSaveAsTemplateChange,
  onTemplateNameChange,
  onTemplateDescChange,
  onSelectedLocationsChange,
  onToggleLocation,
  onCancel,
  onSubmit,
}: {
  readOnly: boolean;
  submitting: boolean;
  recipe: BuiltinRecipe;
  prefix: string;
  position: "prepend" | "append";
  allowIpsInput: string;
  basicAuthInput: string;
  enableUriBlock: boolean;
  uriBlockDryRun: boolean;
  enableSecurityHeaders: boolean;
  rateMax: string;
  corsOrigin: string;
  authKind: "basic_auth" | "forward_auth";
  forwardAuthUrl: string;
  enableAutoBan: boolean;
  overwritePlugins: boolean;
  saveAsTemplate: boolean;
  templateName: string;
  templateDesc: string;
  locationNames: string[];
  selectedLocations: string[];
  builtPlugins: PresetPluginDef[];
  onRecipeChange: (recipe: BuiltinRecipe) => void;
  onPrefixChange: (prefix: string) => void;
  onPositionChange: (position: "prepend" | "append") => void;
  onAllowIpsChange: (val: string) => void;
  onBasicAuthChange: (val: string) => void;
  onEnableUriBlockChange: (val: boolean) => void;
  onUriBlockDryRunChange: (val: boolean) => void;
  onEnableSecurityHeadersChange: (val: boolean) => void;
  onRateMaxChange: (val: string) => void;
  onCorsOriginChange: (val: string) => void;
  onAuthKindChange: (val: "basic_auth" | "forward_auth") => void;
  onForwardAuthUrlChange: (val: string) => void;
  onEnableAutoBanChange: (val: boolean) => void;
  onOverwritePluginsChange: (val: boolean) => void;
  onSaveAsTemplateChange: (val: boolean) => void;
  onTemplateNameChange: (val: string) => void;
  onTemplateDescChange: (val: string) => void;
  onSelectedLocationsChange: (locs: string[]) => void;
  onToggleLocation: (name: string, checked: boolean) => void;
  onCancel: () => void;
  onSubmit: (e: React.FormEvent) => void;
}) {
  const presetI18n = useI18n("pluginPreset");
  const commonI18n = useI18n();

  return (
    <form onSubmit={onSubmit} className="space-y-4">
      <div className="space-y-2">
        <Label>{presetI18n("builtinSelectLabel")}</Label>
        <div className="grid gap-2 sm:grid-cols-2">
          {(
            [
              [
                "access_list",
                presetI18n("recipeAccessList"),
                presetI18n("recipeAccessListDesc"),
              ],
              [
                "hardening",
                presetI18n("recipeHardening"),
                presetI18n("recipeHardeningDesc"),
              ],
              [
                "api_guard",
                presetI18n("recipeApiGuard"),
                presetI18n("recipeApiGuardDesc"),
              ],
              [
                "static_perf",
                presetI18n("recipeStaticPerf"),
                presetI18n("recipeStaticPerfDesc"),
              ],
              [
                "auth_app",
                presetI18n("recipeAuthApp"),
                presetI18n("recipeAuthAppDesc"),
              ],
              [
                "lan_allowlist",
                presetI18n("recipeLanAllowlist"),
                presetI18n("recipeLanAllowlistDesc"),
              ],
            ] as const
          ).map(([key, title, desc]) => (
            <button
              key={key}
              type="button"
              aria-pressed={recipe === key}
              onClick={() => onRecipeChange(key)}
              className={`min-w-0 cursor-pointer rounded-md border p-2.5 text-left transition-[border-color,background-color,transform] duration-150 ease-out active:scale-[0.98] ${
                recipe === key
                  ? "border-primary bg-primary/5"
                  : "border-border hover:bg-accent/50"
              }`}
            >
              <p className="min-w-0 break-words text-sm font-medium">{title}</p>
              <p className="mt-0.5 min-w-0 break-words text-xs text-muted-foreground">
                {desc}
              </p>
            </button>
          ))}
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1.5">
          <Label htmlFor="preset-prefix">{presetI18n("prefixLabel")}</Label>
          <Input
            id="preset-prefix"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            className="machine"
            value={prefix}
            onChange={(e) => onPrefixChange(e.target.value)}
            placeholder={presetI18n("prefixPlaceholder")}
          />
        </div>
        <div className="space-y-1.5">
          <Label>{presetI18n("positionLabel")}</Label>
          <Select
            value={position}
            onValueChange={(v) => onPositionChange(v as "prepend" | "append")}
          >
            <SelectTrigger className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="prepend">
                {presetI18n("positionPrepend")}
              </SelectItem>
              <SelectItem value="append">
                {presetI18n("positionAppend")}
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>

      {(recipe === "access_list" || recipe === "lan_allowlist") && (
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label htmlFor="preset-ips">{presetI18n("allowIpsLabel")}</Label>
            <Textarea
              id="preset-ips"
              rows={2}
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              className="machine"
              value={allowIpsInput}
              onChange={(e) => onAllowIpsChange(e.target.value)}
              placeholder={presetI18n("allowIpsPlaceholder")}
            />
          </div>
          {recipe === "access_list" && (
            <div className="space-y-1.5">
              <Label htmlFor="preset-auth">
                {presetI18n("basicAuthLabel")}
              </Label>
              <Textarea
                id="preset-auth"
                rows={2}
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                className="machine"
                value={basicAuthInput}
                onChange={(e) => onBasicAuthChange(e.target.value)}
                placeholder={presetI18n("basicAuthPlaceholder")}
              />
              <p className="text-xs text-muted-foreground">
                {presetI18n("basicAuthHint")}
              </p>
            </div>
          )}
          <div className="flex items-center justify-between gap-3">
            <Label
              htmlFor="preset-sec-hdr"
              className="cursor-pointer font-normal"
            >
              {presetI18n("enableSecurityHeadersLabel")}
            </Label>
            <Switch
              id="preset-sec-hdr"
              checked={enableSecurityHeaders}
              onCheckedChange={onEnableSecurityHeadersChange}
            />
          </div>
          {recipe === "access_list" && (
            <div className="flex items-center justify-between gap-3">
              <Label
                htmlFor="preset-uri-blk"
                className="cursor-pointer font-normal"
              >
                {presetI18n("enableUriBlockLabel")}
              </Label>
              <Switch
                id="preset-uri-blk"
                checked={enableUriBlock}
                onCheckedChange={onEnableUriBlockChange}
              />
            </div>
          )}
        </div>
      )}

      {recipe === "auth_app" && (
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label>{presetI18n("authTypeLabel")}</Label>
            <Select
              value={authKind}
              onValueChange={(v) =>
                onAuthKindChange(v as "basic_auth" | "forward_auth")
              }
            >
              <SelectTrigger className="w-full cursor-pointer">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="basic_auth" className="cursor-pointer">
                  {presetI18n("authTypeBasic")}
                </SelectItem>
                <SelectItem value="forward_auth" className="cursor-pointer">
                  {presetI18n("authTypeForward")}
                </SelectItem>
              </SelectContent>
            </Select>
          </div>
          {authKind === "basic_auth" ? (
            <div className="space-y-1.5">
              <Label htmlFor="preset-auth-app">
                {presetI18n("basicAuthLabel")}
              </Label>
              <Textarea
                id="preset-auth-app"
                rows={2}
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                className="machine"
                value={basicAuthInput}
                onChange={(e) => onBasicAuthChange(e.target.value)}
                placeholder={presetI18n("basicAuthPlaceholder")}
              />
              <p className="text-xs text-muted-foreground">
                {presetI18n("basicAuthHint")}
              </p>
            </div>
          ) : (
            <div className="space-y-1.5">
              <Label htmlFor="preset-forward-url">
                {presetI18n("forwardAuthUrlLabel")}
              </Label>
              <Input
                id="preset-forward-url"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                className="machine"
                value={forwardAuthUrl}
                onChange={(e) => onForwardAuthUrlChange(e.target.value)}
                placeholder="http://127.0.0.1:4180/oauth2/auth"
              />
            </div>
          )}
          <div className="flex items-center justify-between gap-3">
            <Label
              htmlFor="preset-auth-sec-hdr"
              className="cursor-pointer font-normal"
            >
              {presetI18n("enableSecurityHeadersLabel")}
            </Label>
            <Switch
              id="preset-auth-sec-hdr"
              checked={enableSecurityHeaders}
              onCheckedChange={onEnableSecurityHeadersChange}
            />
          </div>
        </div>
      )}

      {recipe === "hardening" && (
        <div className="flex items-center justify-between gap-3">
          <Label
            htmlFor="preset-autoban"
            className="cursor-pointer font-normal"
          >
            {presetI18n("enableAutoBanLabel")}
          </Label>
          <Switch
            id="preset-autoban"
            checked={enableAutoBan}
            onCheckedChange={onEnableAutoBanChange}
          />
        </div>
      )}

      {(recipe === "hardening" || recipe === "api_guard") && (
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="preset-rate">{presetI18n("rateMaxLabel")}</Label>
            <Input
              id="preset-rate"
              type="number"
              min={1}
              value={rateMax}
              onChange={(e) => onRateMaxChange(e.target.value)}
            />
          </div>
          {recipe === "api_guard" && (
            <div className="space-y-1.5">
              <Label htmlFor="preset-cors">
                {presetI18n("corsOriginLabel")}
              </Label>
              <Input
                id="preset-cors"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                className="machine"
                value={corsOrigin}
                onChange={(e) => onCorsOriginChange(e.target.value)}
              />
            </div>
          )}
        </div>
      )}

      {((recipe === "access_list" && enableUriBlock) ||
        recipe === "hardening") && (
        <div className="flex items-center justify-between gap-3">
          <Label
            htmlFor="preset-dry-run"
            className="cursor-pointer font-normal"
          >
            {presetI18n("uriBlockDryRunLabel")}
          </Label>
          <Switch
            id="preset-dry-run"
            checked={uriBlockDryRun}
            onCheckedChange={onUriBlockDryRunChange}
          />
        </div>
      )}

      <div className="flex items-center justify-between gap-3">
        <Label
          htmlFor="preset-overwrite"
          className="cursor-pointer font-normal"
        >
          {presetI18n("overwritePluginsLabel")}
        </Label>
        <Switch
          id="preset-overwrite"
          checked={overwritePlugins}
          onCheckedChange={onOverwritePluginsChange}
        />
      </div>

      <Separator />

      <div className="space-y-2.5">
        <div className="flex items-center justify-between gap-3">
          <Label
            htmlFor="preset-save-tpl"
            className="cursor-pointer font-medium"
          >
            {presetI18n("saveAsTemplateLabel")}
          </Label>
          <Switch
            id="preset-save-tpl"
            checked={saveAsTemplate}
            onCheckedChange={onSaveAsTemplateChange}
          />
        </div>
        {saveAsTemplate && (
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="preset-tpl-name">
                {presetI18n("templateNameLabel")}
              </Label>
              <Input
                id="preset-tpl-name"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                className="machine"
                value={templateName}
                onChange={(e) => onTemplateNameChange(e.target.value)}
                placeholder={presetI18n("templateNamePlaceholder")}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="preset-tpl-desc">
                {presetI18n("templateDescLabel")}
              </Label>
              <Input
                id="preset-tpl-desc"
                value={templateDesc}
                onChange={(e) => onTemplateDescChange(e.target.value)}
                placeholder={presetI18n("templateDescPlaceholder")}
              />
            </div>
          </div>
        )}
      </div>

      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <Label>{presetI18n("locationsLabel")}</Label>
          {locationNames.length > 0 && (
            <div className="flex items-center gap-2 text-xs">
              <button
                type="button"
                className="cursor-pointer text-primary hover:underline"
                onClick={() => onSelectedLocationsChange(locationNames)}
              >
                {presetI18n("selectAll")}
              </button>
              <button
                type="button"
                className="cursor-pointer text-muted-foreground hover:underline"
                onClick={() => onSelectedLocationsChange([])}
              >
                {presetI18n("clearAll")}
              </button>
            </div>
          )}
        </div>
        {locationNames.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            {presetI18n("noLocations")}
          </p>
        ) : (
          <div className="grid max-h-32 grid-cols-2 gap-1.5 overflow-y-auto overscroll-contain rounded-md border border-border p-2 sm:grid-cols-3">
            {locationNames.map((loc) => (
              <label
                key={loc}
                className="flex min-w-0 cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs hover:bg-accent/50"
              >
                <Checkbox
                  checked={selectedLocations.includes(loc)}
                  onCheckedChange={(checked) =>
                    onToggleLocation(loc, checked === true)
                  }
                />
                <span className="machine min-w-0 truncate" title={loc}>
                  {loc}
                </span>
              </label>
            ))}
          </div>
        )}
      </div>

      <div className="rounded-md border border-border bg-muted/40 px-3 py-2.5">
        <p className="mb-1.5 text-xs font-medium text-muted-foreground">
          {presetI18n("previewPluginsLabel")}
        </p>
        <div className="flex flex-wrap gap-1.5">
          {builtPlugins.map((item) => (
            <Badge
              key={item.name}
              variant="secondary"
              className="machine min-w-0 max-w-full font-normal"
            >
              <span
                className="min-w-0 truncate"
                title={`${item.name} (${String(item.config.category)})`}
              >
                {item.name} ({String(item.config.category)})
              </span>
            </Badge>
          ))}
        </div>
      </div>

      <DialogFooter>
        <Button
          type="button"
          variant="outline"
          onClick={onCancel}
          disabled={submitting}
        >
          {commonI18n("cancel")}
        </Button>
        <Button type="submit" disabled={submitting || readOnly}>
          {submitting && <LoaderCircle className="size-4 animate-spin" />}
          {presetI18n("applySubmit")}
        </Button>
      </DialogFooter>
    </form>
  );
}
