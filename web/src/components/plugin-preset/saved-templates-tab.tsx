import React from "react";
import { LoaderCircle, Trash2 } from "lucide-react";
import { useI18n } from "@/i18n";
import type { SavedPresetTemplate } from "@/helpers/plugin-presets";
import { SortCheckboxs } from "@/components/sort-checkboxs";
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

export function SavedTemplatesTab({
  readOnly,
  submitting,
  savedTemplates,
  selectedTemplate,
  locationNames,
  mountLocations,
  mountPosition,
  newTplName,
  newTplDesc,
  newTplPlugins,
  savePluginsKey,
  existingPluginOptions,
  onSelectTemplate,
  onRequestDeleteTemplate,
  onMountPositionChange,
  onToggleMountLocation,
  onMountSaved,
  onNewTplNameChange,
  onNewTplDescChange,
  onNewTplPluginsChange,
  onSaveFromExisting,
}: {
  readOnly: boolean;
  submitting: boolean;
  savedTemplates: SavedPresetTemplate[];
  selectedTemplate?: SavedPresetTemplate;
  locationNames: string[];
  mountLocations: string[];
  mountPosition: "prepend" | "append";
  newTplName: string;
  newTplDesc: string;
  newTplPlugins: string[];
  savePluginsKey: number;
  existingPluginOptions: { label: string; value: string; badge?: string }[];
  onSelectTemplate: (name: string) => void;
  onRequestDeleteTemplate: (name: string) => void;
  onMountPositionChange: (pos: "prepend" | "append") => void;
  onToggleMountLocation: (loc: string, checked: boolean) => void;
  onMountSaved: () => void;
  onNewTplNameChange: (val: string) => void;
  onNewTplDescChange: (val: string) => void;
  onNewTplPluginsChange: (val: string[]) => void;
  onSaveFromExisting: (e: React.FormEvent) => void;
}) {
  const presetI18n = useI18n("pluginPreset");
  const commonI18n = useI18n();

  return (
    <div className="space-y-4">
      {savedTemplates.length === 0 ? (
        <div className="rounded-md border border-dashed border-border p-4 text-sm text-muted-foreground">
          {presetI18n("savedEmpty")}
        </div>
      ) : (
        <div className="space-y-3">
          <div className="max-h-48 space-y-2 overflow-y-auto overscroll-contain">
            {savedTemplates.map((tpl) => {
              const active = selectedTemplate?.name === tpl.name;
              return (
                <div
                  key={tpl.name}
                  className={`flex items-start justify-between gap-3 rounded-md border p-2.5 transition-colors ${
                    active
                      ? "border-primary bg-primary/5"
                      : "border-border hover:bg-accent/40"
                  }`}
                >
                  <button
                    type="button"
                    aria-pressed={active}
                    className="min-w-0 flex-1 cursor-pointer text-left"
                    onClick={() => onSelectTemplate(tpl.name)}
                  >
                    <p className="min-w-0 break-words text-sm font-medium">
                      {tpl.name}
                    </p>
                    {tpl.description && (
                      <p className="mt-0.5 min-w-0 break-words text-xs text-muted-foreground">
                        {tpl.description}
                      </p>
                    )}
                    <div className="mt-1.5 flex flex-wrap gap-1">
                      {tpl.plugin_names.map((p) => (
                        <Badge
                          key={p}
                          variant="secondary"
                          className="machine min-w-0 max-w-full text-[11px] font-normal"
                        >
                          <span className="min-w-0 truncate" title={p}>
                            {p}
                          </span>
                        </Badge>
                      ))}
                    </div>
                  </button>
                  {!readOnly && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      disabled={submitting}
                      aria-label={`${commonI18n("remove")} ${tpl.name}`}
                      className="size-7 shrink-0 cursor-pointer text-muted-foreground hover:text-destructive"
                      onClick={() => onRequestDeleteTemplate(tpl.name)}
                    >
                      <Trash2 className="size-3.5" />
                    </Button>
                  )}
                </div>
              );
            })}
          </div>

          {selectedTemplate && (
            <div className="space-y-3 rounded-md border border-border p-3">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <p className="min-w-0 break-words text-sm font-medium">
                  {presetI18n("mountTitle")}: {selectedTemplate.name}
                </p>
                <Select
                  value={mountPosition}
                  onValueChange={(v) =>
                    onMountPositionChange(v as "prepend" | "append")
                  }
                >
                  <SelectTrigger className="h-9 w-full text-xs sm:h-8 sm:w-64 sm:shrink-0 sm:data-[size=default]:h-8">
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
              {locationNames.length > 0 && (
                <div className="grid max-h-28 grid-cols-2 gap-1.5 overflow-y-auto overscroll-contain rounded border border-border p-2 sm:grid-cols-3">
                  {locationNames.map((loc) => (
                    <label
                      key={loc}
                      className="flex min-w-0 cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs hover:bg-accent/50"
                    >
                      <Checkbox
                        checked={mountLocations.includes(loc)}
                        onCheckedChange={(checked) =>
                          onToggleMountLocation(loc, checked === true)
                        }
                      />
                      <span className="machine min-w-0 truncate" title={loc}>
                        {loc}
                      </span>
                    </label>
                  ))}
                </div>
              )}
              <div className="flex justify-end">
                <Button
                  type="button"
                  disabled={
                    submitting || readOnly || mountLocations.length === 0
                  }
                  onClick={onMountSaved}
                >
                  {submitting && (
                    <LoaderCircle className="size-4 animate-spin" />
                  )}
                  {presetI18n("mountSubmit")}
                </Button>
              </div>
            </div>
          )}
        </div>
      )}

      <Separator />

      <form onSubmit={onSaveFromExisting} className="space-y-3">
        <div>
          <p className="text-sm font-medium">
            {presetI18n("createFromExistingTitle")}
          </p>
          <p className="text-xs text-muted-foreground">
            {presetI18n("createFromExistingHint")}
          </p>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="existing-tpl-name">
              {presetI18n("templateNameLabel")}
            </Label>
            <Input
              id="existing-tpl-name"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              className="machine"
              value={newTplName}
              onChange={(e) => onNewTplNameChange(e.target.value)}
              placeholder={presetI18n("templateNamePlaceholder")}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="existing-tpl-desc">
              {presetI18n("templateDescLabel")}
            </Label>
            <Input
              id="existing-tpl-desc"
              value={newTplDesc}
              onChange={(e) => onNewTplDescChange(e.target.value)}
              placeholder={presetI18n("templateDescPlaceholder")}
            />
          </div>
        </div>
        <div className="space-y-1.5">
          <Label>{presetI18n("selectPluginsLabel")}</Label>
          <SortCheckboxs
            key={savePluginsKey}
            defaultValue={newTplPlugins}
            options={existingPluginOptions}
            disabled={submitting || readOnly}
            onValueChange={onNewTplPluginsChange}
          />
        </div>
        <DialogFooter>
          <Button
            type="submit"
            variant="secondary"
            className="cursor-pointer"
            disabled={submitting || readOnly}
          >
            {submitting && <LoaderCircle className="size-4 animate-spin" />}
            {presetI18n("saveTemplateOnlySubmit")}
          </Button>
        </DialogFooter>
      </form>
    </div>
  );
}
