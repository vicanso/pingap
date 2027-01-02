import * as React from "react";
import { useTranslation } from "react-i18next";
import { Check, ChevronDown, ChevronUp, Search, X } from "lucide-react";
import { pascal } from "radash";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ExFormOption, PluginCategory } from "@/constants";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import useConfigState from "@/states/config";
import useUiModeState, {
  isSimplePluginCategory,
  partitionPluginCategories,
  resolveEffectiveUiMode,
} from "@/states/ui-mode";

type PluginGroupId = "auth" | "guard" | "traffic" | "content" | "system";
type GroupFilter = "all" | PluginGroupId;

const CATEGORY_TO_GROUP: Record<string, PluginGroupId> = {
  [PluginCategory.KEY_AUTH]: "auth",
  [PluginCategory.BASIC_AUTH]: "auth",
  [PluginCategory.COMBINED_AUTH]: "auth",
  [PluginCategory.JWT]: "auth",
  [PluginCategory.HMAC_AUTH]: "auth",
  [PluginCategory.FORWARD_AUTH]: "auth",
  [PluginCategory.OIDC]: "auth",
  [PluginCategory.CSRF]: "auth",
  [PluginCategory.CORS]: "auth",
  [PluginCategory.CREDENTIAL_POOL]: "auth",

  [PluginCategory.LIMIT]: "guard",
  [PluginCategory.TOKEN_QUOTA]: "guard",
  [PluginCategory.IP_RESTRICTION]: "guard",
  [PluginCategory.UA_RESTRICTION]: "guard",
  [PluginCategory.JA4_RESTRICTION]: "guard",
  [PluginCategory.REFERER_RESTRICTION]: "guard",
  [PluginCategory.GEO_RESTRICTION]: "guard",
  [PluginCategory.URI_BLOCK]: "guard",
  [PluginCategory.BANDWIDTH_LIMIT]: "guard",
  [PluginCategory.AUTO_BAN]: "guard",

  [PluginCategory.CACHE]: "traffic",
  [PluginCategory.REDIRECT]: "traffic",
  [PluginCategory.TRAFFIC_SPLITTING]: "traffic",
  [PluginCategory.LLM_ROUTER]: "traffic",
  [PluginCategory.MIRROR]: "traffic",
  [PluginCategory.MAINTENANCE]: "traffic",
  [PluginCategory.ERROR_PAGE]: "traffic",
  [PluginCategory.PING]: "traffic",
  [PluginCategory.MOCK]: "traffic",
  [PluginCategory.HEALTH]: "traffic",

  [PluginCategory.COMPRESSION]: "content",
  [PluginCategory.ACCEPT_ENCODING]: "content",
  [PluginCategory.DIRECTORY]: "content",
  [PluginCategory.SUB_FILTER]: "content",
  [PluginCategory.IMAGE_OPTIM]: "content",
  [PluginCategory.REQUEST_ID]: "content",
  [PluginCategory.REQUEST_HEADERS]: "content",
  [PluginCategory.RESPONSE_HEADERS]: "content",

  [PluginCategory.ADMIN]: "system",
  [PluginCategory.STATS]: "system",
  [PluginCategory.STATUS_PAGE]: "system",
};

const GROUP_DEFS: { id: GroupFilter; labelKey: string }[] = [
  { id: "all", labelKey: "groupAll" },
  { id: "auth", labelKey: "groupAuth" },
  { id: "guard", labelKey: "groupGuard" },
  { id: "traffic", labelKey: "groupTraffic" },
  { id: "content", labelKey: "groupContent" },
  { id: "system", labelKey: "groupSystem" },
];

function resolveGroup(slug: string): PluginGroupId {
  return CATEGORY_TO_GROUP[slug] || "system";
}

function getOptionValue(opt: ExFormOption): string {
  if (typeof opt.value === "string") {
    return opt.value;
  }
  return opt.option;
}

export interface PluginCategoryPickerProps {
  options: ExFormOption[];
  value: string;
  disabled?: boolean;
  onChange: (value: string) => void;
}

export function PluginCategoryPicker({
  options,
  value,
  disabled,
  onChange,
}: PluginCategoryPickerProps) {
  const { t, i18n } = useTranslation();
  const pluginI18n = useI18n("plugin");
  const configData = useConfigState((state) => state.data);
  const explicitUiMode = useUiModeState((state) => state.explicitMode);
  const uiMode = resolveEffectiveUiMode(explicitUiMode, configData);

  const [query, setQuery] = React.useState("");
  const [group, setGroup] = React.useState<GroupFilter>("all");
  const [showAllPro, setShowAllPro] = React.useState(false);

  const normalized = React.useMemo(() => {
    const activeLanguage = i18n.resolvedLanguage ?? i18n.language;
    void activeLanguage;
    return options.map((opt) => {
      const slug = getOptionValue(opt);
      const localizedName = t(`plugin.categoryMeta.${slug}.name`, {
        defaultValue: "",
      });
      const description = t(`plugin.categoryMeta.${slug}.desc`, {
        defaultValue: "",
      });
      const keywords = t(`plugin.categoryMeta.${slug}.keywords`, {
        defaultValue: "",
      });
      const displayName =
        opt.label && opt.label !== slug
          ? opt.label
          : localizedName || pascal(slug);
      const itemGroup = resolveGroup(slug);
      return {
        slug,
        displayName,
        description,
        keywords,
        group: itemGroup,
        isSimple: isSimplePluginCategory(slug),
      };
    });
  }, [options, t, i18n.language, i18n.resolvedLanguage]);

  const partitioned = React.useMemo(
    () =>
      partitionPluginCategories(normalized, (item) => item.slug, uiMode, value),
    [normalized, uiMode, value],
  );

  const searching = query.trim().length > 0;
  // In Simple mode, keep common solo-dev plugins (+ active selection) first and
  // tuck remaining pro plugins behind a 1-click toggle unless searching.
  const visiblePool = React.useMemo(() => {
    if (uiMode === "pro" || showAllPro || searching) {
      return [...partitioned.primary, ...partitioned.proExtras];
    }
    return partitioned.primary;
  }, [uiMode, showAllPro, searching, partitioned]);

  const groupCounts = React.useMemo(() => {
    const counts: Record<GroupFilter, number> = {
      all: visiblePool.length,
      auth: 0,
      guard: 0,
      traffic: 0,
      content: 0,
      system: 0,
    };
    for (const item of visiblePool) {
      counts[item.group] += 1;
    }
    return counts;
  }, [visiblePool]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return visiblePool.filter((item) => {
      if (group !== "all" && item.group !== group) {
        return false;
      }
      if (!q) {
        return true;
      }
      return (
        item.slug.toLowerCase().includes(q) ||
        item.displayName.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q) ||
        item.keywords.toLowerCase().includes(q)
      );
    });
  }, [visiblePool, group, query]);

  const hiddenProCount = React.useMemo(() => {
    if (uiMode === "pro" || showAllPro || searching) {
      return 0;
    }
    return partitioned.proExtras.filter(
      (item) => group === "all" || item.group === group,
    ).length;
  }, [uiMode, showAllPro, searching, partitioned.proExtras, group]);

  return (
    <div className="space-y-3">
      <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative w-full sm:max-w-sm">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            type="text"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            enterKeyHint="search"
            value={query}
            disabled={disabled}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
              }
            }}
            placeholder={pluginI18n("categorySearchPlaceholder")}
            className="h-8 pl-8 pr-7 text-base sm:text-[13px]"
          />
          {query && (
            <button
              type="button"
              disabled={disabled}
              onClick={() => setQuery("")}
              aria-label={t("clearSearch", { defaultValue: "Clear search" })}
              className="absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer rounded-sm p-0.5 text-muted-foreground hover:text-foreground"
            >
              <X className="size-3.5" />
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1">
          {GROUP_DEFS.map((def) => {
            const count = groupCounts[def.id];
            if (def.id !== "all" && count === 0) {
              return null;
            }
            const active = group === def.id;
            return (
              <button
                key={def.id}
                type="button"
                disabled={disabled}
                onClick={() => setGroup(def.id)}
                className={cn(
                  "inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-[12px] transition-[color,background-color,border-color,transform] duration-150 ease-out active:scale-[0.98]",
                  active
                    ? "border-foreground/30 bg-foreground/8 font-medium text-foreground"
                    : "border-border bg-card text-muted-foreground hover:border-border/80 hover:text-foreground",
                  disabled && "pointer-events-none opacity-50",
                )}
              >
                <span>{pluginI18n(def.labelKey)}</span>
                <span className="figure text-[11px] opacity-70">{count}</span>
              </button>
            );
          })}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-md border border-dashed border-border bg-card/50 px-4 py-6 text-center text-[13px] text-muted-foreground">
          {pluginI18n("categoryEmpty")}
        </div>
      ) : (
        <div className="grid max-h-80 gap-2 overflow-y-auto overscroll-contain p-0.5 pr-1 sm:grid-cols-2 lg:grid-cols-3">
          {filtered.map((item) => {
            const selected = item.slug === value;
            return (
              <button
                key={item.slug}
                type="button"
                disabled={disabled}
                onClick={() => onChange(item.slug)}
                aria-pressed={selected}
                className={cn(
                  "group flex cursor-pointer items-center justify-between gap-2 rounded-md border px-3 py-2 text-left transition-[border-color,background-color,box-shadow,transform] duration-150 ease-out active:scale-[0.98]",
                  selected
                    ? "border-primary bg-primary/[0.06] ring-1 ring-primary/20"
                    : "border-border bg-card hover:border-foreground/25 hover:bg-accent/40",
                  disabled && "pointer-events-none opacity-60",
                )}
              >
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-1.5">
                    <span
                      className={cn(
                        "block truncate text-[13px] font-medium",
                        selected ? "text-foreground" : "text-foreground/90",
                      )}
                    >
                      {item.displayName}
                    </span>
                    {uiMode === "simple" && !item.isSimple && (
                      <Badge
                        variant="outline"
                        className="shrink-0 px-1 py-0 text-[11px] font-normal text-muted-foreground"
                      >
                        {pluginI18n("proBadge")}
                      </Badge>
                    )}
                  </span>
                  {item.description && (
                    <span
                      className="mt-0.5 block truncate text-[11.5px] text-muted-foreground"
                      title={item.description}
                    >
                      {item.description}
                    </span>
                  )}
                  <span className="machine mt-0.5 block truncate text-[11px] text-muted-foreground/80">
                    {item.slug}
                  </span>
                </span>
                <span
                  className={cn(
                    "flex size-4 shrink-0 items-center justify-center rounded-full border transition-colors",
                    selected
                      ? "border-primary bg-primary text-primary-foreground"
                      : "border-border bg-background text-transparent group-hover:border-muted-foreground/40",
                  )}
                >
                  <Check className="size-2.5 stroke-[2.5]" />
                </span>
              </button>
            );
          })}
        </div>
      )}

      {uiMode === "simple" &&
        !searching &&
        partitioned.proExtras.length > 0 &&
        (hiddenProCount > 0 || showAllPro) && (
          <div className="flex items-center pt-0.5">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={disabled}
              className="h-7 cursor-pointer gap-1.5 px-2 text-xs text-muted-foreground hover:text-foreground"
              onClick={() => setShowAllPro((prev) => !prev)}
            >
              {showAllPro ? (
                <>
                  <ChevronUp className="size-3.5" />
                  <span>{pluginI18n("showSimplePluginsOnly")}</span>
                </>
              ) : (
                <>
                  <ChevronDown className="size-3.5" />
                  <span>
                    {pluginI18n("showAllProPlugins", { count: hiddenProCount })}
                  </span>
                </>
              )}
            </Button>
          </div>
        )}
    </div>
  );
}
