import { Cpu } from "lucide-react";
import { useI18n } from "@/i18n";
import { Card, CardContent, CardHeader } from "@/components/ui/card";

export interface RuntimeMetadataRow {
  key: string;
  label: string;
  value: string;
  codeTag?: boolean;
}

interface RuntimeMetadataCardProps {
  runtimeRows: RuntimeMetadataRow[];
  features: string[];
  builtinPlugins: { name: string; category: string; step: string }[];
}

export function RuntimeMetadataCard({
  runtimeRows,
  features,
  builtinPlugins,
}: RuntimeMetadataCardProps) {
  const homeI18n = useI18n("home");

  return (
    <Card className="min-w-0 border-border xl:col-span-4">
      <CardHeader className="flex flex-row items-center justify-between gap-2 border-b bg-surface-subtle px-4 py-3 sm:px-5">
        <h2 className="region-label">{homeI18n("runtimeBuildTitle")}</h2>
        <Cpu className="size-4 shrink-0 text-muted-foreground" />
      </CardHeader>
      <CardContent className="space-y-4 p-4 sm:p-5">
        {runtimeRows.length > 0 && (
          <div className="divide-y divide-border-subtle text-[13px]">
            {runtimeRows.map((item) => (
              <div
                key={item.key}
                className="flex min-w-0 items-center justify-between gap-3 py-2 first:pt-0 last:pb-0"
              >
                <span className="shrink-0 text-xs text-muted-foreground">
                  {item.label}
                </span>
                {item.codeTag ? (
                  <span
                    title={item.value}
                    className="machine min-w-0 truncate rounded border border-border bg-surface-subtle px-2 py-0.5 text-xs font-medium text-foreground dark:bg-input-surface"
                  >
                    {item.value}
                  </span>
                ) : (
                  <span
                    title={item.value}
                    className="machine min-w-0 truncate text-right text-xs font-medium text-card-foreground"
                  >
                    {item.value}
                  </span>
                )}
              </div>
            ))}
          </div>
        )}

        {features.length > 0 && (
          <div className="space-y-2 border-t border-border pt-3">
            <div className="text-xs font-medium text-muted-foreground">
              {homeI18n("buildFeaturesLabel")}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {features.map((feat) => (
                <span
                  key={feat}
                  className="machine rounded border border-border bg-surface-subtle px-2 py-0.5 text-[11px] font-medium text-foreground dark:bg-input-surface"
                >
                  {feat}
                </span>
              ))}
            </div>
          </div>
        )}

        {builtinPlugins.length > 0 && (
          <div className="space-y-2 border-t border-border pt-3">
            <div className="text-xs font-medium text-muted-foreground">
              {homeI18n("builtinPluginsLabel")}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {builtinPlugins.map((plugin) => (
                <span
                  key={plugin.name}
                  title={`${plugin.category} (${plugin.step})`}
                  className="machine rounded border border-signal/35 bg-signal/10 px-2 py-0.5 text-[11px] font-medium text-foreground"
                >
                  {plugin.name}
                </span>
              ))}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
