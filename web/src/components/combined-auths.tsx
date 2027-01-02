import * as React from "react";
import { Plus, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/lib/utils";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import { random } from "@/helpers/util";
import { useI18n } from "@/i18n";

interface CombinedAuth {
  app_id: string;
  ip_list: string[];
  secret: string;
  deviation: number;
}

interface CombinedAuthRow extends CombinedAuth {
  id: string;
  ipText: string;
  deviationText: string;
}

interface CombinedAuthsProps extends Omit<
  React.HTMLAttributes<HTMLDivElement>,
  "defaultValue"
> {
  defaultValue?: CombinedAuth[];
  onValueChange: (values: CombinedAuth[]) => void;
  className?: string;
  disabled?: boolean;
}

function buildAuthRows(defaultValue: CombinedAuth[]): CombinedAuthRow[] {
  const rows = defaultValue.map((item) => {
    const deviation = item.deviation ?? 10;
    return {
      id: random(),
      app_id: item.app_id || "",
      ip_list: item.ip_list || [],
      ipText: (item.ip_list || []).join(","),
      secret: item.secret || "",
      deviation,
      deviationText: String(deviation),
    };
  });
  if (rows.length === 0) {
    rows.push({
      id: random(),
      app_id: "",
      ip_list: [],
      ipText: "",
      secret: "",
      deviation: 10,
      deviationText: "10",
    });
  }
  return rows;
}

export const CombinedAuths = React.forwardRef<
  HTMLDivElement,
  CombinedAuthsProps
>(
  (
    { defaultValue = [], className, onValueChange, disabled = false, ...props },
    ref,
  ) => {
    const { t } = useTranslation();
    const pluginI18n = useI18n("plugin");
    const [inputs, setInputs] = React.useState(() =>
      buildAuthRows(defaultValue),
    );

    const commit = (next: CombinedAuthRow[]) => {
      if (disabled) {
        return;
      }
      setInputs(next);
      const out: CombinedAuth[] = [];
      next.forEach((item) => {
        const appId = item.app_id.trim();
        const secret = item.secret.trim();
        if (!appId || !secret) {
          return;
        }
        out.push({
          app_id: appId,
          ip_list: item.ip_list,
          secret,
          deviation: item.deviation,
        });
      });
      onValueChange(out);
    };

    const preventEnterSubmit = (e: React.KeyboardEvent<HTMLInputElement>) => {
      if (e.key === "Enter") {
        e.preventDefault();
      }
    };

    const updateRow = (
      index: number,
      patch: Partial<Omit<CombinedAuthRow, "id">>,
    ) => {
      if (disabled) {
        return;
      }
      const next = inputs.map((row, idx) =>
        idx === index ? { ...row, ...patch } : row,
      );
      commit(next);
    };

    const addRow = () => {
      if (disabled) {
        return;
      }
      setInputs((prev) => [
        ...prev,
        {
          id: random(),
          app_id: "",
          ip_list: [],
          ipText: "",
          secret: "",
          deviation: 10,
          deviationText: "10",
        },
      ]);
    };

    const removeRow = (index: number) => {
      if (disabled) {
        return;
      }
      if (inputs.length === 1) {
        const cleared: CombinedAuthRow[] = [
          {
            id: inputs[0].id,
            app_id: "",
            ip_list: [],
            ipText: "",
            secret: "",
            deviation: 10,
            deviationText: "10",
          },
        ];
        commit(cleared);
        return;
      }
      const next = inputs.filter((_, idx) => idx !== index);
      commit(next);
    };

    return (
      <div className={cn("space-y-3", className)} ref={ref} {...props}>
        {inputs.map((item, index) => {
          const trimmedAppId = item.app_id.trim();
          const trimmedSecret = item.secret.trim();
          const hasAnyInput = Boolean(
            trimmedAppId ||
            trimmedSecret ||
            item.ipText.trim() ||
            item.deviationText.trim() !== "10" ||
            inputs.length > 1,
          );
          const isIncomplete =
            hasAnyInput && (!trimmedAppId || !trimmedSecret);
          return (
            <div
              key={item.id}
              className={cn(
                "rounded-lg border border-border bg-surface-subtle/40 p-4",
                isIncomplete && "border-warn/50",
              )}
            >
              <div className="mb-3 flex items-center justify-between gap-2">
                <span className="figure text-xs font-medium text-muted-foreground">
                  {pluginI18n("combinedAuthAuthParameters")} #{index + 1}
                </span>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  disabled={disabled}
                  aria-label={t("formControls.removeItem")}
                  className="size-7 cursor-pointer text-muted-foreground hover:text-destructive"
                  onClick={() => removeRow(index)}
                >
                  <Trash2 className="size-3.5" />
                </Button>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <Label
                    htmlFor={`${item.id}-app-id`}
                    className="text-xs text-muted-foreground"
                  >
                    {t("combinedAuthAppId", { defaultValue: "App ID" })}
                  </Label>
                  <Input
                    id={`${item.id}-app-id`}
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    disabled={disabled}
                    className="machine"
                    value={item.app_id}
                    placeholder={pluginI18n("combinedAuthAuthAppIdPlaceholder")}
                    onKeyDown={preventEnterSubmit}
                    onChange={(e) =>
                      updateRow(index, { app_id: e.target.value })
                    }
                  />
                </div>
                <div className="space-y-1">
                  <Label
                    htmlFor={`${item.id}-secret`}
                    className="text-xs text-muted-foreground"
                  >
                    {t("combinedAuthSecret", { defaultValue: "Secret" })}
                  </Label>
                  <Input
                    id={`${item.id}-secret`}
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    disabled={disabled}
                    className="machine"
                    value={item.secret}
                    placeholder={pluginI18n(
                      "combinedAuthAuthSecretPlaceholder",
                    )}
                    onKeyDown={preventEnterSubmit}
                    onChange={(e) =>
                      updateRow(index, { secret: e.target.value })
                    }
                  />
                </div>
                <div className="space-y-1">
                  <Label
                    htmlFor={`${item.id}-ip-list`}
                    className="text-xs text-muted-foreground"
                  >
                    {t("combinedAuthIpList", {
                      defaultValue: "IP Allowlist (comma-separated)",
                    })}
                  </Label>
                  <Input
                    id={`${item.id}-ip-list`}
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    disabled={disabled}
                    className="machine"
                    value={item.ipText}
                    placeholder={pluginI18n(
                      "combinedAuthAuthIpListPlaceholder",
                    )}
                    onKeyDown={preventEnterSubmit}
                    onChange={(e) => {
                      const ipText = e.target.value;
                      const ipList = ipText
                        .split(",")
                        .map((s) => s.trim())
                        .filter(Boolean);
                      updateRow(index, { ipText, ip_list: ipList });
                    }}
                  />
                </div>
                <div className="space-y-1">
                  <Label
                    htmlFor={`${item.id}-deviation`}
                    className="text-xs text-muted-foreground"
                  >
                    {t("combinedAuthDeviation", {
                      defaultValue: "Clock Skew Deviation (s)",
                    })}
                  </Label>
                  <Input
                    id={`${item.id}-deviation`}
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    disabled={disabled}
                    className="machine"
                    type="number"
                    value={item.deviationText}
                    placeholder={pluginI18n(
                      "combinedAuthAuthDeviationPlaceholder",
                    )}
                    onKeyDown={preventEnterSubmit}
                    onChange={(e) => {
                      const deviationText = e.target.value;
                      const trimmed = deviationText.trim();
                      const parsed = trimmed === "" ? 10 : Number(trimmed);
                      updateRow(index, {
                        deviationText,
                        deviation: Number.isFinite(parsed) ? parsed : 10,
                      });
                    }}
                  />
                </div>
              </div>
              {isIncomplete && (
                <p className="mt-2.5 text-xs text-warn">
                  {t("combinedAuthIncomplete", {
                    defaultValue:
                      "Both App ID and Secret are required for this entry to be saved.",
                  })}
                </p>
              )}
            </div>
          );
        })}
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={disabled}
          className="h-8 cursor-pointer gap-1.5 text-xs"
          onClick={addRow}
        >
          <Plus className="size-3.5" />
          {pluginI18n("combinedAuthAuthAdd")}
        </Button>
      </div>
    );
  },
);

CombinedAuths.displayName = "CombinedAuths";
