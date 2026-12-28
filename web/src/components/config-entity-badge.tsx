import { useTranslation } from "react-i18next";
import { Badge } from "@/components/ui/badge";

interface EntityBadgeProps {
  /** Entity name; empty while creating. */
  name: string;
  isNew?: boolean;
}

/** Marks which entity a config form is editing, or that it is creating one. */
export function EntityBadge({ name, isNew }: EntityBadgeProps) {
  const { t } = useTranslation();

  if (isNew) {
    return (
      <Badge
        variant="outline"
        className="machine rounded border-signal/40 bg-signal/10 px-2 py-0.5 text-[11px] font-medium text-signal"
      >
        {t("newBadge", { defaultValue: "new" })}
      </Badge>
    );
  }
  if (!name) {
    return null;
  }
  return (
    <Badge
      variant="outline"
      title={name}
      className="machine max-w-[min(260px,68vw)] justify-start rounded border-border bg-surface-subtle px-2 py-0.5 text-[11px] font-normal text-foreground dark:bg-input-surface sm:max-w-[360px]"
    >
      <span className="min-w-0 truncate">{name}</span>
    </Badge>
  );
}
