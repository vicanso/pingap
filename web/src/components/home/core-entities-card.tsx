import { Link } from "react-router-dom";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { SERVERS } from "@/routers";
import type {
  HomeCoreEntityRow,
  HomeEntityStatusTone,
} from "@/helpers/locations-upstreams";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

function statusDotClass(tone: HomeEntityStatusTone): string {
  switch (tone) {
    case "ok":
      return "bg-ok";
    case "warn":
      return "bg-warn";
    case "down":
      return "bg-down";
    default:
      return "bg-muted-foreground/60";
  }
}

interface CoreEntitiesCardProps {
  coreEntities: HomeCoreEntityRow[];
  showAllEntities: boolean;
  onToggleShowAll: () => void;
}

export function CoreEntitiesCard({
  coreEntities,
  showAllEntities,
  onToggleShowAll,
}: CoreEntitiesCardProps) {
  const homeI18n = useI18n("home");
  const visibleCoreEntities = showAllEntities
    ? coreEntities
    : coreEntities.slice(0, 10);

  return (
    <Card className="overflow-hidden border-border">
      <CardHeader className="flex flex-row items-center justify-between gap-2 border-b bg-surface-subtle px-4 py-3 sm:px-5">
        <h2 className="region-label">{homeI18n("coreEntitiesTitle")}</h2>
        <div className="flex items-center gap-2.5">
          <span className="machine text-xs text-muted-foreground">
            {homeI18n("coreEntitiesLoaded", {
              count: coreEntities.length,
            })}
          </span>
          {coreEntities.length > 10 && (
            <button
              type="button"
              onClick={onToggleShowAll}
              className="cursor-pointer text-xs font-medium text-signal hover:underline"
            >
              {showAllEntities
                ? homeI18n("entityShowLess")
                : homeI18n("entityShowAll", {
                    count: coreEntities.length,
                  })}
            </button>
          )}
        </div>
      </CardHeader>
      <CardContent className="p-0">
        {coreEntities.length === 0 ? (
          <div className="px-4 py-6 text-sm text-muted-foreground sm:px-5">
            <Link
              to={SERVERS}
              className="underline-offset-2 hover:text-signal hover:underline"
            >
              {homeI18n("configureHint")}
            </Link>
          </div>
        ) : (
          <>
            <div className="divide-y divide-border-subtle sm:hidden">
              {visibleCoreEntities.map((row) => (
                <Link
                  key={row.key}
                  to={row.link}
                  className="flex min-w-0 flex-col gap-1 px-4 py-3 transition-colors hover:bg-accent/50"
                >
                  <div className="flex min-w-0 items-center justify-between gap-2">
                    <span
                      title={row.name}
                      className="machine min-w-0 flex-1 truncate text-sm font-medium text-foreground"
                    >
                      {row.name}
                    </span>
                    <span className="inline-flex shrink-0 items-center gap-1.5 text-xs text-foreground">
                      <span
                        className={cn(
                          "size-1.5 shrink-0 rounded-full",
                          statusDotClass(row.statusTone),
                        )}
                      />
                      <span>{row.statusText}</span>
                    </span>
                  </div>
                  <div className="flex min-w-0 items-center justify-between gap-2 text-xs text-muted-foreground">
                    <span className="shrink-0">{row.type}</span>
                    <span
                      title={row.summary}
                      className="machine min-w-0 truncate text-right"
                    >
                      {row.summary}
                    </span>
                  </div>
                </Link>
              ))}
            </div>

            <div className="hidden overflow-x-auto sm:block">
              <Table className="table-fixed">
                <colgroup>
                  <col className="w-[28%]" />
                  <col className="w-[16%]" />
                  <col className="w-[36%]" />
                  <col className="w-[20%]" />
                </colgroup>
                <TableHeader className="bg-surface-subtle/75 dark:bg-surface-subtle/40">
                  <TableRow className="hover:bg-transparent">
                    <TableHead className="px-4 sm:px-5">
                      {homeI18n("entityColName")}
                    </TableHead>
                    <TableHead className="px-3">
                      {homeI18n("entityColType")}
                    </TableHead>
                    <TableHead className="px-3">
                      {homeI18n("entityColSummary")}
                    </TableHead>
                    <TableHead className="px-4 text-right sm:px-5">
                      {homeI18n("entityColStatus")}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {visibleCoreEntities.map((row) => (
                    <TableRow
                      key={row.key}
                      className="transition-colors hover:bg-accent/50"
                    >
                      <TableCell className="px-4 py-2.5 sm:px-5">
                        <Link
                          to={row.link}
                          title={row.name}
                          className="machine block w-full truncate text-[13px] font-medium text-foreground hover:text-signal hover:underline"
                        >
                          {row.name}
                        </Link>
                      </TableCell>
                      <TableCell className="px-3 py-2.5 text-xs text-muted-foreground">
                        {row.type}
                      </TableCell>
                      <TableCell
                        title={row.summary}
                        className="machine truncate px-3 py-2.5 text-xs text-secondary-foreground"
                      >
                        {row.summary}
                      </TableCell>
                      <TableCell className="px-4 py-2.5 text-right sm:px-5">
                        <span
                          title={row.statusText}
                          className="inline-flex max-w-full items-center justify-end gap-1.5 text-xs text-foreground"
                        >
                          <span
                            className={cn(
                              "size-1.5 shrink-0 rounded-full",
                              statusDotClass(row.statusTone),
                            )}
                          />
                          <span className="truncate">{row.statusText}</span>
                        </span>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
