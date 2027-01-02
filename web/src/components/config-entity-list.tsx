import { Link, useNavigate } from "react-router-dom";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronRight,
  Plus,
  Search,
  X,
} from "lucide-react";

function matchesKeyword(value: unknown, keyword: string): boolean {
  if (value === null || value === undefined) {
    return false;
  }
  if (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return String(value).toLowerCase().includes(keyword);
  }
  if (Array.isArray(value)) {
    return value.some((item) => matchesKeyword(item, keyword));
  }
  if (typeof value === "object") {
    return Object.values(value).some((v) => matchesKeyword(v, keyword));
  }
  return false;
}
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { PageShell } from "@/components/page-shell";
import { cn } from "@/lib/utils";
import { useMemo, useState, type ReactNode } from "react";
import { useI18n } from "@/i18n";
import { useIsMobile } from "@/hooks/use-mobile";
import useBasicState from "@/states/basic";

export interface ConfigEntityColumn<T> {
  /** Unique per column; also the react key. */
  key: string;
  label: string;
  className?: string;
  sortValue?: (name: string) => number | string;
  render: (value: T, name: string) => ReactNode;
}

export interface ConfigEntityListProps<T> {
  title: string;
  /** Already-formatted count line, e.g. "3 servers configured". */
  summary: string;
  nameLabel: string;
  addLabel: string;
  emptyText: string;
  /** Route of the category, e.g. "/servers". Rows link to `${basePath}?name=<name>`. */
  basePath: string;
  /** Sentinel that opens the create form, e.g. "*". */
  newValue: string;
  names: string[];
  values: Record<string, T>;
  columns: ConfigEntityColumn<T>[];
  extraActions?: ReactNode;
  publicActions?: ReactNode;
  defaultSortKey?: string;
  defaultSortDir?: "asc" | "desc";
}

/** Value cell content with a muted em dash for anything empty, so columns stay aligned. */
export function EntityText({ value }: { value?: string | number | null }) {
  if (value === undefined || value === null || value === "") {
    return <span className="text-muted-foreground">—</span>;
  }
  return <span title={String(value)}>{value}</span>;
}

/**
 * Overview of every entity of one config category: the landing view for a
 * sidebar category. Rows open the edit form, the button opens the create form.
 */
export function ConfigEntityList<T>({
  title,
  summary,
  nameLabel,
  addLabel,
  emptyText,
  basePath,
  newValue,
  names,
  values,
  columns,
  extraActions,
  publicActions,
  defaultSortKey,
  defaultSortDir,
}: ConfigEntityListProps<T>) {
  const navigate = useNavigate();
  const i18n = useI18n();
  const isMobile = useIsMobile();
  // Nothing to create with an account that may only look.
  const readOnly = useBasicState((state) => state.data.read_only);
  const [filter, setFilter] = useState("");
  const [sortState, setSortState] = useState<{
    key: string | null;
    dir: "asc" | "desc";
  }>(() => ({
    key: defaultSortKey ?? null,
    dir: defaultSortDir ?? "asc",
  }));

  const keyword = filter.trim().toLowerCase();
  const filteredNames = useMemo(() => {
    if (!keyword) {
      return names;
    }
    return names.filter(
      (name) =>
        name.toLowerCase().includes(keyword) ||
        matchesKeyword(values[name], keyword),
    );
  }, [names, values, keyword]);

  const sortedNames = useMemo(() => {
    const activeKey = sortState.key;
    if (!activeKey) {
      return filteredNames;
    }
    const factor = sortState.dir === "desc" ? -1 : 1;
    if (activeKey === "__name__") {
      return [...filteredNames].sort((a, b) => a.localeCompare(b) * factor);
    }
    const col = columns.find((c) => c.key === activeKey);
    if (!col?.sortValue) {
      return filteredNames;
    }
    const getSortVal = col.sortValue;
    return [...filteredNames].sort((a, b) => {
      const va = getSortVal(a);
      const vb = getSortVal(b);
      let cmp: number;
      if (typeof va === "number" && typeof vb === "number") {
        const na = Number.isFinite(va) ? va : -Infinity;
        const nb = Number.isFinite(vb) ? vb : -Infinity;
        cmp = na - nb;
      } else {
        cmp = String(va).localeCompare(String(vb));
      }
      if (cmp === 0) {
        return a.localeCompare(b);
      }
      return cmp * factor;
    });
  }, [filteredNames, sortState, columns]);

  const toggleSort = (key: string) => {
    setSortState((prev) => {
      if (prev.key === key) {
        return { key, dir: prev.dir === "asc" ? "desc" : "asc" };
      }
      return {
        key,
        dir: key === defaultSortKey ? (defaultSortDir ?? "asc") : "asc",
      };
    });
  };

  const renderSortIcon = (key: string) => {
    if (sortState.key !== key) {
      return <ArrowUpDown className="size-3.5 opacity-45" />;
    }
    return sortState.dir === "asc" ? (
      <ArrowUp className="size-3.5 text-foreground" />
    ) : (
      <ArrowDown className="size-3.5 text-foreground" />
    );
  };

  const sortableColumns = useMemo(
    () => columns.filter((col) => Boolean(col.sortValue)),
    [columns],
  );
  const sortSelectValue = sortState.key
    ? `${sortState.key}:${sortState.dir}`
    : "__default__";
  const handleSortSelectChange = (value: string) => {
    if (value === "__default__") {
      setSortState({ key: null, dir: "asc" });
      return;
    }
    const splitAt = value.lastIndexOf(":");
    if (splitAt <= 0) {
      return;
    }
    const key = value.slice(0, splitAt);
    const dir = value.slice(splitAt + 1) === "desc" ? "desc" : "asc";
    setSortState({ key, dir });
  };

  const entityUrl = (name: string) =>
    `${basePath}?name=${encodeURIComponent(name)}`;

  return (
    <PageShell
      title={title}
      description={summary}
      // One create CTA only: empty state owns it when the list is empty;
      // the header button appears once there is already something to browse.
      actions={
        names.length > 0 && (publicActions || !readOnly) ? (
          <div className="flex flex-wrap items-center gap-2">
            {publicActions}
            {!readOnly && extraActions}
            {!readOnly && (
              <Button asChild className="cursor-pointer">
                <Link to={entityUrl(newValue)}>
                  <Plus className="size-4" />
                  {addLabel}
                </Link>
              </Button>
            )}
          </div>
        ) : undefined
      }
    >
      {names.length === 0 ? (
        // The frame of the list stays, with one sentence and the way to
        // the first entry; no picture.
        <div className="flex flex-col items-start rounded-lg border border-dashed border-border px-5 py-6">
          <p className="text-sm text-muted-foreground">{emptyText}</p>
          {(publicActions || !readOnly) && (
            <div className="mt-4 flex flex-wrap items-center gap-2">
              {publicActions}
              {!readOnly && extraActions}
              {!readOnly && (
                <Button asChild className="cursor-pointer">
                  <Link to={entityUrl(newValue)}>
                    <Plus className="size-4" />
                    {addLabel}
                  </Link>
                </Button>
              )}
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-3">
          {names.length >= 2 && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="relative min-w-[180px] flex-1 sm:max-w-sm">
                <Input
                  type="text"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  enterKeyHint="search"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  placeholder={i18n("listFilterPlaceholder")}
                  className="h-9 pl-8 pr-8"
                />
                <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground opacity-70" />
                {filter && (
                  <button
                    type="button"
                    onClick={() => setFilter("")}
                    aria-label={i18n("multiSelect.clear")}
                    className="absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer rounded-sm p-0.5 text-muted-foreground hover:text-foreground"
                  >
                    <X className="size-3.5" />
                  </button>
                )}
              </div>
              <div className="flex items-center gap-2">
                {isMobile && (
                  <Select
                    value={sortSelectValue}
                    onValueChange={handleSortSelectChange}
                  >
                    <SelectTrigger
                      aria-label={i18n("sortBy")}
                      className="h-9 w-auto min-w-[132px] cursor-pointer text-xs"
                    >
                      <SelectValue placeholder={i18n("sortBy")} />
                    </SelectTrigger>
                    <SelectContent align="end">
                      {!defaultSortKey && (
                        <SelectItem value="__default__" className="cursor-pointer">
                          {i18n("sortDefault")}
                        </SelectItem>
                      )}
                      <SelectItem value="__name__:asc" className="cursor-pointer">
                        {nameLabel} ↑
                      </SelectItem>
                      <SelectItem value="__name__:desc" className="cursor-pointer">
                        {nameLabel} ↓
                      </SelectItem>
                      {sortableColumns.map((col) => (
                        <SelectItem
                          key={`${col.key}:asc`}
                          value={`${col.key}:asc`}
                          className="cursor-pointer"
                        >
                          {col.label} ↑
                        </SelectItem>
                      ))}
                      {sortableColumns.map((col) => (
                        <SelectItem
                          key={`${col.key}:desc`}
                          value={`${col.key}:desc`}
                          className="cursor-pointer"
                        >
                          {col.label} ↓
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
                {keyword && (
                  <span className="figure text-xs text-muted-foreground">
                    {filteredNames.length} / {names.length}
                  </span>
                )}
              </div>
            </div>
          )}
          {filteredNames.length === 0 ? (
            <div className="rounded-lg border border-dashed border-border bg-card px-6 py-10 text-center text-sm text-muted-foreground">
              {i18n("listFilterEmpty")}
            </div>
          ) : (
            <div className="overflow-hidden rounded-lg border border-border bg-card">
              {isMobile ? (
                <div className="divide-y divide-border">
                  {sortedNames.map((name) => (
                    <div
                      key={name}
                      className="cursor-pointer px-4 py-3 transition-colors hover:bg-accent/60"
                      onClick={() => {
                        if (window.getSelection()?.toString()) {
                          return;
                        }
                        navigate(entityUrl(name));
                      }}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <Link
                          to={entityUrl(name)}
                          title={name}
                          onClick={(e) => e.stopPropagation()}
                          className="machine min-w-0 flex-1 truncate font-medium text-card-foreground outline-none hover:text-signal hover:underline focus-visible:underline"
                        >
                          {name}
                        </Link>
                        <ChevronRight className="size-4 shrink-0 text-muted-foreground/75" />
                      </div>
                      {columns.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-muted-foreground">
                          {columns.map((column) => (
                            <div
                              key={column.key}
                              className="flex max-w-full min-w-0 items-center gap-1"
                            >
                              <span className="shrink-0">{column.label}:</span>
                              <div className="machine min-w-0 truncate text-secondary-foreground">
                                {column.render(values[name], name)}
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader className="bg-surface-subtle/75 dark:bg-surface-subtle/40">
                      <TableRow className="hover:bg-transparent">
                        <TableHead
                          aria-sort={
                            sortState.key === "__name__"
                              ? sortState.dir === "asc"
                                ? "ascending"
                                : "descending"
                              : "none"
                          }
                        >
                          <button
                            type="button"
                            onClick={() => toggleSort("__name__")}
                            className="inline-flex cursor-pointer items-center gap-1 font-medium text-muted-foreground transition-colors hover:text-foreground"
                          >
                            <span>{nameLabel}</span>
                            {renderSortIcon("__name__")}
                          </button>
                        </TableHead>
                        {columns.map((column) =>
                          column.sortValue ? (
                            <TableHead
                              key={column.key}
                              className={column.className}
                              aria-sort={
                                sortState.key === column.key
                                  ? sortState.dir === "asc"
                                    ? "ascending"
                                    : "descending"
                                  : "none"
                              }
                            >
                              <button
                                type="button"
                                onClick={() => toggleSort(column.key)}
                                className="inline-flex cursor-pointer items-center gap-1 font-medium text-muted-foreground transition-colors hover:text-foreground"
                              >
                                <span>{column.label}</span>
                                {renderSortIcon(column.key)}
                              </button>
                            </TableHead>
                          ) : (
                            <TableHead
                              key={column.key}
                              className={column.className}
                            >
                              {column.label}
                            </TableHead>
                          ),
                        )}
                        <TableHead className="w-8" />
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {sortedNames.map((name) => (
                        <TableRow
                          key={name}
                          className="group cursor-pointer transition-colors hover:bg-accent/60"
                          onClick={() => {
                            if (window.getSelection()?.toString()) {
                              return;
                            }
                            navigate(entityUrl(name));
                          }}
                        >
                          <TableCell className="max-w-[180px] py-3 font-medium sm:max-w-[260px]">
                            {/* Link (not just the row handler) so the row is keyboard reachable. */}
                            <Link
                              to={entityUrl(name)}
                              title={name}
                              className="machine block truncate outline-none hover:text-signal hover:underline focus-visible:underline"
                              onClick={(e) => e.stopPropagation()}
                            >
                              {name}
                            </Link>
                          </TableCell>
                          {columns.map((column) => (
                            <TableCell
                              key={column.key}
                              className={cn(
                                // Machine track: every cell but the name holds a
                                // value pingap reported or a value from the config.
                                "machine max-w-[320px] truncate py-3 text-[13px] text-secondary-foreground",
                                column.className,
                              )}
                            >
                              {column.render(values[name], name)}
                            </TableCell>
                          ))}
                          <TableCell className="w-8 py-3 pr-3 text-right">
                            <ChevronRight className="inline size-4 text-muted-foreground/75 transition-colors group-hover:text-foreground" />
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </PageShell>
  );
}
