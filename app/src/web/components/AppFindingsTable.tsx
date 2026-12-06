// The app findings table: one row per alert raised against the running
// Precogly, with the number of URLs it was raised on. Also lists the findings
// gone since the previous run, which have no first-seen date or new flag.

import { ArrowDown, ArrowUp } from "lucide-react";
import type { AppFinding, RunAppFinding } from "../../shared/types.ts";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { urlCount, type AppSort, type AppSortKey } from "@/lib/app";
import { formatDate } from "@/lib/format";
import { capitalize } from "@/lib/severity";
import { cn } from "@/lib/utils";
import { SeverityBadge } from "./SeverityBadge";

/** An app finding, with the tool that reported it when a table spans several. */
export type AppRow = AppFinding &
  Partial<Pick<RunAppFinding, "isNew" | "firstSeen" | "previousUrlCount">> & { tool?: string };

function SortHead({
  label,
  sortKey,
  sort,
  onSort,
  className,
}: {
  label: string;
  sortKey: AppSortKey;
  sort?: AppSort;
  onSort?: (s: AppSort) => void;
  className?: string;
}) {
  if (!sort || !onSort) return <TableHead className={className}>{label}</TableHead>;
  const active = sort.key === sortKey;
  const Arrow = active && sort.descending ? ArrowUp : ArrowDown;
  return (
    <TableHead className={className} aria-sort={active ? (sort.descending ? "descending" : "ascending") : "none"}>
      <button
        type="button"
        className={cn("inline-flex items-center gap-1 hover:text-foreground", !active && "text-muted-foreground")}
        onClick={() => onSort({ key: sortKey, descending: active ? !sort.descending : false })}
      >
        {label}
        <Arrow className={cn("size-3", !active && "opacity-0")} />
      </button>
    </TableHead>
  );
}

export function AppFindingsTable({
  findings,
  onSelect,
  empty,
  sort,
  onSort,
  showTool = false,
  selected = null,
}: {
  findings: AppRow[];
  onSelect: (f: AppRow) => void;
  empty: string;
  sort?: AppSort;
  onSort?: (s: AppSort) => void;
  showTool?: boolean;
  /** The row whose detail is open, marked so it can be found again. */
  selected?: AppRow | null;
}) {
  if (findings.length === 0) {
    return <div className="p-12 text-center text-sm text-muted-foreground">{empty}</div>;
  }
  const runColumns = findings[0]!.firstSeen !== undefined;
  const head = { sort, onSort };
  return (
    <Table className="table-fixed">
      <TableHeader>
        <TableRow>
          <SortHead label="Severity" sortKey="severity" className="w-28" {...head} />
          {showTool && <TableHead className="w-36">Tool</TableHead>}
          <SortHead label="Alert" sortKey="title" {...head} />
          <SortHead label="URLs" sortKey="urls" className="w-28" {...head} />
          <TableHead className="w-28">Confidence</TableHead>
          {runColumns && <SortHead label="First seen" sortKey="firstSeen" className="w-32" {...head} />}
        </TableRow>
      </TableHeader>
      <TableBody>
        {findings.map((f) => (
          <TableRow
            key={`${f.tool ?? ""}:${f.key}`}
            className={cn("cursor-pointer", f === selected && "bg-accent hover:bg-accent")}
            aria-selected={f === selected}
            tabIndex={0}
            onClick={() => onSelect(f)}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                onSelect(f);
              }
            }}
          >
            <TableCell>
              <SeverityBadge severity={f.severity} />
            </TableCell>
            {showTool && <TableCell className="truncate text-xs text-muted-foreground">{f.tool}</TableCell>}
            <TableCell className="overflow-hidden">
              <div className="flex items-center gap-2">
                <span className="truncate text-sm" title={f.title}>
                  {f.title}
                </span>
                {f.isNew && (
                  <span className="rounded-full bg-primary/10 px-1.5 py-px text-[10px] font-medium uppercase tracking-wide text-primary">
                    New
                  </span>
                )}
              </div>
              <div className="font-mono text-xs text-muted-foreground">{f.key}</div>
            </TableCell>
            <TableCell className="font-mono text-xs tabular-nums">{urlCount(f, false)}</TableCell>
            <TableCell className="text-xs text-muted-foreground">
              {f.confidence ? capitalize(f.confidence) : "—"}
            </TableCell>
            {runColumns && (
              <TableCell className="text-xs text-muted-foreground">
                {f.firstSeen ? formatDate(f.firstSeen) : "—"}
              </TableCell>
            )}
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
