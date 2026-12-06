// The code findings table: one row per rule matched at a place in Precogly's
// repository. Also lists the findings gone since the previous run, which have
// no first-seen date or new flag.

import { ArrowDown, ArrowUp } from "lucide-react";
import type { CodeFinding, RunCodeFinding } from "../../shared/types.ts";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { location, shortRule, type CodeSort, type CodeSortKey } from "@/lib/code";
import { formatDate } from "@/lib/format";
import { cn } from "@/lib/utils";
import { SeverityBadge } from "./SeverityBadge";

/** A code finding, with the tool that reported it when a table spans several. */
export type CodeRow = CodeFinding & Partial<Pick<RunCodeFinding, "isNew" | "firstSeen">> & { tool?: string };

function SortHead({
  label,
  sortKey,
  sort,
  onSort,
  className,
}: {
  label: string;
  sortKey: CodeSortKey;
  sort?: CodeSort;
  onSort?: (s: CodeSort) => void;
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

export function CodeFindingsTable({
  findings,
  onSelect,
  empty,
  sort,
  onSort,
  showTool = false,
  selected = null,
}: {
  findings: CodeRow[];
  onSelect: (f: CodeRow) => void;
  empty: string;
  sort?: CodeSort;
  onSort?: (s: CodeSort) => void;
  showTool?: boolean;
  /** The row whose detail is open, marked so it can be found again. */
  selected?: CodeRow | null;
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
          <SortHead label="Rule" sortKey="rule" className="w-64" {...head} />
          <SortHead label="Location" sortKey="location" className="w-80" {...head} />
          <TableHead>Message</TableHead>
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
                <span className="truncate font-mono text-sm" title={f.rule}>
                  {shortRule(f.rule)}
                </span>
                {f.isNew && (
                  <span className="rounded-full bg-primary/10 px-1.5 py-px text-[10px] font-medium uppercase tracking-wide text-primary">
                    New
                  </span>
                )}
              </div>
              {f.title && <div className="truncate text-xs text-muted-foreground">{f.title}</div>}
            </TableCell>
            <TableCell className="truncate font-mono text-xs" title={location(f)}>
              {location(f)}
            </TableCell>
            <TableCell className="truncate text-sm text-muted-foreground" title={f.message}>
              {f.message}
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
