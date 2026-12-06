// The findings table, adapted from Argus's: one row per (vulnerability,
// package), as the store keeps them. Also lists the findings gone since the
// previous run, which have no first-seen date or new flag.

import { ArrowDown, ArrowUp } from "lucide-react";
import type { Finding, RunFinding } from "../../shared/types.ts";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ecosystem, formatDate } from "@/lib/format";
import { hasFix, type Sort, type SortKey } from "@/lib/findings";
import { cn } from "@/lib/utils";
import { SeverityBadge } from "./SeverityBadge";

/** A finding, with the tool that reported it when a table spans several. */
export type Row = Finding & Partial<Pick<RunFinding, "isNew" | "firstSeen">> & { tool?: string };

function FixCell({ finding }: { finding: Row }) {
  if (finding.fixedVersion) {
    return <span className="font-mono text-xs text-emerald-700 dark:text-emerald-400">{finding.fixedVersion}</span>;
  }
  if (finding.status === "fixed") {
    return <span className="text-xs text-emerald-700 dark:text-emerald-400">fixed</span>;
  }
  // Trivy's own words for why there is no fix: `affected`, `fix_deferred`,
  // `will_not_fix`. Null is a row stored before the store kept a status.
  return (
    <span className="text-xs text-muted-foreground">
      {finding.status ? finding.status.replaceAll("_", " ") : "—"}
    </span>
  );
}

function SortHead({
  label,
  sortKey,
  sort,
  onSort,
  className,
}: {
  label: string;
  sortKey: SortKey;
  sort?: Sort;
  onSort?: (s: Sort) => void;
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

export function FindingsTable({
  findings,
  onSelect,
  empty,
  sort,
  onSort,
  showTool = false,
  selected = null,
}: {
  findings: Row[];
  onSelect: (f: Row) => void;
  empty: string;
  sort?: Sort;
  onSort?: (s: Sort) => void;
  showTool?: boolean;
  /** The row whose detail is open, marked so it can be found again. */
  selected?: Row | null;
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
          <SortHead label="Vulnerability" sortKey="vulnerability" {...head} />
          <SortHead label="Package" sortKey="package" className="w-56" {...head} />
          <TableHead className="w-40">Installed</TableHead>
          <TableHead className="w-36">Fix</TableHead>
          <SortHead label="CVSS" sortKey="cvss" className="w-20" {...head} />
          {runColumns && <SortHead label="First seen" sortKey="firstSeen" className="w-32" {...head} />}
        </TableRow>
      </TableHeader>
      <TableBody>
        {findings.map((f) => (
          <TableRow
            key={`${f.tool ?? ""}:${f.vulnerability}:${f.purl}`}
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
                <span className="font-mono text-sm">{f.vulnerability}</span>
                {f.isNew && (
                  <span className="rounded-full bg-primary/10 px-1.5 py-px text-[10px] font-medium uppercase tracking-wide text-primary">
                    New
                  </span>
                )}
              </div>
              {f.title && <div className="truncate text-xs text-muted-foreground">{f.title}</div>}
            </TableCell>
            <TableCell className="overflow-hidden">
              <span className="font-mono font-medium">{f.package}</span>
              <span className="ml-1.5 font-mono text-[10px] uppercase tracking-wide text-muted-foreground">
                {ecosystem(f.purl)}
              </span>
            </TableCell>
            <TableCell className="truncate font-mono text-xs text-muted-foreground">{f.version}</TableCell>
            <TableCell className={cn(hasFix(f) && "font-medium")}>
              <FixCell finding={f} />
            </TableCell>
            <TableCell className="font-mono text-sm tabular-nums">
              {f.cvssScore?.toFixed(1) ?? <span className="text-muted-foreground">—</span>}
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
