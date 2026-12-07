// Every tool's latest run on one page: its section, when it ran, its counts by
// severity, and what changed against its previous run. A row opens that tool.

import { useEffect, useState } from "react";
import { SECTIONS, SEVERITIES, jobLabel, type RunChange, type Scan, type Section, type Severity } from "../../shared/types.ts";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { getJson } from "@/lib/api";
import { formatTime, shortSha } from "@/lib/format";
import { SEVERITY_DOT, capitalize } from "@/lib/severity";
import { cn } from "@/lib/utils";

export interface OverviewTool {
  name: string;
  title: string;
  tool: string | null;
  section: Section;
  latest: Scan;
}

const SECTION_LABEL = new Map(SECTIONS);

export function Overview({
  tools,
  onOpen,
  onError,
}: {
  /** Each tool with a run, in the order the rows should take. */
  tools: OverviewTool[];
  onOpen: (tool: OverviewTool) => void;
  onError: (e: string) => void;
}) {
  // Each tool's latest run's new and gone, from the same per-tool endpoint the
  // charts use, so the numbers match the tool's own tiles.
  const [changes, setChanges] = useState<Map<string, RunChange>>(new Map());
  useEffect(() => {
    let stale = false;
    Promise.all(
      tools.map((t) =>
        getJson<RunChange[]>(`/api/jobs/${encodeURIComponent(t.name)}/changes`).then(
          (c) => [t.name, c.find((r) => r.runId === t.latest.runId)] as const,
        ),
      ),
    ).then(
      (all) => stale || setChanges(new Map(all.filter((e): e is [string, RunChange] => e[1] !== undefined))),
      (e) => stale || onError(String(e)),
    );
    return () => {
      stale = true;
    };
  }, [tools, onError]);

  // Info only where a tool reports it, as in the tiles and charts.
  const levels = SEVERITIES.filter((s) => s !== "info" || tools.some((t) => t.latest.bySeverity.info > 0));

  return (
    <div className="mt-4 rounded-lg border bg-card">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Tool</TableHead>
            <TableHead>Section</TableHead>
            <TableHead>Latest run</TableHead>
            {levels.map((s) => (
              <TableHead key={s} className="text-right">
                <SeverityHead severity={s} />
              </TableHead>
            ))}
            <TableHead className="text-right">Total</TableHead>
            <TableHead className="text-right">New</TableHead>
            <TableHead className="text-right">Gone</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {tools.map((t) => {
            const change = changes.get(t.name);
            return (
              <TableRow
                key={t.name}
                className="cursor-pointer"
                tabIndex={0}
                onClick={() => onOpen(t)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onOpen(t);
                  }
                }}
              >
                <TableCell>
                  <div className="text-sm font-medium">{jobLabel(t)}</div>
                  <div className="font-mono text-xs text-muted-foreground">{t.name}</div>
                </TableCell>
                <TableCell className="text-sm text-muted-foreground">{SECTION_LABEL.get(t.section)}</TableCell>
                <TableCell className="text-xs text-muted-foreground">
                  {formatTime(t.latest.started)}
                  <span className="ml-2 font-mono">{shortSha(t.latest.precoglySha)}</span>
                </TableCell>
                {levels.map((s) => (
                  <Count key={s} n={t.latest.bySeverity[s]} />
                ))}
                <Count n={t.latest.findingCount} strong />
                {/* Blank for a tool's first run, which has nothing to compare with. */}
                <Count n={change?.new ?? null} />
                <Count n={change?.gone ?? null} />
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}

function SeverityHead({ severity }: { severity: Severity }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className={cn("size-2 rounded-full", SEVERITY_DOT[severity])} />
      {capitalize(severity)}
    </span>
  );
}

function Count({ n, strong = false }: { n: number | null; strong?: boolean }) {
  return (
    <TableCell
      className={cn(
        "text-right font-mono text-sm tabular-nums",
        n === 0 || n === null ? "text-muted-foreground/50" : strong && "font-semibold",
      )}
    >
      {n ?? "–"}
    </TableCell>
  );
}
