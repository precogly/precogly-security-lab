// One code job's run (Semgrep, trivy-config): counts, filters and the code
// findings table, with each finding's detail in a drawer.

import { useEffect, useMemo, useState } from "react";
import { Download, Search } from "lucide-react";
import type { RunCodeFindings, Scan, Severity } from "../../shared/types.ts";
import { CodeDetailDrawer } from "@/components/CodeDetailDrawer";
import { CodeFindingsTable, type CodeRow } from "@/components/CodeFindingsTable";
import { Comparison } from "@/components/RunHeader";
import { SummaryTiles } from "@/components/SummaryTiles";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { download, getJson } from "@/lib/api";
import {
  NO_CODE_FILTERS,
  applyCodeFilters,
  codeToCsv,
  filterCodeExceptSeverity,
  sortCode,
  type CodeFilters,
  type CodeSort,
} from "@/lib/code";
import { countBySeverity } from "@/lib/findings";

export function CodeRun({ scan, onError }: { scan: Scan; onError: (e: string) => void }) {
  const [run, setRun] = useState<RunCodeFindings | null>(null);
  const [selected, setSelected] = useState<CodeRow | null>(null);
  const [filters, setFilters] = useState<CodeFilters>(NO_CODE_FILTERS);
  const [sort, setSort] = useState<CodeSort>({ key: "severity", descending: false });
  const [showGone, setShowGone] = useState(false);

  useEffect(() => {
    setRun(null);
    setShowGone(false);
    setFilters((f) => ({ ...f, onlyNew: false }));
    const path = `/api/scans/${encodeURIComponent(scan.runId)}/${encodeURIComponent(scan.job)}/code-findings`;
    // A slow response for a run no longer selected must not replace the
    // current run's findings.
    let stale = false;
    getJson<RunCodeFindings>(path).then(
      (r) => stale || setRun(r),
      (e) => stale || onError(String(e)),
    );
    return () => {
      stale = true;
    };
  }, [scan, onError]);

  const all = useMemo(() => run?.findings ?? [], [run]);
  // The tiles count what the other filters leave, so a tile says how many rows
  // clicking it would show.
  const bySeverity = useMemo(() => countBySeverity(filterCodeExceptSeverity(all, filters)), [all, filters]);
  const shown = useMemo(() => sortCode(applyCodeFilters(all, filters), sort), [all, filters, sort]);

  const toggleSeverity = (s: Severity) =>
    setFilters((f) => {
      const next = new Set(f.severities);
      if (!next.delete(s)) next.add(s);
      return { ...f, severities: next };
    });

  return (
    <>
      <Comparison previousRunId={run ? run.previousRunId : undefined} />
      <SummaryTiles
        bySeverity={bySeverity}
        severities={filters.severities}
        onSeverity={toggleSeverity}
        newCount={run?.previousRunId ? all.filter((f) => f.isNew).length : null}
        newOnly={filters.onlyNew}
        onNew={() => setFilters((f) => ({ ...f, onlyNew: !f.onlyNew }))}
        goneCount={run?.previousRunId ? run.gone.length : null}
        showGone={showGone}
        onGone={() => setShowGone((g) => !g)}
      />

      <div className="mt-5 flex flex-wrap items-center gap-3">
        <div className="relative ml-auto w-72">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={filters.search}
            onChange={(e) => setFilters((f) => ({ ...f, search: e.target.value }))}
            placeholder="Rule, file or message"
            className="pl-8"
          />
        </div>
        <Button
          variant="outline"
          size="sm"
          disabled={shown.length === 0}
          onClick={() => download(`${scan.runId}-${scan.job}.csv`, codeToCsv(shown))}
        >
          <Download /> CSV
        </Button>
      </div>

      <div className="mt-4 rounded-lg border bg-card">
        {!run ? (
          <p className="p-6 text-sm text-muted-foreground">Loading…</p>
        ) : showGone ? (
          <CodeFindingsTable findings={run.gone} onSelect={setSelected} empty="Nothing from the previous run is gone." />
        ) : (
          <CodeFindingsTable
            findings={shown}
            onSelect={setSelected}
            empty={all.length === 0 ? "This run found nothing." : "No findings match these filters."}
            sort={sort}
            onSort={setSort}
          />
        )}
      </div>
      {run && !showGone && (
        <p className="mt-2 text-xs text-muted-foreground">
          {shown.length} of {all.length} findings
        </p>
      )}
      <CodeDetailDrawer finding={selected} precoglySha={scan.precoglySha} onClose={() => setSelected(null)} />
    </>
  );
}
