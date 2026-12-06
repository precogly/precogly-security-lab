// A section's code findings (Semgrep, Trivy's config checks): counts, filters
// and one table across the chosen tools' runs, with each finding's detail in a
// drawer. Each tool's run is compared with that tool's previous run.

import { useEffect, useMemo, useState } from "react";
import { Download, Search } from "lucide-react";
import type { RunCodeFinding, RunCodeFindings, Scan, Severity } from "../../shared/types.ts";
import { CodeDetailDrawer } from "@/components/CodeDetailDrawer";
import { CodeFindingsTable, type CodeRow } from "@/components/CodeFindingsTable";
import { Comparison } from "@/components/RunHeader";
import { WithDetail } from "@/components/DetailPanel";
import { Pager, usePage } from "@/components/Pager";
import { SummaryTiles } from "@/components/SummaryTiles";
import { TopTen } from "@/components/charts/TopTen";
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
import { useCweNames, weakness } from "@/lib/weakness";

interface Loaded {
  findings: (RunCodeFinding & { tool: string })[];
  gone: CodeRow[];
  /** One entry per scan: the run each was compared with. */
  previous: (string | null)[];
}

export function CodeRun({
  scans,
  titleOf,
  onError,
}: {
  scans: Scan[];
  titleOf: (job: string) => string;
  onError: (e: string) => void;
}) {
  const [run, setRun] = useState<Loaded | null>(null);
  const [selected, setSelected] = useState<CodeRow | null>(null);
  const [filters, setFilters] = useState<CodeFilters>(NO_CODE_FILTERS);
  const [sort, setSort] = useState<CodeSort>({ key: "severity", descending: false });
  const [showGone, setShowGone] = useState(false);
  const [rank, setRank] = useState<"cwe" | "owasp">("cwe");
  const cweNames = useCweNames();
  const several = scans.length > 1;

  useEffect(() => {
    setRun(null);
    setShowGone(false);
    setFilters((f) => ({ ...f, onlyNew: false }));
    // A slow response for a selection no longer shown must not replace it.
    let stale = false;
    Promise.all(
      scans.map((s) =>
        getJson<RunCodeFindings>(
          `/api/scans/${encodeURIComponent(s.runId)}/${encodeURIComponent(s.job)}/code-findings`,
        ).then((r) => ({ r, tool: titleOf(s.job) })),
      ),
    ).then(
      (all) =>
        stale ||
        setRun({
          findings: all.flatMap(({ r, tool }) => r.findings.map((f) => ({ ...f, tool }))),
          gone: all.flatMap(({ r, tool }) => r.gone.map((f) => ({ ...f, tool }))),
          previous: all.map(({ r }) => r.previousRunId),
        }),
      (e) => stale || onError(String(e)),
    );
    return () => {
      stale = true;
    };
  }, [scans, titleOf, onError]);

  const all = useMemo(() => run?.findings ?? [], [run]);
  // The tiles count what the other filters leave, so a tile says how many rows
  // clicking it would show.
  const bySeverity = useMemo(() => countBySeverity(filterCodeExceptSeverity(all, filters)), [all, filters]);
  const shown = useMemo(() => sortCode(applyCodeFilters(all, filters), sort), [all, filters, sort]);
  const compared = run !== null && run.previous.some((p) => p !== null);
  const rows: CodeRow[] = showGone ? (run?.gone ?? []) : shown;
  const { page, pager } = usePage(rows, [filters, sort, showGone, run]);

  // The weaknesses behind the most findings. A finding with two CWEs counts
  // under both, so the bars can add up to more than the findings.
  const topWeaknesses = useMemo(() => {
    const by = new Map<string, number>();
    for (const f of all) for (const w of rank === "cwe" ? f.cwe : f.owasp) by.set(w, (by.get(w) ?? 0) + 1);
    return [...by].map(([id, n]) => {
      const w = weakness(id, cweNames);
      return { label: id, name: w.name, href: w.href, parts: [n] };
    });
  }, [all, rank, cweNames]);

  const toggleSeverity = (s: Severity) =>
    setFilters((f) => {
      const next = new Set(f.severities);
      if (!next.delete(s)) next.add(s);
      return { ...f, severities: next };
    });

  return (
    <>
      <Comparison previous={run?.previous} />
      <div className="2xl:grid 2xl:grid-cols-2 2xl:items-start 2xl:gap-4">
        <SummaryTiles
          bySeverity={bySeverity}
          severities={filters.severities}
          onSeverity={toggleSeverity}
          newCount={compared ? all.filter((f) => f.isNew).length : null}
          newOnly={filters.onlyNew}
          onNew={() => setFilters((f) => ({ ...f, onlyNew: !f.onlyNew }))}
          goneCount={compared ? run.gone.length : null}
          showGone={showGone}
          onGone={() => setShowGone((g) => !g)}
        />

        {run && (
          <div className="mt-4 2xl:mt-0">
            <TopTen
              title={rank === "cwe" ? "Weaknesses (CWE) with the most findings" : "OWASP categories with the most findings"}
              series={["Findings"]}
              rows={topWeaknesses}
              action={
                <button
                  type="button"
                  className="ml-auto text-xs text-primary hover:underline"
                  onClick={() => setRank((r) => (r === "cwe" ? "owasp" : "cwe"))}
                >
                  By {rank === "cwe" ? "OWASP category" : "CWE"}
                </button>
              }
            />
          </div>
        )}
      </div>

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
          onClick={() => download(`${scans.map((s) => s.job).join("+")}.csv`, codeToCsv(shown))}
        >
          <Download /> CSV
        </Button>
      </div>

      <WithDetail
        open={selected !== null}
        table={
          <>
            <div className="rounded-lg border bg-card">
              {!run ? (
                <p className="p-6 text-sm text-muted-foreground">Loading…</p>
              ) : showGone ? (
                <CodeFindingsTable
                  findings={page}
                  onSelect={setSelected}
                  selected={selected}
                  empty="Nothing from the previous run is gone."
                  showTool={several}
                />
              ) : (
                <CodeFindingsTable
                  findings={page}
                  onSelect={setSelected}
                  selected={selected}
                  empty={all.length === 0 ? "This run found nothing." : "No findings match these filters."}
                  sort={sort}
                  onSort={setSort}
                  showTool={several}
                />
              )}
            </div>
            {run && (
              <div className="mt-2 flex items-center justify-between gap-4">
                <p className="text-xs text-muted-foreground">
                  {showGone ? `${run.gone.length} gone` : `${shown.length} of ${all.length} findings`}
                </p>
                <Pager {...pager} />
              </div>
            )}
          </>
        }
        detail={<CodeDetailDrawer
        finding={selected}
        precoglySha={scans.find((s) => titleOf(s.job) === selected?.tool)?.precoglySha ?? scans[0]!.precoglySha}
        onClose={() => setSelected(null)}
      />}
      />
    </>
  );
}
