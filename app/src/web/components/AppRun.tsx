// A section's app findings (ZAP's alerts): counts, filters and one table across
// the chosen tools' runs, with each finding's detail beside or over it. Each
// tool's run is compared with that tool's previous run.

import { useEffect, useMemo, useState } from "react";
import { Download, Search } from "lucide-react";
import type { RunAppFinding, RunAppFindings, Scan, Severity } from "../../shared/types.ts";
import { AppDetailDrawer } from "@/components/AppDetailDrawer";
import { AppFindingsTable, type AppRow } from "@/components/AppFindingsTable";
import { WithDetail } from "@/components/DetailPanel";
import { Comparison } from "@/components/RunHeader";
import { Pager, usePage } from "@/components/Pager";
import { SummaryTiles } from "@/components/SummaryTiles";
import { TopTen } from "@/components/charts/TopTen";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { download, getJson } from "@/lib/api";
import {
  NO_APP_FILTERS,
  appToCsv,
  applyAppFilters,
  filterAppExceptSeverity,
  sortApp,
  type AppFilters,
  type AppSort,
} from "@/lib/app";
import { countBySeverity } from "@/lib/findings";

interface Loaded {
  findings: (RunAppFinding & { tool: string })[];
  gone: AppRow[];
  /** One entry per scan: the run each was compared with. */
  previous: (string | null)[];
}

export function AppRun({
  scans,
  titleOf,
  onError,
}: {
  scans: Scan[];
  titleOf: (job: string) => string;
  onError: (e: string) => void;
}) {
  const [run, setRun] = useState<Loaded | null>(null);
  const [selected, setSelected] = useState<AppRow | null>(null);
  const [filters, setFilters] = useState<AppFilters>(NO_APP_FILTERS);
  const [sort, setSort] = useState<AppSort>({ key: "severity", descending: false });
  const [showGone, setShowGone] = useState(false);
  const several = scans.length > 1;

  useEffect(() => {
    setRun(null);
    setShowGone(false);
    setFilters((f) => ({ ...f, onlyNew: false }));
    // A slow response for a selection no longer shown must not replace it.
    let stale = false;
    Promise.all(
      scans.map((s) =>
        getJson<RunAppFindings>(
          `/api/scans/${encodeURIComponent(s.runId)}/${encodeURIComponent(s.job)}/app-findings`,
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
  const bySeverity = useMemo(() => countBySeverity(filterAppExceptSeverity(all, filters)), [all, filters]);
  const shown = useMemo(() => sortApp(applyAppFilters(all, filters), sort), [all, filters, sort]);
  const compared = run !== null && run.previous.some((p) => p !== null);
  const rows: AppRow[] = showGone ? (run?.gone ?? []) : shown;
  const { page, pager } = usePage(rows, [filters, sort, showGone, run]);

  // An alert raised on many URLs usually comes from one missing header, so a
  // single fix in the web server clears all of them.
  const widest = useMemo(
    () => all.map((f) => ({ label: f.title, parts: [f.urls.length] })),
    [all],
  );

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
          info
          newCount={compared ? all.filter((f) => f.isNew).length : null}
          newOnly={filters.onlyNew}
          onNew={() => setFilters((f) => ({ ...f, onlyNew: !f.onlyNew }))}
          goneCount={compared ? run.gone.length : null}
          showGone={showGone}
          onGone={() => setShowGone((g) => !g)}
        />

        {run && (
          <div className="mt-4 2xl:mt-0">
            <TopTen title="Alerts raised on the most URLs" series={["URLs"]} rows={widest} />
          </div>
        )}
      </div>

      <div className="mt-5 flex flex-wrap items-center gap-3">
        <div className="relative ml-auto w-72">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={filters.search}
            onChange={(e) => setFilters((f) => ({ ...f, search: e.target.value }))}
            placeholder="Alert or URL"
            className="pl-8"
          />
        </div>
        <Button
          variant="outline"
          size="sm"
          disabled={shown.length === 0}
          onClick={() => download(`${scans.map((s) => s.job).join("+")}.csv`, appToCsv(shown))}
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
                <AppFindingsTable
                  findings={page}
                  onSelect={setSelected}
                  selected={selected}
                  empty="Nothing from the previous run is gone."
                  showTool={several}
                />
              ) : (
                <AppFindingsTable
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
        detail={<AppDetailDrawer finding={selected} onClose={() => setSelected(null)} />}
      />
    </>
  );
}
