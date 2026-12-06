// A section's package findings (Trivy on the images): counts, origin tabs,
// filters and one table across the chosen tools' runs, with each finding's
// detail in a drawer. Each tool's run is compared with that tool's previous run.

import { useEffect, useMemo, useState } from "react";
import { Download, Search } from "lucide-react";
import { originOf, type Origin, type RunFinding, type RunFindings, type Scan, type Severity } from "../../shared/types.ts";
import { DetailDrawer } from "@/components/DetailDrawer";
import { FindingsTable, type Row } from "@/components/FindingsTable";
import { Comparison } from "@/components/RunHeader";
import { WithDetail } from "@/components/DetailPanel";
import { Pager, usePage } from "@/components/Pager";
import { SummaryTiles } from "@/components/SummaryTiles";
import { TopTen } from "@/components/charts/TopTen";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { download, getJson } from "@/lib/api";
import {
  NO_FILTERS,
  applyFilters,
  countBySeverity,
  filterExceptSeverity,
  hasFix,
  sortFindings,
  toCsv,
  type Filters,
  type Scope,
  type Sort,
} from "@/lib/findings";

type Tooled = RunFinding & { tool: string };

interface Loaded {
  findings: Tooled[];
  gone: Row[];
  /** One entry per scan: the run each was compared with. */
  previous: (string | null)[];
}

export function PackageRun({
  scans,
  titleOf,
  onError,
}: {
  scans: Scan[];
  titleOf: (job: string) => string;
  onError: (e: string) => void;
}) {
  const [run, setRun] = useState<Loaded | null>(null);
  const [selected, setSelected] = useState<Row | null>(null);
  const [filters, setFilters] = useState<Filters>(NO_FILTERS);
  const [sort, setSort] = useState<Sort>({ key: "severity", descending: false });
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
        getJson<RunFindings>(
          `/api/scans/${encodeURIComponent(s.runId)}/${encodeURIComponent(s.job)}/findings`,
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
  const compared = run !== null && run.previous.some((p) => p !== null);
  const scopeCounts = useMemo(() => {
    const count = (origin: Origin) => all.filter((f) => originOf(f) === origin).length;
    return { all: all.length, base: count("base"), dockerfile: count("dockerfile"), dependency: count("dependency") };
  }, [all]);
  // The tiles count what the other filters leave, so a tile says how many rows
  // clicking it would show.
  const beforeSeverity = useMemo(() => filterExceptSeverity(all, filters), [all, filters]);
  const bySeverity = useMemo(() => countBySeverity(beforeSeverity), [beforeSeverity]);
  const shown = useMemo(() => sortFindings(applyFilters(all, filters), sort), [all, filters, sort]);
  const rows: Row[] = showGone ? (run?.gone ?? []) : shown;
  const { page, pager } = usePage(rows, [filters, sort, showGone, run]);
  const inScope = useMemo(
    () => filterExceptSeverity(all, { ...NO_FILTERS, scope: filters.scope }),
    [all, filters.scope],
  );
  const newCount = compared ? inScope.filter((f) => f.isNew).length : null;

  // The packages carrying the most findings in view, split by whether a fix
  // exists: where an upgrade removes the most.
  const topPackages = useMemo(() => {
    const by = new Map<string, { fix: number; none: number }>();
    for (const f of inScope) {
      const entry = by.get(f.package) ?? { fix: 0, none: 0 };
      if (hasFix(f)) entry.fix += 1;
      else entry.none += 1;
      by.set(f.package, entry);
    }
    return [...by].map(([label, c]) => ({ label, parts: [c.fix, c.none] }));
  }, [inScope]);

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
          fix={{
            count: inScope.filter(hasFix).length,
            only: filters.fix === "available",
            onToggle: () => setFilters((f) => ({ ...f, fix: f.fix === "available" ? "all" : "available" })),
          }}
          newCount={newCount}
          newOnly={filters.onlyNew}
          onNew={() => setFilters((f) => ({ ...f, onlyNew: !f.onlyNew }))}
          goneCount={compared ? run.gone.length : null}
          showGone={showGone}
          onGone={() => setShowGone((g) => !g)}
        />

        {run && (
          <div className="mt-4 2xl:mt-0">
            <TopTen
              title="Packages with the most findings"
              series={["Fix available", "No fix"]}
              rows={topPackages}
              mono
            />
          </div>
        )}
      </div>

      <div className="mt-5 flex flex-wrap items-center gap-3">
        <Tabs value={filters.scope} onValueChange={(v) => setFilters((f) => ({ ...f, scope: v as Scope }))}>
          <TabsList>
            <TabsTrigger value="all">All · {scopeCounts.all}</TabsTrigger>
            <TabsTrigger value="base">Base image · {scopeCounts.base}</TabsTrigger>
            <TabsTrigger value="dockerfile">Dockerfile · {scopeCounts.dockerfile}</TabsTrigger>
            <TabsTrigger value="dependency">Dependencies · {scopeCounts.dependency}</TabsTrigger>
          </TabsList>
        </Tabs>
        <div className="relative ml-auto w-72">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={filters.search}
            onChange={(e) => setFilters((f) => ({ ...f, search: e.target.value }))}
            placeholder="Package, CVE or title"
            className="pl-8"
          />
        </div>
        <Button
          variant="outline"
          size="sm"
          disabled={shown.length === 0}
          onClick={() => download(`${scans.map((s) => s.job).join("+")}.csv`, toCsv(shown))}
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
                <FindingsTable
                  findings={page}
                  onSelect={setSelected}
                  selected={selected}
                  empty="Nothing from the previous run is gone."
                  showTool={several}
                />
              ) : (
                <FindingsTable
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
        detail={<DetailDrawer finding={selected} onClose={() => setSelected(null)} />}
      />
    </>
  );
}
