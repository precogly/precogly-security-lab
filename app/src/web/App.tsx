// One screen: the runs in the sidebar; the selected run's counts, filters and
// findings on the right.

import { useEffect, useMemo, useState } from "react";
import { Download, Search } from "lucide-react";
import { originOf, type Finding, type Origin, type RunFindings, type Scan, type Severity } from "../shared/types.ts";
import { DetailDrawer } from "@/components/DetailDrawer";
import { FindingsTable } from "@/components/FindingsTable";
import { RunList } from "@/components/RunList";
import { SummaryTiles } from "@/components/SummaryTiles";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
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
import { formatTime, shortSha } from "@/lib/format";

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(path);
  if (!res.ok) throw new Error(`${path}: ${res.status} ${await res.text()}`);
  return (await res.json()) as T;
}

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  URL.revokeObjectURL(url);
}

const PRECOGLY_COMMIT = "https://github.com/precogly/precogly/commit/";

export function App() {
  const [me, setMe] = useState<string | null>(null);
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [current, setCurrent] = useState<Scan | null>(null);
  const [run, setRun] = useState<RunFindings | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filters, setFilters] = useState<Filters>(NO_FILTERS);
  const [sort, setSort] = useState<Sort>({ key: "severity", descending: false });
  const [showGone, setShowGone] = useState(false);

  useEffect(() => {
    getJson<{ email: string }>("/api/me").then((r) => setMe(r.email), (e) => setError(String(e)));
    getJson<Scan[]>("/api/scans").then(
      (rows) => {
        setScans(rows);
        setCurrent(rows[0] ?? null);
      },
      (e) => setError(String(e)),
    );
  }, []);

  useEffect(() => {
    if (!current) return;
    setRun(null);
    setShowGone(false);
    setFilters((f) => ({ ...f, onlyNew: false }));
    const path = `/api/scans/${encodeURIComponent(current.runId)}/${encodeURIComponent(current.job)}/findings`;
    // A slow response for a run no longer selected must not replace the
    // current run's findings.
    let stale = false;
    getJson<RunFindings>(path).then(
      (r) => stale || setRun(r),
      (e) => stale || setError(String(e)),
    );
    return () => {
      stale = true;
    };
  }, [current]);

  const all = useMemo(() => run?.findings ?? [], [run]);
  const scopeCounts = useMemo(
    () => {
      const count = (origin: Origin) => all.filter((f) => originOf(f) === origin).length;
      return { all: all.length, base: count("base"), dockerfile: count("dockerfile"), dependency: count("dependency") };
    },
    [all],
  );
  // The tiles count what the other filters leave, so a tile says how many rows
  // clicking it would show.
  const beforeSeverity = useMemo(() => filterExceptSeverity(all, filters), [all, filters]);
  const bySeverity = useMemo(() => countBySeverity(beforeSeverity), [beforeSeverity]);
  const shown = useMemo(() => sortFindings(applyFilters(all, filters), sort), [all, filters, sort]);
  const inScope = useMemo(
    () => filterExceptSeverity(all, { ...NO_FILTERS, scope: filters.scope }),
    [all, filters.scope],
  );
  const fixable = inScope.filter(hasFix).length;
  const newCount = run?.previousRunId ? inScope.filter((f) => f.isNew).length : null;

  const toggleSeverity = (s: Severity) =>
    setFilters((f) => {
      const next = new Set(f.severities);
      if (!next.delete(s)) next.add(s);
      return { ...f, severities: next };
    });

  return (
    <div className="flex h-screen">
      <RunList scans={scans} current={current} onSelect={setCurrent} email={me} />
      <main className="flex-1 overflow-y-auto">
        {error && (
          <div className="border-b bg-destructive/10 px-8 py-2 font-mono text-xs text-destructive">{error}</div>
        )}
        {current && (
          <div className="mx-auto max-w-7xl px-8 py-6">
            <header className="mb-5">
              <h1 className="font-mono text-xl font-semibold">{current.job}</h1>
              <p className="mt-1 text-sm text-muted-foreground">
                {formatTime(current.started)} · {current.tool} · Precogly{" "}
                <a
                  href={PRECOGLY_COMMIT + current.precoglySha}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="font-mono text-primary hover:underline"
                >
                  {shortSha(current.precoglySha)}
                </a>
                {run && (
                  <>
                    {" · "}
                    {run.previousRunId ? (
                      <>compared with run <span className="font-mono">{run.previousRunId}</span></>
                    ) : (
                      "first run of this job"
                    )}
                  </>
                )}
              </p>
            </header>

            <SummaryTiles
              bySeverity={bySeverity}
              severities={filters.severities}
              onSeverity={toggleSeverity}
              fixable={fixable}
              fixOnly={filters.fix === "available"}
              onFix={() => setFilters((f) => ({ ...f, fix: f.fix === "available" ? "all" : "available" }))}
              newCount={newCount}
              newOnly={filters.onlyNew}
              onNew={() => setFilters((f) => ({ ...f, onlyNew: !f.onlyNew }))}
              goneCount={run?.previousRunId ? run.gone.length : null}
              showGone={showGone}
              onGone={() => setShowGone((g) => !g)}
            />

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
                onClick={() => download(`${current.runId}-${current.job}.csv`, toCsv(shown))}
              >
                <Download /> CSV
              </Button>
            </div>

            <div className="mt-4 rounded-lg border bg-card">
              {!run ? (
                <p className="p-6 text-sm text-muted-foreground">Loading…</p>
              ) : showGone ? (
                <FindingsTable
                  findings={run.gone}
                  onSelect={setSelected}
                  empty="Nothing from the previous run is gone."
                />
              ) : (
                <FindingsTable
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
          </div>
        )}
      </main>
      <DetailDrawer finding={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
