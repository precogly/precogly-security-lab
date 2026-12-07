// The overview, then the sections, as tabs across the top. The overview lists
// every tool's latest run and opens on load. A section opens on its tools'
// latest runs in one table; a chip narrows it to one tool, which brings that tool's run
// picker and its charts across runs. The section, tool and run are kept in the
// URL (?section=code&tool=semgrep&run=<run id>), so a link opens the same view
// and the back button returns to the previous one.

import { useCallback, useEffect, useMemo, useState } from "react";
import { SECTIONS, SECTION_ABOUT, jobLabel, type LabJob, type RunRequest, type Scan, type Section } from "../shared/types.ts";
import { AppRun } from "@/components/AppRun";
import { CodeRun } from "@/components/CodeRun";
import { PackageRun } from "@/components/PackageRun";
import { RunDialog } from "@/components/RunDialog";
import { RunHeader } from "@/components/RunHeader";
import { Overview } from "@/components/Overview";
import { Requests } from "@/components/Requests";
import { RunDrawer, RunPill, useRunEvents } from "@/components/RunDrawer";
import { TopBar, type Place, type SectionTab } from "@/components/TopBar";
import { RunCharts } from "@/components/charts/RunCharts";
import { getJson } from "@/lib/api";
import { cn } from "@/lib/utils";

interface View {
  section: string | null;
  tool: string | null;
  run: string | null;
}

// How often the app asks after a queued or running request. Arbitrary: the
// worker records an outcome at most ten seconds after the run ends.
const POLL_MS = 5000;
// The last request whose result was seen in the drawer: the pill hides then.
const SEEN = "seen-run-request";

function readUrl(): View {
  const params = new URLSearchParams(window.location.search);
  // ?job= is how links read before sections; it names a tool.
  return { section: params.get("section"), tool: params.get("tool") ?? params.get("job"), run: params.get("run") };
}

export function App() {
  const [me, setMe] = useState<string | null>(null);
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [labJobs, setLabJobs] = useState<LabJob[]>([]);
  const [view, setView] = useState<View>(readUrl);
  const [error, setError] = useState<string | null>(null);
  const onError = useCallback((e: string) => setError(e), []);
  const [request, setRequest] = useState<RunRequest | null>(null);
  const [seen, setSeen] = useState(() => Number(localStorage.getItem(SEEN)));
  // The request open in the drawer. When it is the latest request, the render
  // swaps in the polled `request` so its status keeps updating.
  const [drawer, setDrawer] = useState<RunRequest | null>(null);
  const active = request?.status === "queued" || request?.status === "running";
  const latestEvents = useRunEvents(request?.status === "running" ? request.id : null, true, onError);

  const loadScans = useCallback(
    () => getJson<Scan[]>("/api/scans").then(setScans, (e) => setError(String(e))),
    [],
  );

  // The latest request, then again every POLL_MS while it is queued or running.
  // Its end brings a new run, so the scans are fetched again then.
  useEffect(() => {
    if (request !== null && !active) return;
    const check = () =>
      getJson<RunRequest | null>("/api/run-requests/latest").then((latest) => {
        setRequest(latest);
        if (request !== null && latest && latest.status !== request.status && latest.status === "finished") {
          void loadScans();
        }
      }, onError);
    const timer = request === null ? undefined : setInterval(check, POLL_MS);
    if (request === null) void check();
    return () => clearInterval(timer);
  }, [request, active, loadScans, onError]);

  useEffect(() => {
    getJson<{ email: string }>("/api/me").then((r) => setMe(r.email), (e) => setError(String(e)));
    void loadScans();
    getJson<LabJob[]>("/api/jobs").then(setLabJobs, (e) => setError(String(e)));
    const onPop = () => setView(readUrl());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, [loadScans]);

  // Each tool with a run, labelled and placed as its definition says. A tool
  // the worker has not published (its lab predates titles, or it was removed)
  // keeps its name, and goes in a section by what it stores.
  const tools = useMemo(() => {
    const defined = new Map(labJobs.map((j) => [j.name, j]));
    const latest = new Map<string, Scan>();
    // Newest first, so the first scan of a job is its latest.
    for (const s of scans ?? []) if (!latest.has(s.job)) latest.set(s.job, s);
    return [...latest.values()]
      .map((s) => ({
        name: s.job,
        title: defined.get(s.job)?.title ?? s.job,
        tool: defined.get(s.job)?.tool ?? null,
        section: defined.get(s.job)?.section ?? (s.kind === "package" ? "image" : s.kind),
        latest: s,
      }))
      .sort((a, b) => a.title.localeCompare(b.title));
  }, [scans, labJobs]);
  // Grouped by section in tab order, then by title, so the overview reads like
  // the tabs. Memoised because the overview fetches whenever this list changes.
  const overviewTools = useMemo(() => {
    const order = new Map(SECTIONS.map(([id], i) => [id, i]));
    return [...tools].sort((a, b) => order.get(a.section)! - order.get(b.section)!);
  }, [tools]);
  const titleOf = useCallback(
    (name: string) => {
      const job = labJobs.find((j) => j.name === name);
      return job ? jobLabel(job) : name;
    },
    [labJobs],
  );

  const sectionTabs: SectionTab[] = SECTIONS.map(([id, label]) => {
    const own = tools.filter((t) => t.section === id);
    return {
      id,
      label,
      present: own.length > 0,
      counts: {
        urgent: own.reduce((n, t) => n + t.latest.bySeverity.critical + t.latest.bySeverity.high, 0),
        total: own.reduce((n, t) => n + t.latest.findingCount, 0),
      },
    };
  })
    .filter((t) => t.present)
    .map(({ present: _, ...t }) => t);
  const tabs: SectionTab[] = [
    ...(tools.length > 0 ? [{ id: "overview", label: "Overview" } as const, ...sectionTabs] : []),
    { id: "requests", label: "Requests" },
  ];

  // A section, tool or run the URL names but the store lacks falls back: to the
  // tool's own section, then the overview; to all its tools; to the tool's
  // latest run.
  const named = tools.find((t) => t.name === view.tool);
  const place: Place | null =
    tabs.find((t) => t.id === view.section)?.id ?? named?.section ?? tabs[0]?.id ?? null;
  const section: Section | null = place === "overview" || place === "requests" ? null : place;
  const inSection = useMemo(() => tools.filter((t) => t.section === section), [tools, section]);
  // A section with one tool is that tool: its picker and charts show at once.
  const tool = (named && named.section === section ? named : undefined) ?? (inSection.length === 1 ? inSection[0] : undefined);
  const runs = useMemo(() => (scans ?? []).filter((s) => s.job === tool?.name), [scans, tool?.name]);
  const current = tool ? (runs.find((s) => s.runId === view.run) ?? runs[0] ?? null) : null;

  // The runs the table shows: the chosen run of one tool, or each tool's latest.
  // Memoised because the run views fetch whenever this list changes. One table
  // holds one kind of finding, so a section mixing kinds shows the first kind's.
  const shown = useMemo(() => {
    const all = current ? [current] : inSection.map((t) => t.latest);
    return all.filter((s) => s.kind === all[0]?.kind);
  }, [current, inSection]);
  const kind = shown[0]?.kind;

  const go = (next: View) => {
    const params = new URLSearchParams();
    if (next.section) params.set("section", next.section);
    if (next.tool) params.set("tool", next.tool);
    if (next.run) params.set("run", next.run);
    window.history.pushState(null, "", `?${params}`);
    setView(next);
  };

  const sectionLabel = tabs.find((t) => t.id === place)?.label;
  // Opening or closing the latest request after it ended counts as seeing its
  // result, so a run watched to its end in the drawer leaves no pill behind.
  const markSeen = (r: RunRequest | null) => {
    if (r && r.id === request?.id && !active) {
      localStorage.setItem(SEEN, String(r.id));
      setSeen(r.id);
    }
  };
  const openDrawer = (r: RunRequest) => {
    setDrawer(r);
    markSeen(r);
  };
  const openRun = (runId: string) => {
    const scan = scans?.find((s) => s.runId === runId);
    if (scan) go({ section: null, tool: scan.job, run: runId });
  };
  useEffect(() => {
    const here = tool ? jobLabel(tool) : sectionLabel;
    document.title = here ? `${here} · Precogly lab` : "Precogly lab";
  });

  return (
    <div className="min-h-screen">
      <TopBar
        tabs={tabs}
        section={place}
        onSection={(s) => go({ section: s, tool: null, run: null })}
        email={me}
        actions={
          <>
            {request && (active || request.id !== seen) && (
              <RunPill request={request} events={latestEvents} onOpen={() => openDrawer(request)} />
            )}
            <RunDialog disabled={active} scans={scans ?? []} onQueued={setRequest} />
          </>
        }
      />
      <RunDrawer
        request={drawer && drawer.id === request?.id ? request : drawer}
        onClose={() => {
          markSeen(drawer);
          setDrawer(null);
        }}
        title={titleOf}
        onOpenRun={openRun}
        onAll={place === "requests" ? undefined : () => go({ section: "requests", tool: null, run: null })}
        onError={onError}
      />
      {error && <div className="border-b bg-destructive/10 px-8 py-2 font-mono text-xs text-destructive">{error}</div>}
      <main className="mx-auto max-w-[120rem] px-8 py-6">
        {scans?.length === 0 && place !== "requests" && (
          <p className="text-sm text-muted-foreground">No runs in the store yet.</p>
        )}
        {place === "requests" && (
          <Requests latest={request} title={titleOf} onOpen={openDrawer} onOpenRun={openRun} onError={onError} />
        )}
        {place === "overview" && (
          <>
            <h1 className="text-xl font-semibold">Overview</h1>
            <p className="mt-1 text-xs text-muted-foreground">
              Each tool's latest run, with new and gone against that tool's previous run.
            </p>
            <Overview
              tools={overviewTools}
              onOpen={(t) => go({ section: t.section, tool: t.name, run: null })}
              onError={onError}
            />
          </>
        )}
        {section && (
          <>
            <h1 className="text-xl font-semibold">{sectionLabel}</h1>
            <p className="mt-1 text-xs text-muted-foreground">{SECTION_ABOUT[section]}</p>
            {inSection.length > 1 && (
              <div className="mt-3 flex flex-wrap gap-2" role="group" aria-label="Tools">
                <Chip active={!tool} onClick={() => go({ section, tool: null, run: null })}>
                  All tools
                  <Count n={inSection.reduce((n, t) => n + t.latest.findingCount, 0)} />
                </Chip>
                {inSection.map((t) => (
                  <Chip
                    key={t.name}
                    active={tool?.name === t.name}
                    onClick={() => go({ section, tool: t.name, run: null })}
                  >
                    {jobLabel(t)}
                    <Count n={t.latest.findingCount} />
                  </Chip>
                ))}
              </div>
            )}
          </>
        )}
        {tool && current && (
          <div className="mt-5">
            <RunHeader
              title={jobLabel(tool)}
              runs={runs}
              current={current}
              onRun={(s) => go({ section, tool: s.job, run: s.runId })}
            />
            <RunCharts
              job={tool.name}
              runs={runs}
              current={current.runId}
              onRun={(runId) => go({ section, tool: tool.name, run: runId })}
              onError={onError}
            />
          </div>
        )}
        {!tool && inSection.length > 1 && (
          <p className="mt-3 text-xs text-muted-foreground">
            Each tool's latest run, with new and gone against that tool's previous run. Choose a tool for
            its earlier runs and its charts across runs.
          </p>
        )}
        {shown.length > 0 && (
          <div className="mt-5">
            {kind === "code" ? (
              <CodeRun key={section} scans={shown} titleOf={titleOf} onError={onError} />
            ) : kind === "app" ? (
              <AppRun key={section} scans={shown} titleOf={titleOf} onError={onError} />
            ) : (
              <PackageRun key={section} scans={shown} titleOf={titleOf} onError={onError} />
            )}
          </div>
        )}
      </main>
    </div>
  );
}

function Chip({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={cn(
        "flex items-center gap-1.5 rounded-full border px-3 py-1 text-sm transition-colors",
        active ? "border-primary bg-primary/10 font-medium text-primary" : "bg-card hover:border-ring/40",
      )}
    >
      {children}
    </button>
  );
}

function Count({ n }: { n: number }) {
  return <span className="font-mono text-xs text-muted-foreground tabular-nums">{n}</span>;
}
