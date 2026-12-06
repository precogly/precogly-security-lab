// The jobs as tabs across the top; a job opens on its latest run, and a picker
// reaches its earlier ones. The job and run are kept in the URL
// (?job=semgrep&run=<run id>), so a link opens the same view and the back
// button returns to the previous one.

import { useCallback, useEffect, useMemo, useState } from "react";
import { SECTIONS, type LabJob, type RunRequest, type Scan } from "../shared/types.ts";
import { CodeRun } from "@/components/CodeRun";
import { PackageRun } from "@/components/PackageRun";
import { RequestStatus } from "@/components/RequestStatus";
import { RunDialog } from "@/components/RunDialog";
import { RunHeader } from "@/components/RunHeader";
import { TopBar, type JobTab } from "@/components/TopBar";
import { getJson } from "@/lib/api";

interface View {
  job: string | null;
  run: string | null;
}

// How often the app asks after a queued or running request. Arbitrary: the
// worker records an outcome at most ten seconds after the run ends.
const POLL_MS = 5000;
const DISMISSED = "dismissed-run-request";

function readUrl(): View {
  const params = new URLSearchParams(window.location.search);
  return { job: params.get("job"), run: params.get("run") };
}

export function App() {
  const [me, setMe] = useState<string | null>(null);
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [labJobs, setLabJobs] = useState<LabJob[]>([]);
  const [view, setView] = useState<View>(readUrl);
  const [error, setError] = useState<string | null>(null);
  const onError = useCallback((e: string) => setError(e), []);
  const [request, setRequest] = useState<RunRequest | null>(null);
  const [dismissed, setDismissed] = useState(() => Number(localStorage.getItem(DISMISSED)));
  const active = request?.status === "queued" || request?.status === "running";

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

  // A tab for each job with a run, labelled as its definition says. A job the
  // worker has not published (its lab predates titles, or it was removed) keeps
  // its name, and goes under Images or Code by what it stores.
  const tabs = useMemo((): JobTab[] => {
    const defined = new Map(labJobs.map((j) => [j.name, j]));
    const latest = new Map<string, Scan>();
    // Newest first, so the first scan of a job is its latest.
    for (const s of scans ?? []) if (!latest.has(s.job)) latest.set(s.job, s);
    const order = SECTIONS.map(([id]) => id);
    return [...latest.values()]
      .map((s) => ({
        name: s.job,
        title: defined.get(s.job)?.title ?? s.job,
        section: defined.get(s.job)?.section ?? (s.kind === "code" ? "code" : "image"),
        urgent: s.bySeverity.critical + s.bySeverity.high,
      }))
      .sort((a, b) => order.indexOf(a.section) - order.indexOf(b.section) || a.title.localeCompare(b.title));
  }, [scans, labJobs]);
  const jobs = tabs.map((t) => t.name);
  const title = (name: string) => labJobs.find((j) => j.name === name)?.title ?? name;

  // A job or run the URL names but the store lacks falls back to the first job
  // and its latest run. The API lists scans newest first.
  const job = view.job && jobs.includes(view.job) ? view.job : (jobs[0] ?? null);
  const runs = useMemo(() => (scans ?? []).filter((s) => s.job === job), [scans, job]);
  const current = runs.find((s) => s.runId === view.run) ?? runs[0] ?? null;

  const go = (next: View) => {
    const params = new URLSearchParams();
    if (next.job) params.set("job", next.job);
    if (next.run) params.set("run", next.run);
    window.history.pushState(null, "", `?${params}`);
    setView(next);
  };

  useEffect(() => {
    document.title = job ? `${title(job)} · Precogly lab` : "Precogly lab";
  });

  return (
    <div className="min-h-screen">
      <TopBar
        tabs={tabs}
        job={job}
        onJob={(j) => go({ job: j, run: null })}
        email={me}
        actions={<RunDialog disabled={active} scans={scans ?? []} onQueued={setRequest} />}
      />
      {request && request.id !== dismissed && (
        <RequestStatus
          request={request}
          title={title}
          onOpenRun={(runId) => {
            const scan = scans?.find((s) => s.runId === runId);
            if (scan) go({ job: scan.job, run: runId });
          }}
          onDismiss={() => {
            localStorage.setItem(DISMISSED, String(request.id));
            setDismissed(request.id);
          }}
        />
      )}
      {error && <div className="border-b bg-destructive/10 px-8 py-2 font-mono text-xs text-destructive">{error}</div>}
      <main className="mx-auto max-w-7xl px-8 py-6">
        {scans?.length === 0 && <p className="text-sm text-muted-foreground">No runs in the store yet.</p>}
        {current && (
          <>
            <RunHeader title={title(current.job)} runs={runs} current={current} onRun={(s) => go({ job: s.job, run: s.runId })} />
            {current.kind === "code" ? (
              <CodeRun key={current.job} scan={current} onError={onError} />
            ) : (
              <PackageRun key={current.job} scan={current} onError={onError} />
            )}
          </>
        )}
      </main>
    </div>
  );
}
