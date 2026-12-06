// The jobs as tabs across the top; a job opens on its latest run, and a picker
// reaches its earlier ones. The job and run are kept in the URL
// (?job=semgrep&run=<run id>), so a link opens the same view and the back
// button returns to the previous one.

import { useCallback, useEffect, useMemo, useState } from "react";
import type { Scan } from "../shared/types.ts";
import { CodeRun } from "@/components/CodeRun";
import { PackageRun } from "@/components/PackageRun";
import { RunHeader } from "@/components/RunHeader";
import { TopBar } from "@/components/TopBar";
import { getJson } from "@/lib/api";

interface View {
  job: string | null;
  run: string | null;
}

function readUrl(): View {
  const params = new URLSearchParams(window.location.search);
  return { job: params.get("job"), run: params.get("run") };
}

export function App() {
  const [me, setMe] = useState<string | null>(null);
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [view, setView] = useState<View>(readUrl);
  const [error, setError] = useState<string | null>(null);
  const onError = useCallback((e: string) => setError(e), []);

  useEffect(() => {
    getJson<{ email: string }>("/api/me").then((r) => setMe(r.email), (e) => setError(String(e)));
    getJson<Scan[]>("/api/scans").then(setScans, (e) => setError(String(e)));
    const onPop = () => setView(readUrl());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  // Package jobs, then code jobs, each by name.
  const jobs = useMemo(() => {
    const kinds = new Map((scans ?? []).map((s) => [s.job, s.kind]));
    return [...kinds.keys()].sort(
      (a, b) => Number(kinds.get(a) === "code") - Number(kinds.get(b) === "code") || a.localeCompare(b),
    );
  }, [scans]);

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
    document.title = job ? `${job} · Precogly lab` : "Precogly lab";
  }, [job]);

  return (
    <div className="min-h-screen">
      <TopBar jobs={jobs} job={job} onJob={(j) => go({ job: j, run: null })} email={me} />
      {error && <div className="border-b bg-destructive/10 px-8 py-2 font-mono text-xs text-destructive">{error}</div>}
      <main className="mx-auto max-w-7xl px-8 py-6">
        {scans?.length === 0 && <p className="text-sm text-muted-foreground">No runs in the store yet.</p>}
        {current && (
          <>
            <RunHeader runs={runs} current={current} onRun={(s) => go({ job: s.job, run: s.runId })} />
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
