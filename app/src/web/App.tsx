// One screen: pick a job's run on the left, read its findings on the right.

import { useEffect, useMemo, useState } from "react";
import { SEVERITIES, type Finding, type Scan, type Severity } from "../shared/types.ts";
import { DetailDrawer } from "@/components/DetailDrawer";
import { FindingsTable } from "@/components/FindingsTable";
import { SeverityBadge } from "@/components/SeverityBadge";
import { cn } from "@/lib/utils";

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(path);
  if (!res.ok) throw new Error(`${path}: ${res.status} ${await res.text()}`);
  return (await res.json()) as T;
}

const key = (s: Scan) => `${s.runId}/${s.job}`;

export function App() {
  const [me, setMe] = useState<string | null>(null);
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [current, setCurrent] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [error, setError] = useState<string | null>(null);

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
    setFindings(null);
    const path = `/api/scans/${encodeURIComponent(current.runId)}/${encodeURIComponent(current.job)}/findings`;
    // A slow response for a run no longer selected must not replace the
    // current run's findings.
    let stale = false;
    getJson<Finding[]>(path).then(
      (rows) => stale || setFindings(rows),
      (e) => stale || setError(String(e)),
    );
    return () => {
      stale = true;
    };
  }, [current]);

  const counts = useMemo(() => {
    const c = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
    for (const f of findings ?? []) c[f.severity] += 1;
    return c;
  }, [findings]);

  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex items-center border-b px-6 py-3">
        <h1 className="font-semibold">Security lab findings</h1>
        <span className="ml-auto text-xs text-muted-foreground">{me}</span>
      </header>
      {error && (
        <div className="border-b bg-destructive/10 px-6 py-2 font-mono text-xs text-destructive">
          {error}
        </div>
      )}
      <div className="flex flex-1">
        <nav className="w-72 shrink-0 border-r">
          {scans?.length === 0 && (
            <p className="p-6 text-sm text-muted-foreground">No runs in the store yet.</p>
          )}
          {scans?.map((s) => (
            <button
              key={key(s)}
              onClick={() => setCurrent(s)}
              className={cn(
                "block w-full border-b px-4 py-3 text-left hover:bg-muted/50",
                current && key(current) === key(s) && "bg-muted",
              )}
            >
              <div className="font-mono text-sm font-medium">{s.job}</div>
              <div className="mt-0.5 font-mono text-xs text-muted-foreground">{s.runId}</div>
              <div className="mt-0.5 text-xs text-muted-foreground">
                {s.findingCount} findings · Precogly {s.precoglySha.slice(0, 7)}
              </div>
            </button>
          ))}
        </nav>
        <main className="flex-1 overflow-x-auto">
          {current && (
            <div className="flex flex-wrap items-center gap-2 border-b px-6 py-3">
              {SEVERITIES.map((s) => (
                <span key={s} className="flex items-center gap-1.5">
                  <SeverityBadge severity={s} />
                  <span className="font-mono text-sm tabular-nums">{counts[s]}</span>
                </span>
              ))}
            </div>
          )}
          {findings ? (
            <FindingsTable
              findings={findings}
              onSelect={setSelected}
              empty="This run found nothing."
            />
          ) : (
            current && <p className="p-6 text-sm text-muted-foreground">Loading…</p>
          )}
        </main>
      </div>
      <DetailDrawer finding={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
