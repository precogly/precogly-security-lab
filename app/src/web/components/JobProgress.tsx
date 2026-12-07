// A requested run's jobs, each with how far it has got, from the events the
// worker copies into the store (docs/design.md, "Starting a run", item 8).

import { useEffect, useState } from "react";
import { Circle, CircleAlert, CircleCheck, CircleMinus, CircleX, Loader2 } from "lucide-react";
import type { LabEvent, RunEvent } from "../../shared/types.ts";
import { getJson } from "@/lib/api";
import { duration, formatDuration, type JobProgress, type JobState } from "@/lib/progress";
import { cn } from "@/lib/utils";

// The worker copies new events every 10 s, so polling faster shows nothing new.
const POLL_MS = 5000;

/** A request's events; fetched again every POLL_MS while `live`. */
export function useRunEvents(requestId: number | null, live: boolean, onError: (e: string) => void): LabEvent[] {
  const [events, setEvents] = useState<LabEvent[]>([]);
  useEffect(() => {
    setEvents([]);
    if (requestId === null) return;
    let stale = false;
    const load = () =>
      getJson<RunEvent[]>(`/api/run-requests/${requestId}/events`).then(
        // A new array each time, even when nothing changed, so a running job's
        // elapsed time moves on.
        (rows) => stale || setEvents(rows.map((r) => r.event)),
        (e) => stale || onError(String(e)),
      );
    void load();
    const timer = live ? setInterval(load, POLL_MS) : undefined;
    return () => {
      stale = true;
      clearInterval(timer);
    };
  }, [requestId, live, onError]);
  return events;
}

const LOOK: Record<JobState, { icon: typeof Circle; className: string; label: string }> = {
  waiting: { icon: Circle, className: "text-muted-foreground", label: "waiting" },
  running: { icon: Loader2, className: "animate-spin text-primary", label: "running" },
  ok: { icon: CircleCheck, className: "text-emerald-600", label: "ok" },
  not_stored: { icon: CircleAlert, className: "text-amber-600", label: "not stored" },
  timeout: { icon: CircleAlert, className: "text-amber-600", label: "timed out" },
  stopped: { icon: CircleAlert, className: "text-amber-600", label: "stopped" },
  interrupted: { icon: CircleAlert, className: "text-amber-600", label: "interrupted" },
  failed: { icon: CircleX, className: "text-destructive", label: "failed" },
  not_run: { icon: CircleMinus, className: "text-muted-foreground", label: "not run" },
};

function detail(p: JobProgress, now: number): string {
  if (p.state === "running" && p.startedAt) return formatDuration(duration(p.startedAt, now));
  const took = p.startedAt && p.finishedAt ? formatDuration(duration(p.startedAt, p.finishedAt)) : null;
  // A job with no parser stores nothing, so its stored count is null.
  const label = p.state === "ok" && p.stored !== null ? `${p.stored} stored` : LOOK[p.state].label;
  return took ? `${label} · ${took}` : label;
}

export function JobChips({ progress, title }: { progress: JobProgress[]; title: (job: string) => string }) {
  const now = Date.now();
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1">
      {progress.map((p) => {
        const { icon: Icon, className } = LOOK[p.state];
        return (
          <li key={p.job} className="flex items-center gap-1.5 text-xs" title={p.error ?? undefined}>
            <Icon className={cn("size-3.5 shrink-0", className)} />
            <span className={cn(p.state === "waiting" || p.state === "not_run" ? "text-muted-foreground" : "text-foreground")}>
              {title(p.job)}
            </span>
            <span className="text-muted-foreground tabular-nums">{detail(p, now)}</span>
          </li>
        );
      })}
    </ul>
  );
}
