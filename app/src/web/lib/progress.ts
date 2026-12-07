// Each job of a requested run, from the run's events: whether it is still to
// come, running, or how it ended.

import type { LabEvent } from "../../shared/types.ts";

/**
 * `ok`, `failed`, `timeout`, `stopped` and `not_stored` are lab's own (Status in
 * lab/src/lab/run.py). `not_run` is a job the run ended before reaching, and
 * `interrupted` one it was running when the run ended without finishing it.
 */
export type JobState =
  | "waiting"
  | "running"
  | "ok"
  | "failed"
  | "timeout"
  | "stopped"
  | "not_stored"
  | "not_run"
  | "interrupted";

export interface JobProgress {
  job: string;
  state: JobState;
  startedAt: string | null;
  finishedAt: string | null;
  stored: number | null;
  error: string | null;
}

const FINISHED: ReadonlySet<string> = new Set(["ok", "failed", "timeout", "stopped", "not_stored"]);

/**
 * `jobs` is the request's list; the run's own list replaces it once the `run`
 * event arrives, since lab may order them differently. `ended` is whether the
 * request has finished or failed: only then is a job never started `not_run`
 * rather than `waiting`.
 */
export function jobProgress(jobs: readonly string[], events: readonly LabEvent[], ended: boolean): JobProgress[] {
  const order = events.find((e) => e.type === "run" && Array.isArray(e.jobs))?.jobs ?? jobs;
  const byJob = new Map<string, JobProgress>(
    order.map((job) => [job, { job, state: "waiting", startedAt: null, finishedAt: null, stored: null, error: null }]),
  );
  for (const e of events) {
    const p = e.job === undefined ? undefined : byJob.get(e.job);
    if (!p) continue;
    if (e.type === "job_started") {
      p.state = "running";
      p.startedAt = e.at ?? null;
    } else if (e.type === "job_finished") {
      // A status a newer lab adds reads as failed rather than as still running.
      p.state = FINISHED.has(e.status ?? "") ? (e.status as JobState) : "failed";
      p.finishedAt = e.at ?? null;
      p.stored = e.stored ?? null;
      p.error = e.error ?? null;
    }
  }
  if (ended) {
    for (const p of byJob.values()) {
      if (p.state === "waiting") p.state = "not_run";
      else if (p.state === "running") p.state = "interrupted";
    }
  }
  return [...byJob.values()];
}

/** Milliseconds from `from` to `to` (an ISO timestamp or epoch milliseconds), never negative. */
export function duration(from: string, to: string | number): number {
  return Math.max(0, (typeof to === "number" ? to : Date.parse(to)) - Date.parse(from));
}

/** Formats milliseconds as "42 s", "3 min 05 s" or "1 h 02 min". */
export function formatDuration(ms: number): string {
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${String(s % 60).padStart(2, "0")} s`;
  return `${Math.floor(m / 60)} h ${String(m % 60).padStart(2, "0")} min`;
}
