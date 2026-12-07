// A requested run in a sheet from the right: how it went overall, then each job
// as a step, in the order the run takes them. Opened from the status pill in
// the top bar for the latest request, and from a row of the Requests page.

import { useEffect, useState } from "react";
import { Dialog as Sheet } from "radix-ui";
import { Circle, CircleAlert, CircleCheck, CircleMinus, CircleX, Clock, Loader2, X } from "lucide-react";
import type { LabEvent, RunEvent, RunRequest } from "../../shared/types.ts";
import { getJson } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { duration, formatDuration, jobProgress, type JobProgress, type JobState } from "@/lib/progress";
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

const STEP: Record<JobState, { icon: typeof Circle; className: string; label: string }> = {
  waiting: { icon: Circle, className: "text-muted-foreground/60", label: "Waiting" },
  running: { icon: Loader2, className: "animate-spin text-primary", label: "Running" },
  ok: { icon: CircleCheck, className: "text-emerald-600", label: "Done" },
  not_stored: { icon: CircleAlert, className: "text-amber-600", label: "Not stored" },
  timeout: { icon: CircleAlert, className: "text-amber-600", label: "Timed out" },
  stopped: { icon: CircleAlert, className: "text-amber-600", label: "Stopped" },
  interrupted: { icon: CircleAlert, className: "text-amber-600", label: "Interrupted" },
  failed: { icon: CircleX, className: "text-destructive", label: "Failed" },
  not_run: { icon: CircleMinus, className: "text-muted-foreground/60", label: "Not run" },
};

/** How a request stands as a whole: icon, colour and a word or two. */
export function requestLook(request: RunRequest): { icon: typeof Circle; className: string; label: string } {
  switch (request.status) {
    case "queued":
      return { icon: Clock, className: "text-muted-foreground", label: "Queued" };
    case "running":
      return { icon: Loader2, className: "animate-spin text-primary", label: "Running" };
    case "failed":
      return { icon: CircleX, className: "text-destructive", label: "Failed" };
    case "finished":
      return request.ok
        ? { icon: CircleCheck, className: "text-emerald-600", label: "Finished" }
        : { icon: CircleAlert, className: "text-amber-600", label: "Some jobs failed" };
  }
}

/**
 * Whether the run has ended, by the request or by its own events: a request
 * object fetched before the end still says running once `run_finished` is in.
 */
export function hasEnded(request: RunRequest, events: readonly LabEvent[]): boolean {
  return (
    request.status === "finished" ||
    request.status === "failed" ||
    events.some((e) => e.type === "run_finished" || e.type === "failed")
  );
}

export function RunDrawer({
  request,
  onClose,
  title,
  onOpenRun,
  onAll,
  onError,
}: {
  request: RunRequest | null;
  onClose: () => void;
  title: (job: string) => string;
  onOpenRun: (runId: string) => void;
  /** Opens the Requests page; absent on that page. */
  onAll?: () => void;
  onError: (e: string) => void;
}) {
  return (
    <Sheet.Root open={request !== null} onOpenChange={(open) => open || onClose()}>
      <Sheet.Portal>
        <Sheet.Overlay className="fixed inset-0 z-50 bg-black/40 data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:animate-in data-[state=open]:fade-in-0" />
        <Sheet.Content className="fixed inset-y-0 right-0 z-50 flex w-full max-w-md flex-col border-l bg-background shadow-xl duration-200 data-[state=closed]:animate-out data-[state=closed]:slide-out-to-right data-[state=open]:animate-in data-[state=open]:slide-in-from-right">
          {request && (
            <Body request={request} title={title} onOpenRun={onOpenRun} onAll={onAll} onError={onError} onClose={onClose} />
          )}
        </Sheet.Content>
      </Sheet.Portal>
    </Sheet.Root>
  );
}

function Body({
  request,
  title,
  onOpenRun,
  onAll,
  onError,
  onClose,
}: {
  request: RunRequest;
  title: (job: string) => string;
  onOpenRun: (runId: string) => void;
  onAll?: () => void;
  onError: (e: string) => void;
  onClose: () => void;
}) {
  const events = useRunEvents(request.status === "queued" ? null : request.id, request.status === "running", onError);
  const ended = hasEnded(request, events);
  const steps = jobProgress(request.jobs, events, ended);
  const look = requestLook(request);
  const Icon = look.icon;
  const started = request.startedAt;
  const took = started ? formatDuration(duration(started, request.finishedAt ?? Date.now())) : null;
  const done = steps.filter((s) => s.state !== "waiting" && s.state !== "running").length;

  return (
    <>
      <header className="border-b px-5 py-4">
        <div className="flex items-start gap-3">
          <Icon className={cn("mt-0.5 size-5 shrink-0", look.className)} />
          <div className="min-w-0 flex-1">
            <Sheet.Title className="font-semibold">
              {look.label}
              {request.status === "running" && (
                <span className="ml-2 text-sm font-normal text-muted-foreground tabular-nums">
                  {done} of {steps.length} jobs done
                </span>
              )}
            </Sheet.Title>
            <Sheet.Description className="mt-0.5 text-xs text-muted-foreground">
              Asked by {request.requestedBy} at {formatTime(request.requestedAt)}
            </Sheet.Description>
          </div>
          <Sheet.Close
            aria-label="Close"
            className="-mt-1 -mr-1 rounded-md p-1 text-muted-foreground hover:bg-accent hover:text-foreground"
          >
            <X className="size-4" />
          </Sheet.Close>
        </div>
        <dl className="mt-3 grid grid-cols-2 gap-2 text-xs">
          <div>
            <dt className="text-muted-foreground">{request.finishedAt ? "Took" : "Running for"}</dt>
            <dd className="mt-0.5 font-mono tabular-nums">{took ?? "–"}</dd>
          </div>
          <div>
            <dt className="text-muted-foreground">Run</dt>
            <dd className="mt-0.5 truncate font-mono">
              {request.runId ? (
                <button
                  type="button"
                  className="text-primary hover:underline"
                  onClick={() => {
                    onOpenRun(request.runId!);
                    onClose();
                  }}
                >
                  {request.runId}
                </button>
              ) : (
                "–"
              )}
            </dd>
          </div>
        </dl>
        {request.error && (
          <p className="mt-3 rounded-md bg-destructive/10 px-3 py-2 font-mono text-xs break-words text-destructive">
            {request.error}
          </p>
        )}
      </header>

      <div className="flex-1 overflow-y-auto px-5 py-4">
        {request.status === "queued" ? (
          <p className="text-sm text-muted-foreground">
            Waiting for the scanner box. It starts as soon as no other run is going.
          </p>
        ) : (
          <ol>
            {steps.map((s, i) => (
              <Step key={s.job} step={s} title={title(s.job)} last={i === steps.length - 1} />
            ))}
          </ol>
        )}
        {/* Requests from before the worker copied events have none. */}
        {ended && events.length === 0 && (
          <p className="mt-2 text-xs text-muted-foreground">No job results were recorded for this request.</p>
        )}
      </div>

      {onAll && (
        <footer className="border-t px-5 py-3">
          <button
            type="button"
            className="text-sm text-primary hover:underline"
            onClick={() => {
              onAll();
              onClose();
            }}
          >
            All requests
          </button>
        </footer>
      )}
    </>
  );
}

function Step({ step: s, title, last }: { step: JobProgress; title: string; last: boolean }) {
  const { icon: Icon, className, label } = STEP[s.state];
  const end = s.finishedAt ?? (s.state === "running" ? Date.now() : null);
  const time = s.startedAt && end !== null ? formatDuration(duration(s.startedAt, end)) : null;
  const quiet = s.state === "waiting" || s.state === "not_run";
  return (
    <li className="relative flex gap-3 pb-5 last:pb-0">
      {/* The line joining this step's icon to the next one's. */}
      {!last && <span className="absolute top-6 bottom-1 left-[9px] w-px bg-border" aria-hidden />}
      <Icon className={cn("relative mt-0.5 size-[19px] shrink-0 bg-background", className)} />
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline justify-between gap-3">
          <span className={cn("text-sm font-medium", quiet && "text-muted-foreground")}>{title}</span>
          {time && <span className="font-mono text-xs text-muted-foreground tabular-nums">{time}</span>}
        </div>
        <div className="mt-0.5 text-xs text-muted-foreground">
          {s.state === "ok" && s.stored !== null ? `${s.stored} findings stored` : label}
        </div>
        {s.error && <p className="mt-1.5 font-mono text-xs break-words text-destructive">{s.error}</p>}
      </div>
    </li>
  );
}

/**
 * The latest request in the top bar, while it is queued or running and until
 * its result has been seen: a click opens it in the drawer.
 */
export function RunPill({ request, events, onOpen }: { request: RunRequest; events: LabEvent[]; onOpen: () => void }) {
  const look = requestLook(request);
  const Icon = look.icon;
  let label = look.label;
  if (request.status === "running") {
    const steps = jobProgress(request.jobs, events, false);
    const done = steps.filter((s) => s.state !== "waiting" && s.state !== "running").length;
    label = `Running · ${done} of ${steps.length}`;
  }
  return (
    <button
      type="button"
      onClick={onOpen}
      className="inline-flex h-8 items-center gap-1.5 rounded-md border border-sidebar-foreground/15 bg-sidebar-foreground/5 px-2.5 text-sm whitespace-nowrap text-sidebar-foreground tabular-nums hover:bg-sidebar-foreground/10"
    >
      <Icon className={cn("size-4", look.className)} />
      {label}
    </button>
  );
}
