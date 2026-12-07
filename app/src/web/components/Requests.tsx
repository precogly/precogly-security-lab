// Every run asked for from the app, newest first: who asked, which jobs, how
// long it took and how it ended. A row opens to show each job's result.

import { Fragment, useEffect, useState } from "react";
import { ChevronRight, CircleAlert, CircleCheck, CircleX, Clock, Loader2 } from "lucide-react";
import type { RunRequest } from "../../shared/types.ts";
import { JobChips, useRunEvents } from "@/components/JobProgress";
import { Pager, usePage } from "@/components/Pager";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { getJson } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { duration, formatDuration, jobProgress } from "@/lib/progress";
import { cn } from "@/lib/utils";

export function Requests({
  latest,
  title,
  onOpenRun,
  onError,
}: {
  /** The latest request, as the banner polls it: a change to it reloads the list. */
  latest: RunRequest | null;
  title: (job: string) => string;
  onOpenRun: (runId: string) => void;
  onError: (e: string) => void;
}) {
  const [requests, setRequests] = useState<RunRequest[] | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const reload = `${latest?.id}:${latest?.status}`;
  useEffect(() => {
    let stale = false;
    getJson<RunRequest[]>("/api/run-requests").then(
      (rows) => stale || setRequests(rows),
      (e) => stale || onError(String(e)),
    );
    return () => {
      stale = true;
    };
  }, [reload, onError]);
  const { page, pager } = usePage(requests ?? [], []);

  return (
    <>
      <h1 className="text-xl font-semibold">Requests</h1>
      <p className="mt-1 text-xs text-muted-foreground">
        The last 100 runs asked for with the Run button. Runs started on the scanner box by hand are not listed.
      </p>
      {requests?.length === 0 && <p className="mt-4 text-sm text-muted-foreground">No runs have been asked for yet.</p>}
      {requests && requests.length > 0 && (
        <>
          <div className="mt-4 rounded-lg border bg-card">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-8" />
                  <TableHead>Asked</TableHead>
                  <TableHead>By</TableHead>
                  <TableHead>Jobs</TableHead>
                  <TableHead>Result</TableHead>
                  <TableHead className="text-right">Took</TableHead>
                  <TableHead>Run</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {page.map((r) => (
                  <Fragment key={r.id}>
                    <TableRow
                      className="cursor-pointer"
                      tabIndex={0}
                      aria-expanded={open === r.id}
                      onClick={() => setOpen(open === r.id ? null : r.id)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setOpen(open === r.id ? null : r.id);
                        }
                      }}
                    >
                      <TableCell>
                        <ChevronRight
                          className={cn("size-4 text-muted-foreground transition-transform", open === r.id && "rotate-90")}
                        />
                      </TableCell>
                      <TableCell className="text-xs whitespace-nowrap text-muted-foreground">
                        {formatTime(r.requestedAt)}
                      </TableCell>
                      <TableCell className="text-sm">{r.requestedBy}</TableCell>
                      <TableCell className="max-w-[28rem] truncate text-sm" title={r.jobs.map(title).join(", ")}>
                        {r.jobs.length === 1 ? title(r.jobs[0]!) : `${r.jobs.length} jobs: ${r.jobs.map(title).join(", ")}`}
                      </TableCell>
                      <TableCell>
                        <Result request={r} />
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs text-muted-foreground tabular-nums">
                        {r.startedAt && r.finishedAt ? formatDuration(duration(r.startedAt, r.finishedAt)) : "–"}
                      </TableCell>
                      <TableCell>
                        {r.runId && (
                          <button
                            type="button"
                            className="font-mono text-xs text-primary hover:underline"
                            onClick={(e) => {
                              e.stopPropagation();
                              onOpenRun(r.runId!);
                            }}
                          >
                            {r.runId}
                          </button>
                        )}
                      </TableCell>
                    </TableRow>
                    {open === r.id && (
                      <TableRow className="hover:bg-transparent">
                        <TableCell />
                        <TableCell colSpan={6} className="pb-3">
                          <Jobs request={r} title={title} onError={onError} />
                        </TableCell>
                      </TableRow>
                    )}
                  </Fragment>
                ))}
              </TableBody>
            </Table>
          </div>
          <div className="mt-3 flex items-center justify-between text-xs text-muted-foreground">
            <span>{requests.length} requests</span>
            <Pager {...pager} />
          </div>
        </>
      )}
    </>
  );
}

function Jobs({ request, title, onError }: { request: RunRequest; title: (job: string) => string; onError: (e: string) => void }) {
  const done = request.status === "finished" || request.status === "failed";
  const events = useRunEvents(request.id, request.status === "running", onError);
  return (
    <div className="space-y-1.5">
      <JobChips progress={jobProgress(request.jobs, events, done)} title={title} />
      {/* Requests from before the worker copied events have none. */}
      {done && events.length === 0 && (
        <p className="text-xs text-muted-foreground">No job results were recorded for this request.</p>
      )}
      {request.error && <p className="font-mono text-xs text-destructive">{request.error}</p>}
    </div>
  );
}

function Result({ request }: { request: RunRequest }) {
  const [Icon, className, label] =
    request.status === "queued"
      ? [Clock, "text-muted-foreground", "Queued"]
      : request.status === "running"
        ? [Loader2, "animate-spin text-primary", "Running"]
        : request.status === "failed"
          ? [CircleX, "text-destructive", "Failed"]
          : request.ok
            ? [CircleCheck, "text-emerald-600", "Finished"]
            : [CircleAlert, "text-amber-600", "Some jobs failed"];
  return (
    <span className="inline-flex items-center gap-1.5 text-sm">
      <Icon className={cn("size-4", className)} />
      {label}
    </span>
  );
}
