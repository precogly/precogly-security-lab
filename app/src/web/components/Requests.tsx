// Every run asked for from the app, newest first: who asked, which jobs, how
// long it took and how it ended. A row opens the request in the run drawer.

import { useEffect, useState } from "react";
import type { RunRequest } from "../../shared/types.ts";
import { Pager, usePage } from "@/components/Pager";
import { requestLook } from "@/components/RunDrawer";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { getJson } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { duration, formatDuration } from "@/lib/progress";
import { cn } from "@/lib/utils";

export function Requests({
  latest,
  title,
  onOpen,
  onOpenRun,
  onError,
}: {
  /** The latest request, as the banner polls it: a change to it reloads the list. */
  latest: RunRequest | null;
  title: (job: string) => string;
  onOpen: (request: RunRequest) => void;
  onOpenRun: (runId: string) => void;
  onError: (e: string) => void;
}) {
  const [requests, setRequests] = useState<RunRequest[] | null>(null);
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
                  <TableRow
                    key={r.id}
                    className="cursor-pointer"
                    tabIndex={0}
                    onClick={() => onOpen(r)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        onOpen(r);
                      }
                    }}
                  >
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

function Result({ request }: { request: RunRequest }) {
  const { icon: Icon, className, label } = requestLook(request);
  return (
    <span className="inline-flex items-center gap-1.5 text-sm">
      <Icon className={cn("size-4", className)} />
      {label}
    </span>
  );
}
