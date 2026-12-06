// The latest run request, under the top bar: queued, running, or how it ended.

import { CircleAlert, CircleCheck, Loader2, X } from "lucide-react";
import type { RunRequest } from "../../shared/types.ts";
import { formatTime } from "@/lib/format";

export function RequestStatus({
  request,
  title,
  onOpenRun,
  onDismiss,
}: {
  request: RunRequest;
  /** A job's label, by name. */
  title: (job: string) => string;
  onOpenRun: (runId: string) => void;
  onDismiss: () => void;
}) {
  const jobs = request.jobs.map(title).join(", ");
  const done = request.status === "finished" || request.status === "failed";
  return (
    <div className="border-b bg-muted/50 px-8 py-2 text-sm">
      <div className="mx-auto flex max-w-[120rem] items-center gap-2">
        {request.status === "queued" && (
          <>
            <Loader2 className="size-4 animate-spin text-muted-foreground" />
            <span>
              Queued by {request.requestedBy} at {formatTime(request.requestedAt)}: {jobs}
            </span>
          </>
        )}
        {request.status === "running" && (
          <>
            <Loader2 className="size-4 animate-spin text-primary" />
            <span>
              Running {jobs}
              {request.startedAt && ` since ${formatTime(request.startedAt)}`}, asked by {request.requestedBy}
            </span>
          </>
        )}
        {request.status === "finished" && (
          <>
            {request.ok ? (
              <CircleCheck className="size-4 text-emerald-600" />
            ) : (
              <CircleAlert className="size-4 text-amber-600" />
            )}
            <span>
              Run {request.ok ? "finished" : "finished with failed jobs"}
              {request.error && `: ${request.error}`}
            </span>
            {request.runId && (
              <button type="button" className="font-mono text-primary hover:underline" onClick={() => onOpenRun(request.runId!)}>
                {request.runId}
              </button>
            )}
          </>
        )}
        {request.status === "failed" && (
          <>
            <CircleAlert className="size-4 text-destructive" />
            <span>Run failed: {request.error}</span>
          </>
        )}
        {done && (
          <button type="button" className="ml-auto text-muted-foreground hover:text-foreground" onClick={onDismiss} aria-label="Dismiss">
            <X className="size-4" />
          </button>
        )}
      </div>
    </div>
  );
}
