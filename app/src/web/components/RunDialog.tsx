// The Run button and its dialog: the jobs the scanner box can run, all checked,
// and Start, which queues a run of the checked ones.

import { useState } from "react";
import { Play } from "lucide-react";
import type { LabJob, RunRequest } from "../../shared/types.ts";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { getJson, postJson } from "@/lib/api";

const STORES: Record<string, string> = { package: "packages", code: "code" };

export function RunDialog({
  disabled,
  onQueued,
}: {
  /** While a request is queued or running, a second would be refused. */
  disabled: boolean;
  onQueued: (r: RunRequest) => void;
}) {
  const [open, setOpen] = useState(false);
  const [jobs, setJobs] = useState<LabJob[] | null>(null);
  const [checked, setChecked] = useState<ReadonlySet<string>>(new Set());
  const [error, setError] = useState<string | null>(null);
  const [sending, setSending] = useState(false);

  const onOpenChange = (next: boolean) => {
    setOpen(next);
    if (!next) return;
    setError(null);
    // Fetched on each open: the list changes when the worker restarts on a new lab.
    getJson<LabJob[]>("/api/jobs").then(
      (list) => {
        setJobs(list);
        setChecked(new Set(list.map((j) => j.name)));
      },
      (e) => setError(String(e)),
    );
  };

  const toggle = (name: string) =>
    setChecked((c) => {
      const next = new Set(c);
      if (!next.delete(name)) next.add(name);
      return next;
    });

  const start = async () => {
    setSending(true);
    setError(null);
    try {
      // In the dialog's order, which is the order the jobs run in.
      const names = (jobs ?? []).map((j) => j.name).filter((n) => checked.has(n));
      onQueued(await postJson<RunRequest>("/api/run-requests", { jobs: names }));
      setOpen(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSending(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogTrigger asChild>
        <Button size="sm" disabled={disabled} title={disabled ? "A run is already queued or running" : undefined}>
          <Play /> Run
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Start a run</DialogTitle>
          <DialogDescription>
            The scanner box runs the checked jobs against the commit Precogly runs now.
          </DialogDescription>
        </DialogHeader>
        {jobs === null && !error && <p className="text-sm text-muted-foreground">Loading jobs…</p>}
        {jobs?.length === 0 && (
          <p className="text-sm text-muted-foreground">
            The scanner box has published no jobs; is <span className="font-mono">lab-worker</span> running?
          </p>
        )}
        {jobs && jobs.length > 0 && (
          <ul className="flex flex-col gap-1">
            {jobs.map((j) => (
              <li key={j.name}>
                <label className="flex cursor-pointer items-center gap-2.5 rounded-md px-2 py-1.5 hover:bg-accent">
                  <input type="checkbox" checked={checked.has(j.name)} onChange={() => toggle(j.name)} />
                  <span className="font-mono text-sm">{j.name}</span>
                  <span className="ml-auto text-xs text-muted-foreground">
                    {j.stores ? STORES[j.stores] : "report only"}
                  </span>
                </label>
              </li>
            ))}
          </ul>
        )}
        {error && <p className="text-sm text-destructive">{error}</p>}
        <DialogFooter>
          <Button onClick={start} disabled={sending || checked.size === 0}>
            Start {checked.size > 0 && `${checked.size} job${checked.size === 1 ? "" : "s"}`}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
