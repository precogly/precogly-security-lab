// The Run button and its dialog: the jobs the scanner box can run, grouped as
// the tabs are and all checked, and Start, which queues a run of the checked
// ones.

import { useState } from "react";
import { Play } from "lucide-react";
import { SECTIONS, jobLabel, type LabJob, type RunRequest, type Scan } from "../../shared/types.ts";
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
import { formatTime } from "@/lib/format";

/** "4 min", "45 s": how long a job's last run took. */
function duration(scan: Scan): string {
  const seconds = Math.round((Date.parse(scan.finished) - Date.parse(scan.started)) / 1000);
  return seconds < 90 ? `${seconds} s` : `${Math.round(seconds / 60)} min`;
}

export function RunDialog({
  disabled,
  scans,
  onQueued,
}: {
  /** While a request is queued or running, a second would be refused. */
  disabled: boolean;
  /** Newest first; each job's first is its last run. */
  scans: Scan[];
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

  // The jobs in the dialog's order, which is the order they run in.
  const ordered = SECTIONS.flatMap(([id, label]) =>
    (jobs ?? [])
      .filter((j) => j.section === id)
      .sort((a, b) => a.title.localeCompare(b.title))
      .map((j) => ({ ...j, label })),
  );
  const lastRun = (name: string) => scans.find((s) => s.job === name);

  const start = async () => {
    setSending(true);
    setError(null);
    try {
      const names = ordered.map((j) => j.name).filter((n) => checked.has(n));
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
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Start a run</DialogTitle>
          <DialogDescription>
            The scanner box runs the checked jobs, one after another, against the commit Precogly is
            running when the run starts.
          </DialogDescription>
        </DialogHeader>
        {jobs === null && !error && <p className="text-sm text-muted-foreground">Loading jobs…</p>}
        {jobs?.length === 0 && (
          <p className="text-sm text-muted-foreground">
            The scanner box has published no jobs; is <span className="font-mono">lab-worker</span> running?
          </p>
        )}
        {ordered.length > 0 && (
          <div className="flex flex-col gap-3">
            <div className="flex gap-3 text-xs">
              <button
                type="button"
                className="text-primary hover:underline"
                onClick={() => setChecked(new Set(ordered.map((j) => j.name)))}
              >
                Select all
              </button>
              <button type="button" className="text-primary hover:underline" onClick={() => setChecked(new Set())}>
                Select none
              </button>
            </div>
            {SECTIONS.map(([id, label]) => {
              const section = ordered.filter((j) => j.section === id);
              if (section.length === 0) return null;
              return (
                <fieldset key={id}>
                  <legend className="mb-1 text-[11px] font-medium tracking-wider text-muted-foreground uppercase">
                    {label}
                  </legend>
                  {section.map((j) => {
                    const last = lastRun(j.name);
                    return (
                      <label
                        key={j.name}
                        className="flex cursor-pointer items-center gap-2.5 rounded-md px-2 py-1.5 hover:bg-accent"
                      >
                        <input type="checkbox" checked={checked.has(j.name)} onChange={() => toggle(j.name)} />
                        <span className="text-sm">{jobLabel(j)}</span>
                        <span className="font-mono text-xs text-muted-foreground">{j.name}</span>
                        <span className="ml-auto text-right text-xs text-muted-foreground">
                          {last ? `${formatTime(last.started)} · ${duration(last)}` : "never stored a run"}
                        </span>
                      </label>
                    );
                  })}
                </fieldset>
              );
            })}
          </div>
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
