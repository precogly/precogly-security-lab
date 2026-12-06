// The heading of a job's page: its name, and a picker over its runs that opens
// on the latest. Each run in the picker shows its counts as a severity bar, so
// a change between runs is visible before opening one.

import { Check, ChevronDown } from "lucide-react";
import { Popover } from "radix-ui";
import { SEVERITIES, type Scan } from "../../shared/types.ts";
import { formatTime, shortSha } from "@/lib/format";
import { SEVERITY_BG } from "@/lib/severity";
import { cn } from "@/lib/utils";

const PRECOGLY_COMMIT = "https://github.com/precogly/precogly/commit/";

/** Each severity's share of a run's findings. */
function SeverityBar({ scan }: { scan: Scan }) {
  if (scan.findingCount === 0) return <div className="h-1 rounded-full bg-muted" />;
  return (
    <div className="flex h-1 overflow-hidden rounded-full bg-muted">
      {SEVERITIES.map((s) => (
        <div key={s} className={SEVERITY_BG[s]} style={{ width: `${(scan.bySeverity[s] / scan.findingCount) * 100}%` }} />
      ))}
    </div>
  );
}

function RunPicker({ runs, current, onRun }: { runs: Scan[]; current: Scan; onRun: (s: Scan) => void }) {
  const latest = runs[0]?.runId === current.runId;
  return (
    <Popover.Root>
      <Popover.Trigger className="inline-flex items-center gap-1.5 rounded-md border bg-card px-2.5 py-1 text-sm shadow-xs hover:border-ring/40">
        {latest && <span className="text-xs font-medium text-primary">Latest</span>}
        <span>{formatTime(current.started)}</span>
        <span className="font-mono text-xs text-muted-foreground">{shortSha(current.precoglySha)}</span>
        <ChevronDown className="size-3.5 text-muted-foreground" />
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          align="start"
          sideOffset={6}
          className="z-50 max-h-96 w-80 overflow-y-auto rounded-lg border bg-popover p-1 text-popover-foreground shadow-md"
        >
          {runs.map((s, i) => (
            <Popover.Close asChild key={s.runId}>
              <button
                type="button"
                onClick={() => onRun(s)}
                className={cn(
                  "block w-full rounded-md px-3 py-2 text-left hover:bg-accent",
                  s.runId === current.runId && "bg-accent",
                )}
              >
                <div className="flex items-center justify-between gap-2 text-sm">
                  <span className="flex items-center gap-1.5">
                    {s.runId === current.runId ? <Check className="size-3.5" /> : <span className="w-3.5" />}
                    {formatTime(s.started)}
                    {i === 0 && <span className="text-xs font-medium text-primary">Latest</span>}
                  </span>
                  <span className="font-mono text-xs tabular-nums text-muted-foreground">{s.findingCount}</span>
                </div>
                <div className="mt-0.5 pl-5 font-mono text-xs text-muted-foreground">Precogly {shortSha(s.precoglySha)}</div>
                <div className="mt-1.5 pl-5">
                  <SeverityBar scan={s} />
                </div>
              </button>
            </Popover.Close>
          ))}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

export function RunHeader({
  title,
  runs,
  current,
  onRun,
}: {
  title: string;
  runs: Scan[];
  current: Scan;
  onRun: (s: Scan) => void;
}) {
  return (
    <header className="mb-5">
      <h1 className="flex items-baseline gap-3 text-xl font-semibold">
        {title}
        <span className="font-mono text-sm font-normal text-muted-foreground">{current.job}</span>
      </h1>
      <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-muted-foreground">
        <RunPicker runs={runs} current={current} onRun={onRun} />
        <span>
          {current.tool} · Precogly{" "}
          <a
            href={PRECOGLY_COMMIT + current.precoglySha}
            target="_blank"
            rel="noopener noreferrer"
            className="font-mono text-primary hover:underline"
          >
            {shortSha(current.precoglySha)}
          </a>
        </span>
      </div>
    </header>
  );
}

/**
 * Says which earlier run each shown run's new and gone are measured against.
 * `previous` has one entry per tool: null for a tool's first run, and the
 * whole list `undefined` while the runs load.
 */
export function Comparison({ previous }: { previous: (string | null)[] | undefined }) {
  // With several tools, the section's note already says new and gone are per
  // tool.
  if (previous === undefined || previous.length > 1) return null;
  const compared = previous.filter((p): p is string => p !== null);
  return (
    <p className="mb-4 text-xs text-muted-foreground">
      {compared[0] ? (
        <>
          New and gone are against run <span className="font-mono">{compared[0]}</span>
        </>
      ) : (
        "First run of this tool: nothing to compare with"
      )}
    </p>
  );
}
