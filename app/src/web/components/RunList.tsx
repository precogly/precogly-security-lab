// Lists every stored run, one row per job's run, in the order the caller
// supplies.

import { Shield } from "lucide-react";
import { SEVERITIES, type Scan } from "../../shared/types.ts";
import { formatTime, shortSha } from "@/lib/format";
import { SEVERITY_BG } from "@/lib/severity";
import { cn } from "@/lib/utils";

export const scanKey = (s: Scan) => `${s.runId}/${s.job}`;

/** One bar per run, each severity's share of its findings. */
function SeverityBar({ scan }: { scan: Scan }) {
  if (scan.findingCount === 0) return <div className="h-1 rounded-full bg-sidebar-accent" />;
  return (
    <div className="flex h-1 overflow-hidden rounded-full bg-sidebar-accent">
      {SEVERITIES.map((s) => (
        <div
          key={s}
          className={SEVERITY_BG[s]}
          style={{ width: `${(scan.bySeverity[s] / scan.findingCount) * 100}%` }}
        />
      ))}
    </div>
  );
}

export function RunList({
  scans,
  current,
  onSelect,
  email,
}: {
  scans: Scan[] | null;
  current: Scan | null;
  onSelect: (s: Scan) => void;
  email: string | null;
}) {
  return (
    <aside className="flex h-screen w-72 shrink-0 flex-col bg-sidebar text-sidebar-foreground">
      <div className="flex items-center gap-2 border-b border-sidebar-border px-5 py-4">
        <Shield className="size-5 text-sidebar-primary" />
        <span className="font-semibold tracking-tight">Security lab</span>
      </div>
      <div className="px-5 pt-4 pb-2 text-[10px] font-medium uppercase tracking-wider text-sidebar-foreground/60">
        Runs
      </div>
      <nav className="flex-1 overflow-y-auto px-2 pb-4">
        {scans?.length === 0 && (
          <p className="px-3 py-2 text-sm text-sidebar-foreground/60">No runs in the store yet.</p>
        )}
        {scans?.map((s) => {
          const active = current !== null && scanKey(current) === scanKey(s);
          return (
            <button
              key={scanKey(s)}
              onClick={() => onSelect(s)}
              className={cn(
                "mb-1 block w-full rounded-md px-3 py-2.5 text-left transition-colors",
                active ? "bg-sidebar-accent text-sidebar-accent-foreground" : "hover:bg-sidebar-accent/60",
              )}
            >
              <div className="flex items-baseline justify-between gap-2">
                <span className="font-mono text-sm font-medium">{s.job}</span>
                <span className="font-mono text-xs tabular-nums text-sidebar-foreground/70">
                  {s.findingCount}
                </span>
              </div>
              <div className="mt-0.5 text-xs text-sidebar-foreground/60">
                {formatTime(s.started)} · <span className="font-mono">{shortSha(s.precoglySha)}</span>
              </div>
              <div className="mt-2">
                <SeverityBar scan={s} />
              </div>
            </button>
          );
        })}
      </nav>
      {email && (
        <div className="truncate border-t border-sidebar-border px-5 py-3 text-xs text-sidebar-foreground/60">
          {email}
        </div>
      )}
    </aside>
  );
}
