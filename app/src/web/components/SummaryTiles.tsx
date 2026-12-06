// The counts above the table. A severity tile filters to that severity; the
// fix, new and gone tiles switch their own filter or view. Code findings have no
// fix version, so a code run passes no `fix` and gets no fix tile. Only ZAP
// reports `info`, so only an app run passes `info` and gets its tile.

import type { CSSProperties, ReactNode } from "react";
import { Check } from "lucide-react";
import { SEVERITIES, type Severity } from "../../shared/types.ts";
import { capitalize } from "@/lib/severity";
import { cn } from "@/lib/utils";

function Tile({
  label,
  count,
  active,
  onClick,
  color,
  dimmed = false,
  hint,
}: {
  label: string;
  count: number | string;
  active: boolean;
  onClick?: () => void;
  /** A CSS colour for the stripe and, when chosen, the border, tint and ring. */
  color?: string;
  /** Another tile of the same kind is chosen, so this one recedes. */
  dimmed?: boolean;
  hint?: ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={!onClick}
      aria-pressed={active}
      // The colour rides a variable so one set of classes serves every tile.
      style={{ "--tile": color ?? "var(--ring)" } as CSSProperties}
      className={cn(
        "relative overflow-hidden rounded-lg border bg-card px-3.5 py-3 text-left shadow-xs transition",
        onClick && "hover:border-ring/40",
        active && "border-(--tile) bg-(--tile)/10 ring-2 ring-(--tile)/30 hover:border-(--tile)",
        dimmed && "opacity-55 hover:opacity-100",
      )}
    >
      {color && <span className="absolute inset-y-0 left-0 w-1 bg-(--tile)" />}
      {active && (
        <span className="absolute top-2 right-2 flex size-4 items-center justify-center rounded-full bg-(--tile) text-white">
          <Check className="size-3" strokeWidth={3} />
        </span>
      )}
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="mt-1 font-mono text-2xl font-semibold tabular-nums">{count}</div>
      {hint && <div className="mt-0.5 text-[11px] text-muted-foreground">{hint}</div>}
    </button>
  );
}

export function SummaryTiles({
  bySeverity,
  severities,
  onSeverity,
  fix,
  info = false,
  newCount,
  newOnly,
  onNew,
  goneCount,
  showGone,
  onGone,
}: {
  bySeverity: Record<Severity, number>;
  severities: ReadonlySet<Severity>;
  onSeverity: (s: Severity) => void;
  fix?: { count: number; only: boolean; onToggle: () => void };
  info?: boolean;
  /** Null when the run has no earlier run to compare with. */
  newCount: number | null;
  newOnly: boolean;
  onNew: () => void;
  goneCount: number | null;
  showGone: boolean;
  onGone: () => void;
}) {
  return (
    <div className={cn("grid grid-cols-4 gap-2.5", fix || info ? "lg:grid-cols-8" : "lg:grid-cols-7", "2xl:grid-cols-4")}>
      {SEVERITIES.filter((s) => info || s !== "info").map((s) => (
        <Tile
          key={s}
          label={capitalize(s)}
          count={bySeverity[s]}
          color={`var(--sev-${s})`}
          active={severities.has(s)}
          dimmed={severities.size > 0 && !severities.has(s)}
          onClick={() => onSeverity(s)}
        />
      ))}
      {fix && (
        <Tile label="Fix available" count={fix.count} color="var(--color-emerald-500)" active={fix.only} onClick={fix.onToggle} />
      )}
      <Tile
        label="New since last run"
        count={newCount ?? "–"}
        active={newOnly}
        onClick={newCount === null ? undefined : onNew}
        hint={newCount === null ? "first run of this job" : undefined}
      />
      <Tile
        label="Gone since last run"
        count={goneCount ?? "–"}
        active={showGone}
        onClick={goneCount === null ? undefined : onGone}
      />
    </div>
  );
}
