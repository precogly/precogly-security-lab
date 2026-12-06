// A column per run, stacked upward from a zero line and, for a diverging chart,
// downward from it too. Plain HTML: a dozen columns need no chart library.

import { useState } from "react";
import { cn } from "@/lib/utils";

export interface Segment {
  name: string;
  value: number;
  /** A CSS colour, normally one of the --sev-* or --change-* variables. */
  color: string;
}

export interface Column {
  id: string;
  /** Under the column: the run's date. */
  label: string;
  /** The tooltip's heading: the run's full time. */
  heading: string;
  up: Segment[];
  down?: Segment[];
  /** Shown instead of a column, as for a first run with nothing to compare. */
  empty?: string;
}

// Arbitrary, chosen to fit above the tiles without pushing the table off a
// laptop screen.
const PLOT_PX = 120;
const COLUMN_PX = 20;
const GAP_PX = 2;

const sum = (s: Segment[] | undefined) => (s ?? []).reduce((n, x) => n + x.value, 0);

function Stack({ segments, scale, upward }: { segments: Segment[]; scale: number; upward: boolean }) {
  // Drawn from the zero line out, so the outermost segment carries the
  // rounded data end and the one at the line stays square.
  const drawn = segments.filter((s) => s.value > 0);
  return (
    <div className={cn("flex items-center", upward ? "flex-col-reverse" : "flex-col")} style={{ gap: GAP_PX }}>
      {drawn.map((s, i) => (
        <div
          key={s.name}
          style={{
            width: COLUMN_PX,
            height: Math.max(1, s.value * scale - GAP_PX),
            background: s.color,
            borderRadius:
              i === drawn.length - 1 ? (upward ? "4px 4px 0 0" : "0 0 4px 4px") : undefined,
          }}
        />
      ))}
    </div>
  );
}

export function ColumnChart({
  title,
  legend,
  columns,
  selected,
  onSelect,
}: {
  title: string;
  legend: { name: string; color: string }[];
  /** Oldest first, left to right. */
  columns: Column[];
  selected?: string;
  onSelect?: (id: string) => void;
}) {
  const [hover, setHover] = useState<string | null>(null);
  const maxUp = Math.max(1, ...columns.map((c) => sum(c.up)));
  const maxDown = Math.max(0, ...columns.map((c) => sum(c.down)));
  // Up and down share one scale, so a column of 4 new and one of 4 gone are
  // the same height.
  const scale = PLOT_PX / (maxUp + maxDown);
  const upPx = maxUp * scale;
  const shown = columns.find((c) => c.id === hover);

  return (
    <figure className="rounded-lg border bg-card p-4">
      <figcaption className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <span className="text-sm font-medium">{title}</span>
        <span className="ml-auto flex flex-wrap gap-x-3 gap-y-1 text-xs text-muted-foreground">
          {legend.map((l) => (
            <span key={l.name} className="flex items-center gap-1.5">
              <span className="size-2.5 rounded-sm" style={{ background: l.color }} />
              {l.name}
            </span>
          ))}
        </span>
      </figcaption>

      <div className="relative mt-4 flex">
        {/* The y axis: the largest value at the top and zero at the line. */}
        <div
          className="relative w-8 shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums"
          style={{ height: PLOT_PX }}
        >
          <span className="absolute right-2 -translate-y-1/2" style={{ top: 0 }}>
            {maxUp}
          </span>
          <span className="absolute right-2 -translate-y-1/2" style={{ top: upPx }}>
            0
          </span>
          {maxDown > 0 && (
            <span className="absolute right-2 -translate-y-1/2" style={{ top: PLOT_PX }}>
              −{maxDown}
            </span>
          )}
        </div>
        <div className="relative flex-1 overflow-x-auto">
          <div className="pointer-events-none absolute inset-x-0 top-0 border-t border-border/60" />
          <div className="pointer-events-none absolute inset-x-0 border-t border-border" style={{ top: upPx }} />
          {maxDown > 0 && (
            <div className="pointer-events-none absolute inset-x-0 border-t border-border/60" style={{ top: PLOT_PX }} />
          )}
          <div className="relative flex gap-1">
            {columns.map((c) => (
              <button
                key={c.id}
                type="button"
                onClick={() => onSelect?.(c.id)}
                onMouseEnter={() => setHover(c.id)}
                onMouseLeave={() => setHover(null)}
                onFocus={() => setHover(c.id)}
                onBlur={() => setHover(null)}
                aria-label={`${c.heading}: ${c.empty ?? [...c.up, ...(c.down ?? [])].map((s) => `${s.value} ${s.name}`).join(", ")}`}
                aria-pressed={selected === c.id}
                className={cn(
                  "flex w-14 shrink-0 flex-col items-center rounded-md outline-none hover:bg-accent/60 focus-visible:ring-2 focus-visible:ring-ring",
                  selected === c.id && "bg-accent",
                )}
              >
                <div className="flex flex-col items-center" style={{ height: upPx, justifyContent: "flex-end" }}>
                  {selected === c.id && !c.empty && (
                    <span className="mb-0.5 font-mono text-[10px] text-foreground tabular-nums">{sum(c.up)}</span>
                  )}
                  <Stack segments={c.up} scale={scale} upward />
                </div>
                <div className="flex flex-col items-center" style={{ height: PLOT_PX - upPx }}>
                  {c.down && <Stack segments={c.down} scale={scale} upward={false} />}
                </div>
                <span className="mt-1.5 mb-1 text-[10px] whitespace-nowrap text-muted-foreground">{c.label}</span>
              </button>
            ))}
          </div>
        </div>
        {shown && (
          <div className="pointer-events-none absolute top-0 right-0 z-10 min-w-44 rounded-md border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md">
            <div className="mb-1 font-medium">{shown.heading}</div>
            {shown.empty ? (
              <div className="text-muted-foreground">{shown.empty}</div>
            ) : (
              [...shown.up, ...(shown.down ?? [])].map((s) => (
                <div key={s.name} className="flex items-center gap-2">
                  <span className="size-2 rounded-sm" style={{ background: s.color }} />
                  <span>{s.name}</span>
                  <span className="ml-auto pl-3 font-mono tabular-nums">{s.value}</span>
                </div>
              ))
            )}
          </div>
        )}
      </div>
    </figure>
  );
}
