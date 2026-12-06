// The ten labels carrying the most findings, as horizontal bars: where one fix
// removes the most. A bar may be split in two parts, such as findings with a
// fix and those without.

import { cn } from "@/lib/utils";

const COLORS = ["var(--part-strong)", "var(--part-weak)"];
const TOP = 10;

export interface TopRow {
  label: string;
  /** Shown after the label, dimmed: a CWE's or OWASP category's name. */
  name?: string | null;
  /** The label links here, as a CWE id links to MITRE's page. */
  href?: string | null;
  /** One count per series, in the order `series` names them. */
  parts: number[];
}

export function TopTen({
  title,
  series,
  rows,
  mono = false,
  action,
}: {
  title: string;
  /** One name per part; a single series draws no legend, since the title names it. */
  series: string[];
  rows: TopRow[];
  mono?: boolean;
  /** A control at the caption's end, such as a switch between rankings. */
  action?: React.ReactNode;
}) {
  const total = (r: TopRow) => r.parts.reduce((n, x) => n + x, 0);
  const top = [...rows]
    .sort((a, b) => total(b) - total(a) || a.label.localeCompare(b.label))
    .slice(0, TOP);
  const max = Math.max(1, ...top.map(total));

  return (
    <figure className="rounded-lg border bg-card p-4">
      <figcaption className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <span className="text-sm font-medium">{title}</span>
        {series.length > 1 && (
          <span className="ml-auto flex gap-3 text-xs text-muted-foreground">
            {series.map((name, i) => (
              <span key={name} className="flex items-center gap-1.5">
                <span className="size-2.5 rounded-sm" style={{ background: COLORS[i] }} />
                {name}
              </span>
            ))}
          </span>
        )}
        {action}
      </figcaption>
      {top.length === 0 ? (
        <p className="mt-3 text-xs text-muted-foreground">Nothing to rank.</p>
      ) : (
        <ol className="mt-3 flex flex-col gap-1.5">
          {top.map((r) => (
            <li
              key={r.label}
              className="grid grid-cols-[minmax(0,24rem)_1fr] items-center gap-3"
              title={`${r.label}: ${series.map((s, i) => `${r.parts[i]} ${s.toLowerCase()}`).join(", ")}`}
            >
              <RowLabel row={r} mono={mono} />
              <span className="flex items-center gap-2">
                <span className="flex h-3.5" style={{ width: `${(total(r) / max) * 100}%`, gap: 2 }}>
                  {r.parts.map((n, i) =>
                    n > 0 ? (
                      <span
                        key={series[i]}
                        className="h-full first:rounded-l-none last:rounded-r"
                        style={{ flex: `${n} 1 0`, background: COLORS[i] }}
                      />
                    ) : null,
                  )}
                </span>
                <span className="font-mono text-[11px] text-muted-foreground tabular-nums">{total(r)}</span>
              </span>
            </li>
          ))}
        </ol>
      )}
    </figure>
  );
}

function RowLabel({ row, mono }: { row: TopRow; mono: boolean }) {
  const text = (
    <>
      <span className={cn(mono && "font-mono")}>{row.label}</span>
      {row.name && <span className="ml-1.5 text-muted-foreground">{row.name}</span>}
    </>
  );
  if (!row.href) return <span className="truncate text-xs">{text}</span>;
  return (
    <a
      href={row.href}
      target="_blank"
      rel="noopener noreferrer"
      title={row.name ? `${row.label}: ${row.name}` : row.label}
      className="truncate text-xs hover:underline [&>span:first-child]:text-primary"
    >
      {text}
    </a>
  );
}
