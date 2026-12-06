// One tool's runs as two column charts: findings by severity, and what changed
// against the run before. A column is a run rather than a date, because runs
// are irregular and a date axis would draw the gaps between them as if
// something had been measured there.

import { useEffect, useState } from "react";
import { SEVERITIES, type RunChange, type Scan } from "../../../shared/types.ts";
import { ColumnChart, type Column } from "@/components/charts/ColumnChart";
import { getJson } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { capitalize } from "@/lib/severity";

const DAY = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
const sev = (s: string) => `var(--sev-${s})`;
const NEW = "var(--change-new)";
const GONE = "var(--change-gone)";

export function RunCharts({
  job,
  runs,
  current,
  onRun,
  onError,
}: {
  job: string;
  /** The tool's runs, newest first, as the API lists them. */
  runs: Scan[];
  current: string;
  onRun: (runId: string) => void;
  onError: (e: string) => void;
}) {
  const [changes, setChanges] = useState<RunChange[] | null>(null);

  // Fetched again when a run is added, which is when the list grows.
  useEffect(() => {
    let stale = false;
    getJson<RunChange[]>(`/api/jobs/${encodeURIComponent(job)}/changes`).then(
      (c) => stale || setChanges(c),
      (e) => stale || onError(String(e)),
    );
    return () => {
      stale = true;
    };
  }, [job, runs.length, onError]);

  const oldestFirst = [...runs].reverse();
  // Only ZAP reports `info`; a tool that never has leaves it out of the legend.
  const levels = SEVERITIES.filter((v) => v !== "info" || runs.some((s) => s.bySeverity.info > 0));
  const bySeverity: Column[] = oldestFirst.map((s) => ({
    id: s.runId,
    label: DAY.format(new Date(s.started)),
    heading: formatTime(s.started),
    up: levels.map((v) => ({ name: capitalize(v), value: s.bySeverity[v], color: sev(v) })),
  }));
  const change = new Map((changes ?? []).map((c) => [c.runId, c]));
  const byChange: Column[] = oldestFirst.map((s) => {
    const c = change.get(s.runId);
    const compared = c && c.new !== null && c.gone !== null;
    return {
      id: s.runId,
      label: DAY.format(new Date(s.started)),
      heading: formatTime(s.started),
      up: compared ? [{ name: "New", value: c.new!, color: NEW }] : [],
      down: compared ? [{ name: "Gone", value: c.gone!, color: GONE }] : [],
      empty: compared ? undefined : "First run: nothing to compare with",
    };
  });

  return (
    <div className="grid gap-4 md:grid-cols-2">
      <ColumnChart
        title="Findings per run"
        legend={levels.map((v) => ({ name: capitalize(v), color: sev(v) }))}
        columns={bySeverity}
        selected={current}
        onSelect={onRun}
      />
      <ColumnChart
        title="New and gone per run"
        legend={[
          { name: "New", color: NEW },
          { name: "Gone", color: GONE },
        ]}
        columns={changes ? byChange : []}
        selected={current}
        onSelect={onRun}
      />
    </div>
  );
}
