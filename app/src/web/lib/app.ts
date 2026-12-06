// Filtering, sorting and exporting one run's app findings, in the browser, as
// lib/code.ts does for code findings.

import { SEVERITIES, type AppFinding, type RunAppFinding, type Severity } from "../../shared/types.ts";

export interface AppFilters {
  severities: ReadonlySet<Severity>;
  onlyNew: boolean;
  search: string;
}

export const NO_APP_FILTERS: AppFilters = { severities: new Set(), onlyNew: false, search: "" };

/**
 * "5 → 3 URLs" when the count changed since the previous run, else "3 URLs";
 * without the unit where a heading already names it.
 */
export function urlCount(f: AppFinding & { previousUrlCount?: number | null }, unit = true): string {
  const n = f.urls.length;
  const before = f.previousUrlCount;
  const count = before != null && before !== n ? `${before} → ${n}` : String(n);
  return unit ? `${count} ${n === 1 ? "URL" : "URLs"}` : count;
}

/** Everything but the severity filter, so the tiles can count each severity. */
export function filterAppExceptSeverity<F extends RunAppFinding>(findings: F[], filters: AppFilters): F[] {
  const needle = filters.search.trim().toLowerCase();
  return findings.filter(
    (f) =>
      (!filters.onlyNew || f.isNew === true) &&
      (needle === "" ||
        f.title.toLowerCase().includes(needle) ||
        f.rule.toLowerCase().includes(needle) ||
        f.urls.some((u) => u.toLowerCase().includes(needle))),
  );
}

export function applyAppFilters<F extends RunAppFinding>(findings: F[], filters: AppFilters): F[] {
  const rest = filterAppExceptSeverity(findings, filters);
  return filters.severities.size === 0 ? rest : rest.filter((f) => filters.severities.has(f.severity));
}

export type AppSortKey = "severity" | "title" | "urls" | "firstSeen";
export interface AppSort {
  key: AppSortKey;
  descending: boolean;
}

const RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i])) as Record<Severity, number>;

const COMPARE: Record<AppSortKey, (a: RunAppFinding, b: RunAppFinding) => number> = {
  severity: (a, b) => RANK[a.severity] - RANK[b.severity],
  title: (a, b) => a.title.localeCompare(b.title),
  // Most pages first.
  urls: (a, b) => b.urls.length - a.urls.length,
  // Newest first.
  firstSeen: (a, b) => b.firstSeen.localeCompare(a.firstSeen),
};

export function sortApp<F extends RunAppFinding>(findings: F[], sort: AppSort): F[] {
  const sign = sort.descending ? -1 : 1;
  // Ties fall back to severity, title, then the key, so the order is total.
  return [...findings].sort(
    (a, b) =>
      sign * COMPARE[sort.key](a, b) ||
      COMPARE.severity(a, b) ||
      COMPARE.title(a, b) ||
      a.key.localeCompare(b.key),
  );
}

const CSV_COLUMNS: [string, (f: RunAppFinding) => string | number | null][] = [
  ["severity", (f) => f.severity],
  ["alert", (f) => f.key],
  ["title", (f) => f.title],
  ["confidence", (f) => f.confidence],
  ["url_count", (f) => f.urls.length],
  ["previous_url_count", (f) => f.previousUrlCount],
  ["urls", (f) => f.urls.join(" ")],
  ["cwe", (f) => f.cwe.join(" ")],
  ["new", (f) => (f.isNew === null ? null : String(f.isNew))],
  ["first_seen", (f) => f.firstSeen],
];

/** RFC 4180 CSV: every field quoted, quotes doubled, CRLF between rows. */
export function appToCsv(findings: RunAppFinding[]): string {
  const field = (v: string | number | null) => `"${String(v ?? "").replaceAll('"', '""')}"`;
  const header = CSV_COLUMNS.map(([name]) => field(name)).join(",");
  const rows = findings.map((f) => CSV_COLUMNS.map(([, get]) => field(get(f))).join(","));
  return [header, ...rows].join("\r\n") + "\r\n";
}
