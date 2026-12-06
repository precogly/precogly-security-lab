// Filtering, sorting and exporting one run's code findings, in the browser, as
// lib/findings.ts does for package findings.

import { SEVERITIES, type CodeFinding, type RunCodeFinding, type Severity } from "../../shared/types.ts";

export interface CodeFilters {
  severities: ReadonlySet<Severity>;
  onlyNew: boolean;
  search: string;
}

export const NO_CODE_FILTERS: CodeFilters = { severities: new Set(), onlyNew: false, search: "" };

/** "python.flask.security.open-redirect" to "open-redirect"; Trivy's IDs stay. */
export function shortRule(rule: string): string {
  return rule.split(".").at(-1) ?? rule;
}

/** `backend/views.py:40`, or the path alone for a finding about a whole file. */
export function location(f: CodeFinding): string {
  if (f.startLine === null) return f.path;
  const end = f.endLine !== null && f.endLine !== f.startLine ? `-${f.endLine}` : "";
  return `${f.path}:${f.startLine}${end}`;
}

/** Everything but the severity filter, so the tiles can count each severity. */
export function filterCodeExceptSeverity<F extends RunCodeFinding>(findings: F[], filters: CodeFilters): F[] {
  const needle = filters.search.trim().toLowerCase();
  return findings.filter(
    (f) =>
      (!filters.onlyNew || f.isNew === true) &&
      (needle === "" ||
        f.rule.toLowerCase().includes(needle) ||
        f.path.toLowerCase().includes(needle) ||
        f.message.toLowerCase().includes(needle) ||
        (f.title?.toLowerCase().includes(needle) ?? false)),
  );
}

export function applyCodeFilters<F extends RunCodeFinding>(findings: F[], filters: CodeFilters): F[] {
  const rest = filterCodeExceptSeverity(findings, filters);
  return filters.severities.size === 0 ? rest : rest.filter((f) => filters.severities.has(f.severity));
}

export type CodeSortKey = "severity" | "rule" | "location" | "firstSeen";
export interface CodeSort {
  key: CodeSortKey;
  descending: boolean;
}

const RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i])) as Record<Severity, number>;

const byLocation = (a: CodeFinding, b: CodeFinding) =>
  a.path.localeCompare(b.path) || (a.startLine ?? 0) - (b.startLine ?? 0);

const COMPARE: Record<CodeSortKey, (a: RunCodeFinding, b: RunCodeFinding) => number> = {
  severity: (a, b) => RANK[a.severity] - RANK[b.severity],
  rule: (a, b) => shortRule(a.rule).localeCompare(shortRule(b.rule)),
  location: byLocation,
  // Newest first.
  firstSeen: (a, b) => b.firstSeen.localeCompare(a.firstSeen),
};

export function sortCode<F extends RunCodeFinding>(findings: F[], sort: CodeSort): F[] {
  const sign = sort.descending ? -1 : 1;
  // Ties fall back to severity, location, then the key, so the order is total.
  return [...findings].sort(
    (a, b) =>
      sign * COMPARE[sort.key](a, b) ||
      COMPARE.severity(a, b) ||
      byLocation(a, b) ||
      a.key.localeCompare(b.key),
  );
}

const CSV_COLUMNS: [string, (f: RunCodeFinding) => string | number | null][] = [
  ["severity", (f) => f.severity],
  ["rule", (f) => f.rule],
  ["path", (f) => f.path],
  ["start_line", (f) => f.startLine],
  ["end_line", (f) => f.endLine],
  ["message", (f) => f.message],
  ["cwe", (f) => f.cwe.join(" ")],
  ["owasp", (f) => f.owasp.join(" ")],
  ["new", (f) => (f.isNew === null ? null : String(f.isNew))],
  ["first_seen", (f) => f.firstSeen],
];

/** RFC 4180 CSV: every field quoted, quotes doubled, CRLF between rows. */
export function codeToCsv(findings: RunCodeFinding[]): string {
  const field = (v: string | number | null) => `"${String(v ?? "").replaceAll('"', '""')}"`;
  const header = CSV_COLUMNS.map(([name]) => field(name)).join(",");
  const rows = findings.map((f) => CSV_COLUMNS.map(([, get]) => field(get(f))).join(","));
  return [header, ...rows].join("\r\n") + "\r\n";
}
