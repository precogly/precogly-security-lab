// Filtering, sorting and exporting one run's findings, in the browser. A run
// is under a thousand rows, so the API sends them all and the page does this.

import { SEVERITIES, isBaseImage, type Finding, type RunFinding, type Severity } from "../../shared/types.ts";

/** Where a package comes from: the image's OS, or the application. */
export type Scope = "all" | "app" | "base";

/** Whether a fix exists, from Trivy's status. */
export type Fix = "all" | "available" | "none";

export interface Filters {
  scope: Scope;
  fix: Fix;
  severities: ReadonlySet<Severity>;
  onlyNew: boolean;
  search: string;
}

export const NO_FILTERS: Filters = {
  scope: "all",
  fix: "all",
  severities: new Set(),
  onlyNew: false,
  search: "",
};

/**
 * A fix exists when Trivy says `fixed` or names a fixed version. Rows stored
 * before the store kept a status count as no fix: nothing says there is one.
 */
export function hasFix(f: Finding): boolean {
  return f.status === "fixed" || f.fixedVersion !== null;
}

export function inScope(f: RunFinding, scope: Scope): boolean {
  if (scope === "all") return true;
  return (scope === "base") === isBaseImage(f.purl);
}

/** Everything but the severity filter, so the tiles can count each severity. */
export function filterExceptSeverity(findings: RunFinding[], filters: Filters): RunFinding[] {
  const needle = filters.search.trim().toLowerCase();
  return findings.filter(
    (f) =>
      inScope(f, filters.scope) &&
      (filters.fix === "all" || (filters.fix === "available") === hasFix(f)) &&
      (!filters.onlyNew || f.isNew === true) &&
      (needle === "" ||
        f.package.toLowerCase().includes(needle) ||
        f.vulnerability.toLowerCase().includes(needle) ||
        (f.title?.toLowerCase().includes(needle) ?? false)),
  );
}

export function applyFilters(findings: RunFinding[], filters: Filters): RunFinding[] {
  const rest = filterExceptSeverity(findings, filters);
  return filters.severities.size === 0 ? rest : rest.filter((f) => filters.severities.has(f.severity));
}

export function countBySeverity(findings: RunFinding[]): Record<Severity, number> {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

export type SortKey = "severity" | "package" | "cvss" | "firstSeen" | "vulnerability";
export interface Sort {
  key: SortKey;
  descending: boolean;
}

const RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i])) as Record<Severity, number>;

// Each key's natural order; `descending` reverses it.
const COMPARE: Record<SortKey, (a: RunFinding, b: RunFinding) => number> = {
  severity: (a, b) => RANK[a.severity] - RANK[b.severity],
  package: (a, b) => a.package.localeCompare(b.package),
  vulnerability: (a, b) => a.vulnerability.localeCompare(b.vulnerability),
  // Highest score first.
  cvss: (a, b) => (b.cvssScore ?? 0) - (a.cvssScore ?? 0),
  // Newest first.
  firstSeen: (a, b) => b.firstSeen.localeCompare(a.firstSeen),
};

// A row with no value for the key sorts last in both directions: reversing
// the order should not bring every unscored finding to the top.
const MISSING: Partial<Record<SortKey, (f: RunFinding) => boolean>> = {
  cvss: (f) => f.cvssScore === null,
};

export function sortFindings(findings: RunFinding[], sort: Sort): RunFinding[] {
  const primary = COMPARE[sort.key];
  const missing = MISSING[sort.key] ?? (() => false);
  const sign = sort.descending ? -1 : 1;
  // Ties fall back to severity, then package, then vulnerability, so the
  // order is total and a re-render never shuffles equal rows.
  return [...findings].sort(
    (a, b) =>
      Number(missing(a)) - Number(missing(b)) ||
      sign * primary(a, b) ||
      COMPARE.severity(a, b) ||
      COMPARE.package(a, b) ||
      COMPARE.vulnerability(a, b),
  );
}

const CSV_COLUMNS: [string, (f: RunFinding) => string | number | null][] = [
  ["severity", (f) => f.severity],
  ["vulnerability", (f) => f.vulnerability],
  ["package", (f) => f.package],
  ["installed", (f) => f.version],
  ["fixed_version", (f) => f.fixedVersion],
  ["status", (f) => f.status],
  ["cvss", (f) => f.cvssScore],
  ["cvss_source", (f) => f.cvssSource],
  ["new", (f) => (f.isNew === null ? null : String(f.isNew))],
  ["first_seen", (f) => f.firstSeen],
  ["title", (f) => f.title],
  ["purl", (f) => f.purl],
];

/** RFC 4180 CSV: every field quoted, quotes doubled, CRLF between rows. */
export function toCsv(findings: RunFinding[]): string {
  const field = (v: string | number | null) => `"${String(v ?? "").replaceAll('"', '""')}"`;
  const header = CSV_COLUMNS.map(([name]) => field(name)).join(",");
  const rows = findings.map((f) => CSV_COLUMNS.map(([, get]) => field(get(f))).join(","));
  return [header, ...rows].join("\r\n") + "\r\n";
}
