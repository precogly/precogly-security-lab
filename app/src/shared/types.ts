// The store's rows as the API returns them (terraform/findings-schema.sql).

// The finding table's CHECK constraint allows exactly these.
export const SEVERITIES = ["critical", "high", "medium", "low", "unknown"] as const;
export type Severity = (typeof SEVERITIES)[number];

/** One job of one run: a row of `scan`, with its finding count. */
export interface Scan {
  runId: string;
  job: string;
  precoglySha: string;
  tool: string;
  started: string;
  finished: string;
  findingCount: number;
}

/** One (vulnerability, package) in one job's report: a row of `finding`. */
export interface Finding {
  vulnerability: string;
  purl: string;
  package: string;
  version: string;
  severity: Severity;
  /** The source whose rating Trivy chose; null when no source rated it. */
  severitySource: string | null;
}
