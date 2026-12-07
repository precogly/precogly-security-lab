// The store's rows as the API returns them (terraform/findings-schema.sql).

// The finding tables' CHECK constraints allow exactly these, worst first. `info`
// is ZAP's informational level; only app findings have it.
export const SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"] as const;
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
  bySeverity: Record<Severity, number>;
  /**
   * Which table the job stores into: `finding` for packages, `code_finding` for
   * rules matched in the repository, `app_finding` for alerts raised against
   * the running app.
   */
  kind: Kind;
}

/** trivy-db's statuses; null for rows stored before the store kept them. */
export type Status =
  | "unknown"
  | "not_affected"
  | "affected"
  | "fixed"
  | "under_investigation"
  | "will_not_fix"
  | "fix_deferred"
  | "end_of_life";

/** One (vulnerability, package) in one job's report: a row of `finding`. */
export interface Finding {
  vulnerability: string;
  purl: string;
  package: string;
  version: string;
  severity: Severity;
  /** The source whose rating Trivy chose; null when no source rated it. */
  severitySource: string | null;
  // The rest are null (arrays empty) in rows stored before 2026-12-06.
  status: Status | null;
  fixedVersion: string | null;
  title: string | null;
  description: string | null;
  cvssScore: number | null;
  cvssVector: string | null;
  cvssSource: string | null;
  cwe: string[];
  published: string | null;
  primaryUrl: string | null;
  refs: string[];
  /** Null in rows stored before the store kept it; see originOf. */
  origin: Origin | null;
}

/** A finding in a run, against the job's previous run. */
export interface RunFinding extends Finding {
  /** Not in the previous run; null when there is no previous run. */
  isNew: boolean | null;
  /** Start of the job's earliest run holding this finding, matched by vulnerability and versionless purl. */
  firstSeen: string;
}

/** One job's run, and what changed since the run before it. */
export interface RunFindings {
  previousRunId: string | null;
  findings: RunFinding[];
  /** In the previous run and not in this one. */
  gone: Finding[];
}

/** One rule matched at a place in Precogly's repository: a row of `code_finding`. */
export interface CodeFinding {
  /** The finding's identity across runs. */
  key: string;
  rule: string;
  path: string;
  /** Null for a finding about a whole file. */
  startLine: number | null;
  endLine: number | null;
  severity: Severity;
  message: string;
  title: string | null;
  code: string | null;
  cwe: string[];
  owasp: string[];
  refs: string[];
}

export interface RunCodeFinding extends CodeFinding {
  /** Not in the previous run; null when there is no previous run. */
  isNew: boolean | null;
  firstSeen: string;
}

export interface RunCodeFindings {
  previousRunId: string | null;
  findings: RunCodeFinding[];
  gone: CodeFinding[];
}

export type Kind = "package" | "code" | "app";

/** One alert raised against the running Precogly: a row of `app_finding`. */
export interface AppFinding {
  /** The finding's identity across runs: ZAP's alertRef. */
  key: string;
  rule: string;
  title: string;
  severity: Severity;
  confidence: "false positive" | "low" | "medium" | "high" | "confirmed" | null;
  description: string | null;
  solution: string | null;
  otherInfo: string | null;
  /** The pages the alert was raised on, without query or fragment. */
  urls: string[];
  /** One instance's parameter and evidence, as an example of the rest. */
  param: string | null;
  evidence: string | null;
  cwe: string[];
  refs: string[];
}

export interface RunAppFinding extends AppFinding {
  /** Not in the previous run; null when there is no previous run. */
  isNew: boolean | null;
  firstSeen: string;
  /**
   * How many URLs raised it in the previous run, so a partial fix shows
   * (`5 → 3 URLs`); null when it was not in the previous run.
   */
  previousUrlCount: number | null;
}

export interface RunAppFindings {
  previousRunId: string | null;
  findings: RunAppFinding[];
  gone: AppFinding[];
}

/**
 * Which image layer added a vulnerable package: the base image's, or one of
 * Precogly's Dockerfile steps, split into OS packages and language packages
 * (docs/design.md, "The findings store", item 9).
 */
export type Origin = "base" | "dockerfile" | "dependency";

/**
 * Rows stored without an origin fall back to the package type, which counts
 * every OS package as the base image's.
 */
export function originOf(f: Finding): Origin {
  if (f.origin !== null) return f.origin;
  return /^pkg:(deb|apk|rpm)\//.test(f.purl) ? "base" : "dependency";
}

/** A job the scanner box's `lab` can run, as `lab worker` published it. */
export interface LabJob {
  name: string;
  /** Null for a job whose report is not stored. */
  stores: Kind | null;
  /** What the job looks at ("Backend image"), from its definition. */
  title: string;
  /** The scanner that runs ("Trivy"); null from a worker older than the field. */
  tool: string | null;
  section: Section;
}

/** "Backend image · Trivy": a job's title and the scanner behind it, as text. */
export function jobLabel(job: { title: string; tool: string | null }): string {
  return job.tool ? `${job.title} · ${job.tool}` : job.title;
}

/** What a job looks at, which decides where its tab goes. */
export type Section = "image" | "code" | "iac" | "app";

/** The sections in the order the app shows them, with their labels. */
// The kinds of scan by their industry names, which a security reader already
// knows; the line under each says what it means for Precogly.
export const SECTIONS: [Section, string][] = [
  ["image", "SCA"],
  ["code", "SAST"],
  ["iac", "IaC"],
  ["app", "DAST"],
];

/** The line under a section's heading. */
export const SECTION_ABOUT: Record<Section, string> = {
  image: "Known-vulnerable packages in Precogly's built container images.",
  code: "Rules matched in Precogly's source, without running it.",
  iac: "Misconfiguration checks on the files that build Precogly's images.",
  app: "Scans that attack the deployed Precogly over HTTP and judge its responses.",
};

/** A run asked for in the app, and how far the scanner box has got with it. */
export interface RunRequest {
  id: number;
  jobs: string[];
  requestedBy: string;
  requestedAt: string;
  status: "queued" | "running" | "finished" | "failed";
  startedAt: string | null;
  finishedAt: string | null;
  runId: string | null;
  /** Whether every job succeeded; null until finished, and for a failed request. */
  ok: boolean | null;
  error: string | null;
}

/**
 * A line of a run's events file, as `lab run --events` wrote it (lab/src/lab/events.py).
 * Only the fields the app reads are named; lab may add others.
 */
export interface LabEvent {
  type: string;
  at?: string;
  /** On `run`: the jobs in the order the run takes them. */
  jobs?: string[];
  /** On `job_started` and `job_finished`. */
  job?: string;
  /** On `job_finished`: ok, failed, timeout, stopped or not_stored. */
  status?: string;
  stored?: number | null;
  error?: string | null;
}

/** An event of a requested run, numbered by its line in the events file. */
export interface RunEvent {
  seq: number;
  event: LabEvent;
}

/**
 * One run of a job, compared with the job's run before it. `new` and `gone` are
 * null for a job's first run, which has nothing to compare with.
 */
export interface RunChange {
  runId: string;
  started: string;
  new: number | null;
  gone: number | null;
}
