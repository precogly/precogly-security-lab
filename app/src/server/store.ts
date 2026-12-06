// Reads the findings store as lab_reader, which can SELECT and nothing else.

import pg from "pg";
import type { Finding, RunFindings, Scan } from "../shared/types.ts";

export function connect(): pg.Pool {
  // PGHOST, PGUSER, PGPASSWORD and PGDATABASE come from the environment the
  // deploy script writes. The database is on the same Docker network, so the
  // connection never leaves the box and needs no TLS.
  return new pg.Pool({ max: 4 });
}

// Newest first. The run ID starts with a UTC timestamp, but `started` is the
// column that means it, so order by that.
export async function listScans(db: pg.Pool): Promise<Scan[]> {
  // pg parses timestamptz into Date; the API sends ISO 8601 strings.
  type Row = Omit<Scan, "started" | "finished"> & { started: Date; finished: Date };
  const { rows } = await db.query<Row>(`
    SELECT s.run_id       AS "runId",
           s.job,
           s.precogly_sha AS "precoglySha",
           s.tool,
           s.started,
           s.finished,
           count(f.*)::int AS "findingCount",
           json_build_object(
             'critical', count(*) FILTER (WHERE f.severity = 'critical'),
             'high',     count(*) FILTER (WHERE f.severity = 'high'),
             'medium',   count(*) FILTER (WHERE f.severity = 'medium'),
             'low',      count(*) FILTER (WHERE f.severity = 'low'),
             'unknown',  count(*) FILTER (WHERE f.severity = 'unknown')
           ) AS "bySeverity"
      FROM scan s
      LEFT JOIN finding f USING (run_id, job)
     GROUP BY s.run_id, s.job
     ORDER BY s.started DESC, s.job`);
  return rows.map((r) => ({
    ...r,
    started: r.started.toISOString(),
    finished: r.finished.toISOString(),
  }));
}

// The columns of a Finding, by name, from `finding` aliased as f.
const FINDING = `
  f.vulnerability, f.purl, f.package, f.version, f.severity,
  f.severity_source AS "severitySource", f.status,
  f.fixed_version AS "fixedVersion", f.title, f.description,
  f.cvss_score::float8 AS "cvssScore", f.cvss_vector AS "cvssVector",
  f.cvss_source AS "cvssSource", coalesce(f.cwe, '{}') AS cwe, f.published,
  f.primary_url AS "primaryUrl", coalesce(f.refs, '{}') AS refs, f.origin`;

// A finding's identity across runs: the vulnerability and the purl without
// its version, so an upgrade that leaves a CVE open is the same finding
// (docs/design.md, "The findings store"). A purl's version runs from its '@' to its qualifiers
// ('?') or subpath ('#'); an npm scope's '@' is written %40, so the first '@'
// starts the version.
//
// Every query below computes the key once per row in `keyed` and joins on it
// with hashes. A correlated subquery per finding instead scans every stored row
// of the job for each of a run's findings, so its cost grows with runs times
// findings. Measured in Postgres 18.7 with five stored runs of 898 findings
// (2026-12-06, warm): 80 ms correlated, 45 ms keyed.
const KEYED = `
  keyed AS (
    SELECT f.*, regexp_replace(f.purl, '@[^?#]*', '') AS base, s.started
      FROM finding f JOIN scan s USING (run_id, job)
     WHERE f.job = $2)`;

// Worst first, then by package.
const ORDER = `
  array_position(ARRAY['critical','high','medium','low','unknown'], f.severity),
  f.package, f.vulnerability`;

type Row = Omit<Finding, "published"> & { published: Date | null };
const iso = <T extends Row>(r: T) => ({ ...r, published: r.published?.toISOString() ?? null });

/** One run's findings, compared with the job's latest earlier run. */
export async function runFindings(
  db: pg.Pool,
  runId: string,
  job: string,
): Promise<RunFindings> {
  const prev = await db.query<{ runId: string }>(
    `SELECT p.run_id AS "runId"
       FROM scan s JOIN scan p ON p.job = s.job AND p.started < s.started
      WHERE s.run_id = $1 AND s.job = $2
      ORDER BY p.started DESC
      LIMIT 1`,
    [runId, job],
  );
  const previousRunId = prev.rows[0]?.runId ?? null;

  const current = await db.query<Row & { isNew: boolean | null; firstSeen: Date }>(
    `WITH ${KEYED},
     -- By start time, so a run started earlier but stored later still counts.
     first AS (SELECT vulnerability, base, min(started) AS seen
                 FROM keyed GROUP BY vulnerability, base),
     prev AS (SELECT DISTINCT vulnerability, base FROM keyed WHERE run_id = $3)
     SELECT ${FINDING},
            CASE WHEN $3::text IS NULL THEN NULL ELSE p.base IS NULL END AS "isNew",
            first.seen AS "firstSeen"
       FROM keyed f
       JOIN first USING (vulnerability, base)
       LEFT JOIN prev p USING (vulnerability, base)
      WHERE f.run_id = $1
      ORDER BY ${ORDER}`,
    [runId, job, previousRunId],
  );

  const gone = previousRunId
    ? await db.query<Row>(
        `WITH ${KEYED}
         SELECT ${FINDING}
           FROM keyed f
          WHERE f.run_id = $3
            AND NOT EXISTS (SELECT 1 FROM keyed c
                             WHERE c.run_id = $1
                               AND c.vulnerability = f.vulnerability
                               AND c.base = f.base)
          ORDER BY ${ORDER}`,
        [runId, job, previousRunId],
      )
    : { rows: [] };

  return {
    previousRunId,
    findings: current.rows.map((r) => ({ ...iso(r), firstSeen: r.firstSeen.toISOString() })),
    gone: gone.rows.map(iso),
  };
}
