// Reads the findings store as lab_reader, which can SELECT, and insert a run
// request, and nothing else.

import pg from "pg";
import type {
  AppFinding,
  CodeFinding,
  Finding,
  LabJob,
  RunAppFindings,
  RunCodeFindings,
  RunFindings,
  RunChange,
  RunEvent,
  RunRequest,
  Scan,
} from "../shared/types.ts";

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
             'info',     count(*) FILTER (WHERE f.severity = 'info'),
             'unknown',  count(*) FILTER (WHERE f.severity = 'unknown')
           ) AS "bySeverity",
           -- The store does not record a job's parser, so a job is a code or
           -- app job once any of its runs has stored a finding of that kind. One
           -- whose runs found nothing reads as a package job and shows an empty
           -- table.
           CASE WHEN EXISTS (SELECT 1 FROM code_finding c WHERE c.job = s.job) THEN 'code'
                WHEN EXISTS (SELECT 1 FROM app_finding a WHERE a.job = s.job) THEN 'app'
                ELSE 'package' END AS kind
      FROM scan s
      -- A job stores one kind of finding, never two.
      LEFT JOIN (SELECT run_id, job, severity FROM finding
                 UNION ALL
                 SELECT run_id, job, severity FROM code_finding
                 UNION ALL
                 SELECT run_id, job, severity FROM app_finding) f USING (run_id, job)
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

// The severities worst first, as types.ts lists them.
const RANK = `array_position(ARRAY['critical','high','medium','low','info','unknown'], f.severity)`;

// Worst first, then by package.
const ORDER = `
  ${RANK},
  f.package, f.vulnerability`;

type Row = Omit<Finding, "published"> & { published: Date | null };
const iso = <T extends Row>(r: T) => ({ ...r, published: r.published?.toISOString() ?? null });

/** One run's findings, compared with the job's latest earlier run. */
export async function runFindings(
  db: pg.Pool,
  runId: string,
  job: string,
): Promise<RunFindings> {
  const previousRunId = await previousRun(db, runId, job);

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

async function previousRun(db: pg.Pool, runId: string, job: string): Promise<string | null> {
  const { rows } = await db.query<{ runId: string }>(
    `SELECT p.run_id AS "runId"
       FROM scan s JOIN scan p ON p.job = s.job AND p.started < s.started
      WHERE s.run_id = $1 AND s.job = $2
      ORDER BY p.started DESC
      LIMIT 1`,
    [runId, job],
  );
  return rows[0]?.runId ?? null;
}

// The columns of a CodeFinding, from `code_finding` aliased as f. Its identity
// across runs is `key`, which lab computes (docs/design.md, "Code findings").
const CODE_FINDING = `
  f.key, f.rule, f.path, f.start_line AS "startLine", f.end_line AS "endLine",
  f.severity, f.message, f.title, f.code, f.cwe, f.owasp, f.refs`;

const CODE_ORDER = `
  ${RANK},
  f.path, f.start_line NULLS FIRST, f.rule`;

/** One run's code findings, compared with the job's latest earlier run. */
export async function runCodeFindings(
  db: pg.Pool,
  runId: string,
  job: string,
): Promise<RunCodeFindings> {
  const previousRunId = await previousRun(db, runId, job);
  const current = await db.query<CodeFinding & { isNew: boolean | null; firstSeen: Date }>(
    `WITH job AS (SELECT f.*, s.started
                    FROM code_finding f JOIN scan s USING (run_id, job)
                   WHERE f.job = $2),
          first AS (SELECT key, min(started) AS seen FROM job GROUP BY key),
          prev AS (SELECT key FROM job WHERE run_id = $3)
     SELECT ${CODE_FINDING},
            CASE WHEN $3::text IS NULL THEN NULL ELSE p.key IS NULL END AS "isNew",
            first.seen AS "firstSeen"
       FROM job f
       JOIN first USING (key)
       LEFT JOIN prev p USING (key)
      WHERE f.run_id = $1
      ORDER BY ${CODE_ORDER}`,
    [runId, job, previousRunId],
  );
  const gone = previousRunId
    ? await db.query<CodeFinding>(
        `SELECT ${CODE_FINDING}
           FROM code_finding f
          WHERE f.run_id = $3 AND f.job = $2
            AND NOT EXISTS (SELECT 1 FROM code_finding c
                             WHERE c.run_id = $1 AND c.job = $2 AND c.key = f.key)
          ORDER BY ${CODE_ORDER}`,
        [runId, job, previousRunId],
      )
    : { rows: [] };
  return {
    previousRunId,
    findings: current.rows.map((r) => ({ ...r, firstSeen: r.firstSeen.toISOString() })),
    gone: gone.rows,
  };
}

// The columns of an AppFinding, from `app_finding` aliased as f. Its identity
// across runs is `key`, ZAP's alertRef (docs/design.md, "App findings").
const APP_FINDING = `
  f.key, f.rule, f.title, f.severity, f.confidence, f.description, f.solution,
  f.other_info AS "otherInfo", f.urls, f.param, f.evidence, f.cwe, f.refs`;

const APP_ORDER = `${RANK}, f.title, f.key`;

/** One run's app findings, compared with the job's latest earlier run. */
export async function runAppFindings(
  db: pg.Pool,
  runId: string,
  job: string,
): Promise<RunAppFindings> {
  const previousRunId = await previousRun(db, runId, job);
  const current = await db.query<AppFinding & { isNew: boolean | null; firstSeen: Date; previousUrlCount: number | null }>(
    `WITH job AS (SELECT f.*, s.started
                    FROM app_finding f JOIN scan s USING (run_id, job)
                   WHERE f.job = $2),
          first AS (SELECT key, min(started) AS seen FROM job GROUP BY key),
          prev AS (SELECT key, cardinality(urls) AS urls FROM job WHERE run_id = $3)
     SELECT ${APP_FINDING},
            CASE WHEN $3::text IS NULL THEN NULL ELSE p.key IS NULL END AS "isNew",
            first.seen AS "firstSeen",
            p.urls AS "previousUrlCount"
       FROM job f
       JOIN first USING (key)
       LEFT JOIN prev p USING (key)
      WHERE f.run_id = $1
      ORDER BY ${APP_ORDER}`,
    [runId, job, previousRunId],
  );
  const gone = previousRunId
    ? await db.query<AppFinding>(
        `SELECT ${APP_FINDING}
           FROM app_finding f
          WHERE f.run_id = $3 AND f.job = $2
            AND NOT EXISTS (SELECT 1 FROM app_finding c
                             WHERE c.run_id = $1 AND c.job = $2 AND c.key = f.key)
          ORDER BY ${APP_ORDER}`,
        [runId, job, previousRunId],
      )
    : { rows: [] };
  return {
    previousRunId,
    findings: current.rows.map((r) => ({ ...r, firstSeen: r.firstSeen.toISOString() })),
    gone: gone.rows,
  };
}

/**
 * Each run of `job`, oldest first, with how many findings were new and gone
 * against the run before it. Counted the way the run queries mark them:
 * package findings match on (vulnerability, purl without version), code and
 * app findings on `key`, and each stored row counts once, so the numbers equal
 * the run's New and Gone tiles.
 */
export async function runChanges(db: pg.Pool, job: string): Promise<RunChange[]> {
  const { rows } = await db.query<{ runId: string; started: Date; new: number | null; gone: number | null }>(
    `WITH runs AS (
       SELECT run_id, started, lag(run_id) OVER (ORDER BY started) AS prev
         FROM scan WHERE job = $1),
     ids AS (
       SELECT run_id, vulnerability || ' ' || regexp_replace(purl, '@[^?#]*', '') AS id
         FROM finding WHERE job = $1
       UNION ALL
       SELECT run_id, key FROM code_finding WHERE job = $1
       UNION ALL
       SELECT run_id, key FROM app_finding WHERE job = $1)
     SELECT r.run_id AS "runId", r.started,
            CASE WHEN r.prev IS NULL THEN NULL ELSE
              (SELECT count(*) FROM ids c WHERE c.run_id = r.run_id AND NOT EXISTS
                 (SELECT 1 FROM ids p WHERE p.run_id = r.prev AND p.id = c.id))::int END AS new,
            CASE WHEN r.prev IS NULL THEN NULL ELSE
              (SELECT count(*) FROM ids p WHERE p.run_id = r.prev AND NOT EXISTS
                 (SELECT 1 FROM ids c WHERE c.run_id = r.run_id AND c.id = p.id))::int END AS gone
       FROM runs r
      ORDER BY r.started`,
    [job],
  );
  return rows.map((r) => ({ ...r, started: r.started.toISOString() }));
}

export async function listLabJobs(db: pg.Pool): Promise<LabJob[]> {
  const { rows } = await db.query<LabJob>(`SELECT name, stores, coalesce(title, name) AS title, tool, coalesce(section, 'app') AS section
       FROM lab_job ORDER BY name`);
  return rows;
}

const RUN_REQUEST = `
  id::int AS id, jobs, requested_by AS "requestedBy", requested_at AS "requestedAt",
  status, started_at AS "startedAt", finished_at AS "finishedAt", run_id AS "runId",
  ok, error`;

export async function latestRunRequest(db: pg.Pool): Promise<RunRequest | null> {
  const { rows } = await db.query<RunRequest>(
    `SELECT ${RUN_REQUEST} FROM run_request ORDER BY id DESC LIMIT 1`,
  );
  return rows[0] ?? null;
}

/** The newest requests first, at most `limit` of them. */
export async function listRunRequests(db: pg.Pool, limit = 100): Promise<RunRequest[]> {
  const { rows } = await db.query<RunRequest>(
    `SELECT ${RUN_REQUEST} FROM run_request ORDER BY id DESC LIMIT $1`,
    [limit],
  );
  return rows;
}

/** A request's events as the worker has copied them so far, in file order. */
export async function runEvents(db: pg.Pool, requestId: number): Promise<RunEvent[]> {
  const { rows } = await db.query<RunEvent>(
    "SELECT seq, event FROM run_event WHERE request_id = $1 ORDER BY seq",
    [requestId],
  );
  return rows;
}

export type RequestResult =
  | { request: RunRequest }
  | { queued: true }
  | { unknown: string[] };

/**
 * Queues a run of `jobs` for `email`, and wakes `lab worker` with a NOTIFY. The
 * NOTIFY is sent when the transaction commits, so the worker never wakes to a
 * row it cannot see yet.
 */
export async function requestRun(db: pg.Pool, jobs: string[], email: string): Promise<RequestResult> {
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    const known = await client.query<{ name: string }>("SELECT name FROM lab_job");
    const names = new Set(known.rows.map((r) => r.name));
    const unknown = jobs.filter((j) => !names.has(j));
    if (unknown.length > 0) {
      await client.query("ROLLBACK");
      return { unknown };
    }
    const { rows } = await client.query<RunRequest>(
      `INSERT INTO run_request (jobs, requested_by) VALUES ($1, $2) RETURNING ${RUN_REQUEST}`,
      [jobs, email],
    );
    await client.query("SELECT pg_notify('run_request', $1)", [String(rows[0]!.id)]);
    await client.query("COMMIT");
    return { request: rows[0]! };
  } catch (err) {
    await client.query("ROLLBACK");
    // run_request_one_queued: a request is already waiting.
    if (err instanceof pg.DatabaseError && err.code === "23505") return { queued: true };
    throw err;
  } finally {
    client.release();
  }
}
