// Reads the findings store as lab_reader, which can SELECT and nothing else.

import pg from "pg";
import type { Finding, Scan } from "../shared/types.ts";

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
           count(f.*)::int AS "findingCount"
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

// Worst first, then by package, so the table opens on what matters.
export async function listFindings(
  db: pg.Pool,
  runId: string,
  job: string,
): Promise<Finding[]> {
  const { rows } = await db.query<Finding>(
    `SELECT vulnerability, purl, package, version, severity,
            severity_source AS "severitySource"
       FROM finding
      WHERE run_id = $1 AND job = $2
      ORDER BY array_position(
                 ARRAY['critical','high','medium','low','unknown'], severity),
               package, vulnerability`,
    [runId, job],
  );
  return rows;
}
