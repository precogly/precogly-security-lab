// The store's queries against a real Postgres, as lab_reader. Skipped unless
// PGHOST is set. To run, from the repository root:
//
//   docker run -d --name findings-db-test -p 127.0.0.1:55432:5432 \
//     -e POSTGRES_DB=findings -e POSTGRES_PASSWORD=test postgres:18.7
//   docker exec -i findings-db-test psql -U postgres -d findings < terraform/findings-schema.sql
//   docker exec -i findings-db-test psql -U postgres -d findings < app/src/server/store.test.sql
//   cd app && PGHOST=127.0.0.1 PGPORT=55432 PGUSER=lab_reader PGPASSWORD=reader \
//     PGDATABASE=findings npm test

import assert from "node:assert/strict";
import { after, test } from "node:test";
import pg from "pg";
import { connect, listFindings, listScans } from "./store.ts";

const skip = process.env.PGHOST ? false : "PGHOST is not set";
const db = skip ? null : connect();
after(() => db?.end());

test("scans are newest first, with their finding counts", { skip }, async () => {
  const scans = await listScans(db!);
  assert.deepEqual(
    scans.map((s) => [s.runId, s.findingCount]),
    [
      ["20261206T054121Z-891a2d7", 4],
      ["20261205T010000Z-1111111", 0],
    ],
  );
  assert.equal(scans[0]!.started, "2026-12-06T05:41:21.000Z");
});

test("findings are worst first, unknown last", { skip }, async () => {
  const findings = await listFindings(db!, "20261206T054121Z-891a2d7", "trivy-backend");
  assert.deepEqual(
    findings.map((f) => f.severity),
    ["critical", "high", "low", "unknown"],
  );
  assert.equal(findings.at(-1)!.severitySource, null);
});

test("lab_reader cannot write", { skip }, async () => {
  await assert.rejects(
    db!.query("DELETE FROM finding"),
    (err: unknown) => err instanceof pg.DatabaseError && err.code === "42501",
  );
});
