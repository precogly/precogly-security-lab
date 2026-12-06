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
import { connect, listScans, runFindings } from "./store.ts";

const skip = process.env.PGHOST ? false : "PGHOST is not set";
const db = skip ? null : connect();
after(() => db?.end());

const NEWER = "20261206T054121Z-891a2d7";
const OLDER = "20261205T010000Z-1111111";

test("scans are newest first, with their finding counts", { skip }, async () => {
  const scans = await listScans(db!);
  assert.deepEqual(
    scans.map((s) => [s.runId, s.findingCount]),
    [
      [NEWER, 4],
      [OLDER, 2],
    ],
  );
  assert.equal(scans[0]!.started, "2026-12-06T05:41:21.000Z");
  assert.deepEqual(scans[0]!.bySeverity, { critical: 1, high: 1, medium: 0, low: 1, unknown: 1 });
});

test("findings are worst first, unknown last", { skip }, async () => {
  const { findings } = await runFindings(db!, NEWER, "trivy-backend");
  assert.deepEqual(
    findings.map((f) => f.severity),
    ["critical", "high", "low", "unknown"],
  );
});

test("a finding carries the detail stored with it", { skip }, async () => {
  const { findings } = await runFindings(db!, NEWER, "trivy-backend");
  const django = findings.find((f) => f.package === "django")!;
  assert.equal(django.status, "fixed");
  assert.equal(django.fixedVersion, "4.2.1");
  assert.equal(django.cvssScore, 7.5);
  assert.deepEqual(django.cwe, ["CWE-89"]);
  assert.deepEqual(django.refs, ["https://example.org/a,b"]);
  assert.equal(django.published, "2024-01-02T03:04:05.000Z");
  assert.equal(django.origin, "dependency");
});

test("a row stored before the detail columns reads as empty", { skip }, async () => {
  const { findings } = await runFindings(db!, NEWER, "trivy-backend");
  const requests = findings.find((f) => f.package === "requests")!;
  assert.equal(requests.status, null);
  assert.deepEqual(requests.cwe, []);
  assert.deepEqual(requests.refs, []);
  assert.equal(requests.origin, null);
});

test("against the previous run: new, kept across an upgrade, and gone", { skip }, async () => {
  const run = await runFindings(db!, NEWER, "trivy-backend");
  assert.equal(run.previousRunId, OLDER);
  const isNew = Object.fromEntries(run.findings.map((f) => [f.package, f.isNew]));
  // django went from 4.1.0 to 4.2.0 with CVE-2024-1 still open: not new.
  assert.deepEqual(isNew, { requests: true, aiohttp: true, django: false, openssl: true });
  assert.deepEqual(
    run.gone.map((f) => f.package),
    ["flask"],
  );
  const firstSeen = Object.fromEntries(run.findings.map((f) => [f.package, f.firstSeen]));
  assert.equal(firstSeen.django, "2026-12-05T01:00:00.000Z");
  assert.equal(firstSeen.requests, "2026-12-06T05:41:21.000Z");
});

test("the first run of a job has nothing to compare with", { skip }, async () => {
  const run = await runFindings(db!, OLDER, "trivy-backend");
  assert.equal(run.previousRunId, null);
  assert.ok(run.findings.every((f) => f.isNew === null));
  assert.deepEqual(run.gone, []);
});

test("lab_reader cannot write", { skip }, async () => {
  await assert.rejects(
    db!.query("DELETE FROM finding"),
    (err: unknown) => err instanceof pg.DatabaseError && err.code === "42501",
  );
});
