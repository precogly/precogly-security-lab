// The store's queries against a real Postgres, as lab_reader. Skipped unless
// PGHOST is set. To run, from the repository root:
//
//   docker run -d --name findings-db-test -p 127.0.0.1:55432:5432 \
//     -e POSTGRES_DB=findings -e POSTGRES_PASSWORD=test postgres:18.7
//   docker exec -i findings-db-test psql -U postgres -d findings < terraform/findings-schema.sql
//   cd app && FINDINGS_TEST_DB=findings-db-test PGHOST=127.0.0.1 PGPORT=55432 \
//     PGUSER=lab_reader PGPASSWORD=reader PGDATABASE=findings npm test
//
// FINDINGS_TEST_DB names the container, so the suite can load store.test.sql
// as the superuser before it runs. lab_reader cannot delete, so without that a
// second run finds the first run's queued request and fails.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { after, before, test } from "node:test";
import pg from "pg";
import {
  connect,
  latestRunRequest,
  listRunRequests,
  listLabJobs,
  listScans,
  requestRun,
  runEvents,
  runAppFindings,
  runChanges,
  runCodeFindings,
  runFindings,
} from "./store.ts";

const skip = process.env.PGHOST ? false : "PGHOST is not set";
const db = skip ? null : connect();
after(() => db?.end());

before(() => {
  const container = process.env.FINDINGS_TEST_DB;
  if (skip || !container) return;
  execFileSync(
    "docker",
    ["exec", "-i", container, "psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "findings"],
    { input: readFileSync(new URL("./store.test.sql", import.meta.url)) },
  );
});

const NEWER = "20261206T054121Z-891a2d7";
const OLDER = "20261205T010000Z-1111111";

test("scans are newest first, with their finding counts", { skip }, async () => {
  const scans = (await listScans(db!)).filter((s) => s.job === "trivy-backend");
  assert.deepEqual(
    scans.map((s) => [s.runId, s.findingCount]),
    [
      [NEWER, 4],
      [OLDER, 2],
    ],
  );
  assert.equal(scans[0]!.started, "2026-12-06T05:41:21.000Z");
  assert.deepEqual(scans[0]!.bySeverity, { critical: 1, high: 1, medium: 0, low: 1, info: 0, unknown: 1 });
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

const SEMGREP = "20261206T190409Z-27d8ae2";

test("a code finding is matched across runs by key, not by line", { skip }, async () => {
  const { previousRunId, findings, gone } = await runCodeFindings(db!, SEMGREP, "semgrep");
  assert.equal(previousRunId, "20261205T020000Z-1111111");
  const isNew = Object.fromEntries(findings.map((f) => [f.key, f.isNew]));
  assert.deepEqual(isNew, { "k-moved": false, "k-new": true, "k-file": false });
  const moved = findings.find((f) => f.key === "k-moved")!;
  assert.equal(moved.startLine, 40);
  assert.equal(moved.firstSeen, "2026-12-05T02:00:00.000Z");
  assert.deepEqual(gone.map((f) => f.key), ["k-gone"]);
});

test("a whole-file code finding has no lines", { skip }, async () => {
  const { findings } = await runCodeFindings(db!, SEMGREP, "semgrep");
  const file = findings.find((f) => f.key === "k-file")!;
  assert.equal(file.startLine, null);
  assert.deepEqual(file.owasp, []);
});

test("a code run's scan counts its code findings", { skip }, async () => {
  const scan = (await listScans(db!)).find((s) => s.runId === SEMGREP)!;
  assert.equal(scan.findingCount, 3);
  assert.equal(scan.kind, "code");
  assert.equal(scan.bySeverity.high, 1);
});

const ZAP = "20261206T220606Z-27d8ae2";

test("an app finding is matched by key, and keeps the previous run's URL count", { skip }, async () => {
  const { previousRunId, findings, gone } = await runAppFindings(db!, ZAP, "zap-baseline");
  assert.equal(previousRunId, "20261205T030000Z-1111111");
  // Worst first, so the informational alert comes last.
  assert.deepEqual(
    findings.map((f) => [f.key, f.severity, f.isNew, f.urls.length, f.previousUrlCount]),
    [
      ["10055-4", "medium", false, 3, 5],
      ["10109", "info", true, 1, null],
    ],
  );
  assert.equal(findings[0]!.firstSeen, "2026-12-05T03:00:00.000Z");
  assert.deepEqual(gone.map((f) => f.key), ["10021"]);
});

test("an app run's scan counts its app findings, info among them", { skip }, async () => {
  const scan = (await listScans(db!)).find((s) => s.runId === ZAP)!;
  assert.equal(scan.kind, "app");
  assert.equal(scan.findingCount, 2);
  assert.equal(scan.bySeverity.info, 1);
});

test("the jobs on offer are lab worker's", { skip }, async () => {
  assert.deepEqual(await listLabJobs(db!), [
    { name: "semgrep", stores: "code", title: "Source", tool: "Semgrep", section: "code" },
    { name: "trivy-backend", stores: "package", title: "Backend image", tool: "Trivy", section: "image" },
    { name: "zap-baseline", stores: "app", title: "Site", tool: null, section: "app" },
  ]);
});

// One test, because each step depends on the queue the step before left.
test("a request is queued once, wakes the worker, and names known jobs only", { skip }, async () => {
  assert.equal((await latestRunRequest(db!))?.requestedBy, "earlier@example.com");

  const listener = new pg.Client();
  await listener.connect();
  await listener.query("LISTEN run_request");
  const woken = new Promise<string | undefined>((resolve) =>
    listener.once("notification", (n) => resolve(n.payload)),
  );
  try {
    const first = await requestRun(db!, ["semgrep"], "guest@example.com");
    assert.ok("request" in first);
    assert.equal(first.request.status, "queued");
    assert.equal(first.request.requestedBy, "guest@example.com");
    assert.equal(await woken, String(first.request.id));

    assert.deepEqual(await requestRun(db!, ["trivy-backend"], "other@example.com"), { queued: true });
    assert.deepEqual(await requestRun(db!, ["semgrep", "nmap"], "guest@example.com"), { unknown: ["nmap"] });
    assert.equal((await latestRunRequest(db!))?.id, first.request.id);

    // Newest first; the queued request has no events yet.
    const listed = await listRunRequests(db!);
    assert.deepEqual(
      listed.map((r) => [r.requestedBy, r.status]),
      [["guest@example.com", "queued"], ["earlier@example.com", "finished"]],
    );
    assert.deepEqual(await runEvents(db!, first.request.id), []);
  } finally {
    await listener.end();
  }
});

test("a request's events come back in file order", { skip }, async () => {
  const earlier = (await listRunRequests(db!)).find((r) => r.requestedBy === "earlier@example.com")!;
  const events = await runEvents(db!, earlier.id);
  assert.deepEqual(
    events.map((e) => e.seq),
    [0, 1, 2, 3, 4, 5, 6],
  );
  assert.deepEqual(events[3]!.event, { type: "job_finished", job: "semgrep", status: "ok", stored: 32 });
});

test("each run's new and gone match its tiles", { skip }, async () => {
  const runs = { "trivy-backend": runFindings, semgrep: runCodeFindings, "zap-baseline": runAppFindings };
  for (const [job, runId] of [["trivy-backend", NEWER], ["semgrep", SEMGREP], ["zap-baseline", ZAP]] as const) {
    const changes = await runChanges(db!, job);
    assert.equal(changes[0]!.new, null, "a first run has nothing to compare with");
    const change = changes.find((c) => c.runId === runId)!;
    const run = await runs[job](db!, runId, job);
    assert.equal(change.new, run.findings.filter((f) => f.isNew).length);
    assert.equal(change.gone, run.gone.length);
  }
});
