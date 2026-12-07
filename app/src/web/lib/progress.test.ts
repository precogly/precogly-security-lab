import assert from "node:assert/strict";
import { test } from "node:test";
import type { LabEvent } from "../../shared/types.ts";
import { formatDuration, jobProgress } from "./progress.ts";

const RUN: LabEvent = { type: "run", at: "2026-12-06T21:00:05Z", jobs: ["semgrep", "zap-baseline", "trivy-backend"] };

test("a run in progress has one job done, one running, one waiting", () => {
  const events: LabEvent[] = [
    { type: "version" },
    RUN,
    { type: "job_started", at: "2026-12-06T21:00:06Z", job: "semgrep" },
    { type: "job_finished", at: "2026-12-06T21:02:00Z", job: "semgrep", status: "ok", stored: 32, error: null },
    { type: "job_started", at: "2026-12-06T21:02:01Z", job: "zap-baseline" },
  ];
  const progress = jobProgress(["trivy-backend", "semgrep", "zap-baseline"], events, false);
  assert.deepEqual(
    progress.map((p) => [p.job, p.state, p.stored]),
    [
      ["semgrep", "ok", 32],
      ["zap-baseline", "running", null],
      ["trivy-backend", "waiting", null],
    ],
    "in the run's order, not the request's",
  );
  assert.equal(progress[1]!.startedAt, "2026-12-06T21:02:01Z");
});

test("before the run event, the request's jobs are all waiting", () => {
  assert.deepEqual(
    jobProgress(["semgrep"], [], false).map((p) => p.state),
    ["waiting"],
  );
});

test("a run that ended early leaves its job interrupted and the rest not run", () => {
  const events: LabEvent[] = [RUN, { type: "job_started", job: "semgrep" }, { type: "failed", error: "killed" }];
  assert.deepEqual(
    jobProgress([], events, true).map((p) => p.state),
    ["interrupted", "not_run", "not_run"],
  );
});

test("a status lab adds later reads as failed", () => {
  const events: LabEvent[] = [RUN, { type: "job_finished", job: "semgrep", status: "exploded" }];
  assert.equal(jobProgress([], events, true)[0]!.state, "failed");
});

test("durations read in the largest units that fit", () => {
  assert.equal(formatDuration(42_000), "42 s");
  assert.equal(formatDuration(185_000), "3 min 05 s");
  assert.equal(formatDuration(3_720_000), "1 h 02 min");
});
