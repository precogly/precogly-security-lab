// The findings app: the JSON API over the store, and the built UI.

import { serve } from "@hono/node-server";
import { serveStatic } from "@hono/node-server/serve-static";
import { Hono } from "hono";
import { verifier, type Verify } from "./access.ts";
import {
  connect,
  latestRunRequest,
  listLabJobs,
  listRunRequests,
  listScans,
  requestRun,
  runAppFindings,
  runChanges,
  runCodeFindings,
  runEvents,
  runFindings,
} from "./store.ts";
import type pg from "pg";

type Env = { Variables: { email: string } };

/** Builds the app; tests pass their own `verify` and database. */
export function app(verify: Verify, db: pg.Pool, root = "dist/web"): Hono<Env> {
  const app = new Hono<Env>();

  // Every path, the bundle included: the UI's own code is not public either.
  app.use("*", async (c, next) => {
    const email = await verify(c.req.header("Cf-Access-Jwt-Assertion"));
    if (email === null) return c.text("Forbidden: no valid Cloudflare Access token\n", 403);
    c.set("email", email);
    await next();
  });

  app.get("/api/me", (c) => c.json({ email: c.get("email") }));
  app.get("/api/scans", async (c) => c.json(await listScans(db)));
  app.get("/api/scans/:runId/:job/findings", async (c) =>
    c.json(await runFindings(db, c.req.param("runId"), c.req.param("job"))),
  );
  app.get("/api/scans/:runId/:job/code-findings", async (c) =>
    c.json(await runCodeFindings(db, c.req.param("runId"), c.req.param("job"))),
  );
  app.get("/api/scans/:runId/:job/app-findings", async (c) =>
    c.json(await runAppFindings(db, c.req.param("runId"), c.req.param("job"))),
  );
  app.get("/api/jobs", async (c) => c.json(await listLabJobs(db)));
  app.get("/api/jobs/:job/changes", async (c) => c.json(await runChanges(db, c.req.param("job"))));
  app.get("/api/run-requests/latest", async (c) => c.json(await latestRunRequest(db)));
  app.get("/api/run-requests", async (c) => c.json(await listRunRequests(db)));
  app.get("/api/run-requests/:id/events", async (c) => {
    const id = c.req.param("id");
    // The id goes to the query as a parameter; this only turns a malformed one
    // into a 404 rather than Postgres's error for an invalid bigint.
    if (!/^\d{1,15}$/.test(id)) return c.text("Not found\n", 404);
    return c.json(await runEvents(db, Number(id)));
  });
  app.post("/api/run-requests", async (c) => {
    // A cross-site form can send only form encodings and text/plain, so
    // requiring JSON means a page elsewhere cannot start a run with the
    // visitor's Access cookie.
    if (!c.req.header("Content-Type")?.startsWith("application/json")) {
      return c.text("Send the jobs as application/json\n", 415);
    }
    const jobs = parseJobs(await c.req.json().catch(() => null));
    if (jobs === null) {
      return c.text('Send {"jobs": [...]}: 1 to 50 distinct job names\n', 400);
    }
    const result = await requestRun(db, jobs, c.get("email"));
    if ("queued" in result) {
      return c.text("A run is already queued; it starts when the current one ends\n", 409);
    }
    if ("unknown" in result) {
      return c.text(`The scanner box has no job ${result.unknown.join(", ")}\n`, 400);
    }
    return c.json(result.request, 201);
  });
  app.all("/api/*", (c) => c.text("Not found\n", 404));

  app.use("*", serveStatic({ root }));
  // A single-page app: any other path is the UI's.
  app.get("*", serveStatic({ path: `${root}/index.html` }));
  return app;
}

/** The body's job names, or null for anything but 1 to 50 distinct names. */
export function parseJobs(body: unknown): string[] | null {
  if (typeof body !== "object" || body === null || !("jobs" in body)) return null;
  const { jobs } = body;
  if (!Array.isArray(jobs) || jobs.length === 0 || jobs.length > 50) return null;
  if (!jobs.every((j): j is string => typeof j === "string" && /^[a-z0-9][a-z0-9-]{0,62}$/.test(j))) {
    return null;
  }
  return new Set(jobs).size === jobs.length ? jobs : null;
}

function required(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`${name} is not set; the deploy script writes it to the app's env file`);
  }
  return value;
}

if (import.meta.main) {
  const verify = verifier({
    team: required("ACCESS_TEAM"),
    audience: required("ACCESS_AUD"),
  });
  const port = Number(process.env.PORT ?? 8080);
  // 0.0.0.0 inside the container; the host publishes it on 127.0.0.1 only.
  serve({ fetch: app(verify, connect()).fetch, hostname: "0.0.0.0", port });
  console.log(`findings app listening on :${port}`);
}
