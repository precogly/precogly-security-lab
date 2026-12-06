// The findings app: the JSON API over the store, and the built UI.

import { serve } from "@hono/node-server";
import { serveStatic } from "@hono/node-server/serve-static";
import { Hono } from "hono";
import { verifier, type Verify } from "./access.ts";
import { connect, listScans, runCodeFindings, runFindings } from "./store.ts";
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
  app.all("/api/*", (c) => c.text("Not found\n", 404));

  app.use("*", serveStatic({ root }));
  // A single-page app: any other path is the UI's.
  app.get("*", serveStatic({ path: `${root}/index.html` }));
  return app;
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
