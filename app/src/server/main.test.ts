// The gate covers every path, the UI's files included, not only /api.

import assert from "node:assert/strict";
import { test } from "node:test";
import type pg from "pg";
import { app } from "./main.ts";

const verify = async (token: string | undefined) =>
  token === "good" ? "guest@example.com" : null;
// No route below reaches the database, so any query is a test bug.
const db = {
  query: () => {
    throw new Error("unexpected query");
  },
} as unknown as pg.Pool;
const server = app(verify, db, "dist/web");

for (const path of ["/", "/index.html", "/api/me", "/api/scans", "/api/scans/r/j/findings", "/nowhere"]) {
  test(`${path} without a token is 403`, async () => {
    const res = await server.request(path);
    assert.equal(res.status, 403);
  });
  test(`${path} with a refused token is 403`, async () => {
    const res = await server.request(path, { headers: { "Cf-Access-Jwt-Assertion": "bad" } });
    assert.equal(res.status, 403);
  });
}

test("/api/me with a valid token names the user", async () => {
  const res = await server.request("/api/me", { headers: { "Cf-Access-Jwt-Assertion": "good" } });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { email: "guest@example.com" });
});

test("an unknown /api path is 404, not the UI", async () => {
  const res = await server.request("/api/nope", { headers: { "Cf-Access-Jwt-Assertion": "good" } });
  assert.equal(res.status, 404);
});

test("a UI route with a valid token serves index.html", async () => {
  const res = await server.request("/runs/anything", { headers: { "Cf-Access-Jwt-Assertion": "good" } });
  assert.equal(res.status, 200);
  assert.match(await res.text(), /<div id="root">/);
});

test("a run request must be JSON", async () => {
  const res = await server.request("/api/run-requests", {
    method: "POST",
    headers: { "Cf-Access-Jwt-Assertion": "good", "Content-Type": "text/plain" },
    body: JSON.stringify({ jobs: ["semgrep"] }),
  });
  assert.equal(res.status, 415);
});

for (const body of [{}, { jobs: [] }, { jobs: ["Semgrep"] }, { jobs: ["semgrep", "semgrep"] }, { jobs: "semgrep" }]) {
  test(`a run request of ${JSON.stringify(body)} is refused before the database`, async () => {
    const res = await server.request("/api/run-requests", {
      method: "POST",
      headers: { "Cf-Access-Jwt-Assertion": "good", "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    assert.equal(res.status, 400);
  });
}
