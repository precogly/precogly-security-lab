import assert from "node:assert/strict";
import { test } from "node:test";
import type { RunAppFinding } from "../../shared/types.ts";
import { NO_APP_FILTERS, appToCsv, applyAppFilters, sortApp, urlCount } from "./app.ts";

function finding(over: Partial<RunAppFinding>): RunAppFinding {
  return {
    key: "10055-4", rule: "10055-4", title: "CSP: Wildcard Directive", severity: "medium",
    confidence: "high", description: null, solution: null, otherInfo: null,
    urls: ["https://precogly.test/"], param: null, evidence: null, cwe: ["CWE-693"], refs: [],
    isNew: null, firstSeen: "2026-12-01T00:00:00.000Z", previousUrlCount: null, ...over,
  };
}

const csp = finding({ urls: ["https://precogly.test/", "https://precogly.test/a"], previousUrlCount: 5 });
const hsts = finding({ key: "10035-1", rule: "10035-1", title: "Strict-Transport-Security Header Not Set", severity: "low", isNew: true });
const modern = finding({ key: "10109", rule: "10109", title: "Modern Web Application", severity: "info", urls: ["https://precogly.test/settings"] });

test("the URL count shows the previous run's only when it changed", () => {
  assert.equal(urlCount(csp), "5 → 2 URLs");
  assert.equal(urlCount(finding({ previousUrlCount: 1 })), "1 URL");
  assert.equal(urlCount(hsts), "1 URL");
  assert.equal(urlCount(csp, false), "5 → 2");
});

test("search matches the title, the alert and the URLs", () => {
  const all = [csp, hsts, modern];
  const search = (s: string) => applyAppFilters(all, { ...NO_APP_FILTERS, search: s }).map((f) => f.key);
  assert.deepEqual(search("strict"), ["10035-1"]);
  assert.deepEqual(search("10109"), ["10109"]);
  assert.deepEqual(search("/settings"), ["10109"]);
});

test("worst first puts info after low; by pages puts the most first", () => {
  assert.deepEqual(sortApp([modern, hsts, csp], { key: "severity", descending: false }).map((f) => f.key), ["10055-4", "10035-1", "10109"]);
  assert.equal(sortApp([hsts, csp], { key: "urls", descending: false })[0], csp);
});

test("the CSV lists each URL and both counts", () => {
  const [, row] = appToCsv([csp]).split("\r\n");
  assert.ok(row!.includes('"2","5","https://precogly.test/ https://precogly.test/a"'));
});
