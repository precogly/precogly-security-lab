import assert from "node:assert/strict";
import { test } from "node:test";
import type { RunCodeFinding } from "../../shared/types.ts";
import { NO_CODE_FILTERS, applyCodeFilters, codeToCsv, location, shortRule, sortCode } from "./code.ts";

function finding(over: Partial<RunCodeFinding>): RunCodeFinding {
  return {
    key: "k", rule: "python.flask.security.open-redirect", path: "backend/views.py",
    startLine: 40, endLine: 40, severity: "medium", message: "redirect", title: null,
    code: null, cwe: [], owasp: [], refs: [], isNew: null,
    firstSeen: "2026-12-01T00:00:00.000Z", ...over,
  };
}

const redirect = finding({ key: "a", isNew: true });
const user = finding({ key: "b", rule: "DS-0002", path: "backend/Dockerfile", startLine: null, endLine: null, severity: "high", message: "no USER" });
const regexp = finding({ key: "c", rule: "js.detect-non-literal-regexp", path: "frontend/a.ts", startLine: 5, endLine: 9, severity: "medium", isNew: false });

test("a rule's last dotted part names it; Trivy's IDs have none", () => {
  assert.equal(shortRule(redirect.rule), "open-redirect");
  assert.equal(shortRule("DS-0002"), "DS-0002");
});

test("a location is the path, then the line or the range", () => {
  assert.equal(location(redirect), "backend/views.py:40");
  assert.equal(location(regexp), "frontend/a.ts:5-9");
  assert.equal(location(user), "backend/Dockerfile");
});

test("search matches rule, path and message", () => {
  const all = [redirect, user, regexp];
  assert.deepEqual(applyCodeFilters(all, { ...NO_CODE_FILTERS, search: "dockerfile" }), [user]);
  assert.deepEqual(applyCodeFilters(all, { ...NO_CODE_FILTERS, search: "REGEXP" }), [regexp]);
  assert.deepEqual(applyCodeFilters(all, { ...NO_CODE_FILTERS, onlyNew: true }), [redirect]);
});

test("worst first, then by location", () => {
  const sorted = sortCode([regexp, redirect, user], { key: "severity", descending: false });
  assert.deepEqual(sorted.map((f) => f.key), ["b", "a", "c"]);
});

test("the CSV keeps whole-file findings' empty lines", () => {
  const [, row] = codeToCsv([user]).split("\r\n");
  assert.equal(row, '"high","DS-0002","backend/Dockerfile","","","no USER","","","",' + '"2026-12-01T00:00:00.000Z"');
});
