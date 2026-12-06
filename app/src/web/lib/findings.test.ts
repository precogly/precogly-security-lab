import assert from "node:assert/strict";
import { test } from "node:test";
import type { RunFinding } from "../../shared/types.ts";
import { NO_FILTERS, applyFilters, filterExceptSeverity, sortFindings, toCsv } from "./findings.ts";

function finding(over: Partial<RunFinding>): RunFinding {
  return {
    vulnerability: "CVE-1", purl: "pkg:pypi/x@1", package: "x", version: "1",
    severity: "low", severitySource: null, status: "affected", fixedVersion: null,
    title: null, description: null, cvssScore: null, cvssVector: null, cvssSource: null,
    cwe: [], published: null, primaryUrl: null, refs: [], isNew: null,
    firstSeen: "2026-12-01T00:00:00.000Z", ...over,
  };
}

const pip = finding({ package: "pip", purl: "pkg:pypi/pip@25.0", severity: "medium", status: "fixed", fixedVersion: "25.3", isNew: true, cvssScore: 5.3 });
const tar = finding({ package: "tar", purl: "pkg:deb/debian/tar@1.35", severity: "low", isNew: false, title: "tar: path traversal" });
const old = finding({ package: "perl", purl: "pkg:deb/debian/perl@5", severity: "high", status: null });
const all = [pip, tar, old];

test("scope splits the base image's OS packages from the application's", () => {
  assert.deepEqual(applyFilters(all, { ...NO_FILTERS, scope: "app" }), [pip]);
  assert.deepEqual(applyFilters(all, { ...NO_FILTERS, scope: "base" }), [tar, old]);
});

test("a row with no stored status counts as no fix", () => {
  assert.deepEqual(applyFilters(all, { ...NO_FILTERS, fix: "available" }), [pip]);
  assert.deepEqual(applyFilters(all, { ...NO_FILTERS, fix: "none" }), [tar, old]);
});

test("search matches package, vulnerability and title, ignoring case", () => {
  assert.deepEqual(applyFilters(all, { ...NO_FILTERS, search: "TRAVERSAL" }), [tar]);
});

test("the severity filter is left out of the tiles' counts", () => {
  const filters = { ...NO_FILTERS, severities: new Set(["high"] as const) };
  assert.deepEqual(applyFilters(all, filters), [old]);
  assert.equal(filterExceptSeverity(all, filters).length, 3);
});

test("only new excludes unknown as well as old", () => {
  assert.deepEqual(applyFilters(all, { ...NO_FILTERS, onlyNew: true }), [pip]);
});

test("sorting by CVSS puts unscored rows last both ways", () => {
  const low = finding({ package: "low", cvssScore: 2.0 });
  const rows = [old, pip, low];
  const names = (d: boolean) => sortFindings(rows, { key: "cvss", descending: d }).map((f) => f.package);
  assert.deepEqual(names(false), ["pip", "low", "perl"]);
  assert.deepEqual(names(true), ["low", "pip", "perl"]);
});

test("sorting by severity breaks ties by package", () => {
  const names = sortFindings(all, { key: "severity", descending: false }).map((f) => f.package);
  assert.deepEqual(names, ["perl", "pip", "tar"]);
});

test("CSV quotes every field and doubles embedded quotes", () => {
  const csv = toCsv([finding({ title: 'say "hi", twice' })]);
  const [header, row] = csv.split("\r\n");
  assert.ok(header!.startsWith('"severity","vulnerability"'));
  assert.ok(row!.includes('"say ""hi"", twice"'));
  assert.ok(csv.endsWith("\r\n"));
});
