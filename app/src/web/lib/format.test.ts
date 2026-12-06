import assert from "node:assert/strict";
import { test } from "node:test";
import { ecosystem, formatTime, isWebUrl } from "./format.ts";

test("only http and https references become links", () => {
  assert.ok(isWebUrl("https://nvd.nist.gov/vuln/detail/CVE-2025-8869"));
  assert.ok(isWebUrl("http://example.org/"));
  assert.ok(!isWebUrl("javascript:alert(1)"));
  assert.ok(!isWebUrl("JaVaScRiPt:alert(1)"));
  assert.ok(!isWebUrl("data:text/html,<script>alert(1)</script>"));
  assert.ok(!isWebUrl("not a url"));
});

test("times are written in UTC and say so", () => {
  assert.equal(formatTime("2026-12-06T05:54:09.000Z"), "6 Dec, 05:54 UTC");
});

test("ecosystem is the purl's type", () => {
  assert.equal(ecosystem("pkg:deb/debian/tar@1.35"), "deb");
  assert.equal(ecosystem("not a purl"), "");
});
