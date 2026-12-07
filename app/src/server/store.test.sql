-- Rows store.test.ts expects, loaded as the superuser after
-- terraform/findings-schema.sql. It clears what it fills, so loading it again
-- resets the store; store.test.ts does that before each run.
ALTER ROLE lab_reader PASSWORD 'reader';
DELETE FROM app_finding;
DELETE FROM code_finding;
DELETE FROM finding;
DELETE FROM scan;
INSERT INTO scan VALUES
  ('20261206T054121Z-891a2d7', 'trivy-backend', '891a2d7aaaa', 'trivy',
   '2026-12-06T05:41:21Z', '2026-12-06T05:42:00Z'),
  ('20261205T010000Z-1111111', 'trivy-backend', '1111111bbbb', 'trivy',
   '2026-12-05T01:00:00Z', '2026-12-05T01:01:00Z');

-- The newer run. django's row has every detail column; the others are as stored
-- before those columns existed, with them NULL.
INSERT INTO finding (run_id, job, vulnerability, purl, package, version, severity,
                     severity_source, status, fixed_version, title, cvss_score,
                     cvss_source, cwe, published, refs, origin) VALUES
  ('20261206T054121Z-891a2d7', 'trivy-backend', 'CVE-2024-1', 'pkg:pypi/django@4.2.0',
   'django', '4.2.0', 'low', 'nvd', 'fixed', '4.2.1', 'SQL injection', 7.5, 'nvd',
   '{CWE-89}', '2024-01-02T03:04:05Z', '{"https://example.org/a,b"}', 'dependency');
INSERT INTO finding (run_id, job, vulnerability, purl, package, version, severity,
                     severity_source) VALUES
  ('20261206T054121Z-891a2d7', 'trivy-backend', 'GHSA-xxxx', 'pkg:pypi/requests@2.0', 'requests', '2.0', 'critical', 'ghsa'),
  ('20261206T054121Z-891a2d7', 'trivy-backend', 'CVE-2024-2', 'pkg:deb/debian/openssl@3', 'openssl', '3', 'unknown', NULL),
  ('20261206T054121Z-891a2d7', 'trivy-backend', 'CVE-2024-3', 'pkg:pypi/aiohttp@3', 'aiohttp', '3', 'high', 'nvd');

-- The older run: django's CVE at an older version, the same finding after an
-- upgrade that did not fix it; and flask's, gone from the newer run.
INSERT INTO finding (run_id, job, vulnerability, purl, package, version, severity,
                     severity_source) VALUES
  ('20261205T010000Z-1111111', 'trivy-backend', 'CVE-2024-1', 'pkg:pypi/django@4.1.0', 'django', '4.1.0', 'low', 'nvd'),
  ('20261205T010000Z-1111111', 'trivy-backend', 'CVE-2023-9', 'pkg:pypi/flask@1.0', 'flask', '1.0', 'medium', 'nvd');

-- Two semgrep runs. k-moved is the same finding at another line; k-new is only
-- in the newer run, k-gone only in the older; k-file is about a whole file.
INSERT INTO scan VALUES
  ('20261206T190409Z-27d8ae2', 'semgrep', '27d8ae2aaaa', 'semgrep',
   '2026-12-06T19:04:09Z', '2026-12-06T19:06:00Z'),
  ('20261205T020000Z-1111111', 'semgrep', '1111111bbbb', 'semgrep',
   '2026-12-05T02:00:00Z', '2026-12-05T02:02:00Z');
INSERT INTO code_finding (run_id, job, key, rule, path, start_line, end_line,
                          severity, message, cwe) VALUES
  ('20261206T190409Z-27d8ae2', 'semgrep', 'k-moved', 'open-redirect', 'backend/views.py', 40, 41, 'high', 'redirect', '{CWE-601}'),
  ('20261206T190409Z-27d8ae2', 'semgrep', 'k-new', 'missing-user', 'backend/Dockerfile', 70, 70, 'medium', 'no USER', '{}'),
  ('20261206T190409Z-27d8ae2', 'semgrep', 'k-file', 'DS-0026', 'frontend/Dockerfile', NULL, NULL, 'low', 'no HEALTHCHECK', '{}'),
  ('20261205T020000Z-1111111', 'semgrep', 'k-moved', 'open-redirect', 'backend/views.py', 30, 31, 'high', 'redirect', '{CWE-601}'),
  ('20261205T020000Z-1111111', 'semgrep', 'k-file', 'DS-0026', 'frontend/Dockerfile', NULL, NULL, 'low', 'no HEALTHCHECK', '{}'),
  ('20261205T020000Z-1111111', 'semgrep', 'k-gone', 'non-literal-regexp', 'frontend/a.ts', 5, 5, 'medium', 'regexp', '{}');

-- Two zap-baseline runs. 10055-4 is raised on fewer pages in the newer run,
-- 10109 is new and informational, and 10021 is gone.
INSERT INTO scan VALUES
  ('20261206T220606Z-27d8ae2', 'zap-baseline', '27d8ae2aaaa', 'zap',
   '2026-12-06T22:06:06Z', '2026-12-06T22:08:18Z'),
  ('20261205T030000Z-1111111', 'zap-baseline', '1111111bbbb', 'zap',
   '2026-12-05T03:00:00Z', '2026-12-05T03:02:00Z');
INSERT INTO app_finding (run_id, job, key, rule, title, severity, confidence,
                         description, urls, cwe) VALUES
  ('20261206T220606Z-27d8ae2', 'zap-baseline', '10055-4', '10055-4', 'CSP: Wildcard Directive',
   'medium', 'high', 'A directive allows any source.',
   '{https://precogly.test/,https://precogly.test/a,https://precogly.test/b}', '{CWE-693}'),
  ('20261206T220606Z-27d8ae2', 'zap-baseline', '10109', '10109', 'Modern Web Application',
   'info', 'medium', NULL, '{https://precogly.test/}', '{}'),
  ('20261205T030000Z-1111111', 'zap-baseline', '10055-4', '10055-4', 'CSP: Wildcard Directive',
   'medium', 'high', 'A directive allows any source.',
   '{https://precogly.test/,https://precogly.test/a,https://precogly.test/b,https://precogly.test/c,https://precogly.test/d}',
   '{CWE-693}'),
  ('20261205T030000Z-1111111', 'zap-baseline', '10021', '10021', 'X-Content-Type-Options Header Missing',
   'low', 'medium', NULL, '{https://precogly.test/}', '{CWE-693}');

-- The jobs lab worker would publish, and one finished request with its events:
-- semgrep stored, zap-baseline failed. Inserted out of order, to check they are
-- read in file order.
DELETE FROM run_event;
DELETE FROM run_request;
WITH earlier AS (
  INSERT INTO run_request (jobs, requested_by, requested_at, status, started_at,
                           finished_at, nonce, run_id, ok)
  VALUES ('{semgrep,zap-baseline}', 'earlier@example.com', '2026-12-06T21:00:00Z',
          'finished', '2026-12-06T21:00:05Z', '2026-12-06T21:04:00Z', 'n0',
          '20261206T210005Z-27d8ae2', false)
  RETURNING id
)
INSERT INTO run_event (request_id, seq, event)
SELECT id, seq, event::jsonb FROM earlier, (VALUES
  (3, '{"type": "job_finished", "job": "semgrep", "status": "ok", "stored": 32}'),
  (0, '{"type": "version", "events": 2}'),
  (1, '{"type": "run", "run": "20261206T210005Z-27d8ae2", "jobs": ["semgrep", "zap-baseline"]}'),
  (2, '{"type": "job_started", "job": "semgrep"}'),
  (4, '{"type": "job_started", "job": "zap-baseline"}'),
  (5, '{"type": "job_finished", "job": "zap-baseline", "status": "failed", "stored": null}'),
  (6, '{"type": "run_finished", "ok": false}')
) AS e (seq, event);
DELETE FROM lab_job;
-- zap-baseline has no tool, as from a worker older than the column.
INSERT INTO lab_job (name, stores, title, tool, section) VALUES
  ('semgrep', 'code', 'Source', 'Semgrep', 'code'),
  ('trivy-backend', 'package', 'Backend image', 'Trivy', 'image'),
  ('zap-baseline', 'app', 'Site', NULL, 'app');
