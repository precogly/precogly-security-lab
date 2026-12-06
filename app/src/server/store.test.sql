-- Rows store.test.ts expects, loaded as the superuser after
-- terraform/findings-schema.sql.
ALTER ROLE lab_reader PASSWORD 'reader';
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
