-- Rows store.test.ts expects, loaded as the superuser after
-- terraform/findings-schema.sql.
ALTER ROLE lab_reader PASSWORD 'reader';
INSERT INTO scan VALUES
  ('20261206T054121Z-891a2d7', 'trivy-backend', '891a2d7aaaa', 'trivy',
   '2026-12-06T05:41:21Z', '2026-12-06T05:42:00Z'),
  ('20261205T010000Z-1111111', 'trivy-backend', '1111111bbbb', 'trivy',
   '2026-12-05T01:00:00Z', '2026-12-05T01:01:00Z');
INSERT INTO finding VALUES
  ('20261206T054121Z-891a2d7', 'trivy-backend', 'CVE-2024-1', 'pkg:pypi/django@4.2.0', 'django', '4.2.0', 'low', 'nvd'),
  ('20261206T054121Z-891a2d7', 'trivy-backend', 'GHSA-xxxx', 'pkg:pypi/requests@2.0', 'requests', '2.0', 'critical', 'ghsa'),
  ('20261206T054121Z-891a2d7', 'trivy-backend', 'CVE-2024-2', 'pkg:deb/debian/openssl@3', 'openssl', '3', 'unknown', NULL),
  ('20261206T054121Z-891a2d7', 'trivy-backend', 'CVE-2024-3', 'pkg:pypi/aiohttp@3', 'aiohttp', '3', 'high', 'nvd');
