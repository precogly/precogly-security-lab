-- The findings store's tables, and the role `lab` writes with. Applied by the
-- findings box at every boot, so every statement is idempotent. A change to a
-- table that already exists is not applied by IF NOT EXISTS; it needs its own
-- ALTER here.

CREATE TABLE IF NOT EXISTS scan (
    run_id       text        NOT NULL,
    job          text        NOT NULL,
    precogly_sha text        NOT NULL,
    tool         text        NOT NULL,
    started      timestamptz NOT NULL,
    finished     timestamptz NOT NULL,
    PRIMARY KEY (run_id, job)
);

-- One row per (vulnerability, package) in one job's report. A finding is
-- matched across runs by (vulnerability, purl).
CREATE TABLE IF NOT EXISTS finding (
    run_id          text NOT NULL,
    job             text NOT NULL,
    vulnerability   text NOT NULL,
    purl            text NOT NULL,
    package         text NOT NULL,
    version         text NOT NULL,
    severity        text NOT NULL
        CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
    -- NULL when no source rated the vulnerability.
    severity_source text,
    PRIMARY KEY (run_id, job, vulnerability, purl),
    FOREIGN KEY (run_id, job) REFERENCES scan
);

-- What explains a finding, from Trivy's report (docs/design.md, D20). NULL in
-- rows stored before these columns existed. The statuses are trivy-db's
-- (pkg/types/status.go at d5a79a8).
ALTER TABLE finding
    ADD COLUMN IF NOT EXISTS status text CHECK (status IN (
        'unknown', 'not_affected', 'affected', 'fixed', 'under_investigation',
        'will_not_fix', 'fix_deferred', 'end_of_life')),
    ADD COLUMN IF NOT EXISTS fixed_version text,
    ADD COLUMN IF NOT EXISTS title         text,
    ADD COLUMN IF NOT EXISTS description   text,
    -- One source's CVSS v3, and which: NVD first, then GHSA, then Red Hat.
    ADD COLUMN IF NOT EXISTS cvss_score    numeric(3, 1),
    ADD COLUMN IF NOT EXISTS cvss_vector   text,
    ADD COLUMN IF NOT EXISTS cvss_source   text,
    ADD COLUMN IF NOT EXISTS cwe           text[],
    ADD COLUMN IF NOT EXISTS published     timestamptz,
    ADD COLUMN IF NOT EXISTS primary_url   text,
    ADD COLUMN IF NOT EXISTS refs          text[];

-- Where a vulnerable package came from (docs/design.md, "The findings store",
-- item 9). NULL in rows stored before the column existed.
ALTER TABLE finding
    ADD COLUMN IF NOT EXISTS origin text
        CHECK (origin IN ('base', 'dockerfile', 'dependency'));

-- The scanner box logs in as lab_writer. It runs untrusted code, so the role
-- can add rows and do nothing else: no SELECT, UPDATE or DELETE, so a
-- compromised scanner cannot read or rewrite what earlier runs stored.
DO $$
BEGIN
    CREATE ROLE lab_writer LOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END
$$;
GRANT INSERT ON scan, finding TO lab_writer;

-- The findings app logs in as lab_reader. It serves anyone Access lets in, so
-- it can read and nothing else.
DO $$
BEGIN
    CREATE ROLE lab_reader LOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END
$$;
GRANT SELECT ON scan, finding TO lab_reader;
