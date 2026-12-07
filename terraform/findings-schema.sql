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

-- One row per rule matched at a place in Precogly's repository, from Semgrep
-- or `trivy config` (docs/design.md, "Code findings"). `key` is the finding's
-- identity across runs, computed by lab from the rule, path and matched code.
CREATE TABLE IF NOT EXISTS code_finding (
    run_id     text NOT NULL,
    job        text NOT NULL,
    key        text NOT NULL,
    rule       text NOT NULL,
    path       text NOT NULL,
    -- NULL for a finding about a whole file.
    start_line integer,
    end_line   integer,
    severity   text NOT NULL
        CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
    message    text NOT NULL,
    title      text,
    code       text,
    cwe        text[] NOT NULL DEFAULT '{}',
    owasp      text[] NOT NULL DEFAULT '{}',
    refs       text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (run_id, job, key),
    FOREIGN KEY (run_id, job) REFERENCES scan
);

-- One row per alert ZAP raised against the running Precogly (docs/design.md,
-- "App findings"). `key` is the alert's alertRef, its identity across runs;
-- `urls` lists the pages it was raised on.
CREATE TABLE IF NOT EXISTS app_finding (
    run_id      text NOT NULL,
    job         text NOT NULL,
    key         text NOT NULL,
    rule        text NOT NULL,
    title       text NOT NULL,
    severity    text NOT NULL
        CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')),
    -- NULL when the tool gives no confidence.
    confidence  text
        CHECK (confidence IN ('false positive', 'low', 'medium', 'high', 'confirmed')),
    description text,
    solution    text,
    other_info  text,
    urls        text[] NOT NULL DEFAULT '{}',
    -- One instance's parameter and evidence, as an example of the rest.
    param       text,
    evidence    text,
    cwe         text[] NOT NULL DEFAULT '{}',
    refs        text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (run_id, job, key),
    FOREIGN KEY (run_id, job) REFERENCES scan
);

-- `info`, ZAP's informational level, is a severity in every table so the app
-- handles one list. The checks above were created without it; Postgres named
-- them <table>_severity_check.
ALTER TABLE finding DROP CONSTRAINT IF EXISTS finding_severity_check,
    ADD CONSTRAINT finding_severity_check
    CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown'));
ALTER TABLE code_finding DROP CONSTRAINT IF EXISTS code_finding_severity_check,
    ADD CONSTRAINT code_finding_severity_check
    CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown'));

-- A run someone asked for in the findings app. The app inserts it; `lab worker`
-- on the scanner box claims it and records how it went (docs/design.md,
-- "Starting a run").
CREATE TABLE IF NOT EXISTS run_request (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    jobs         text[]      NOT NULL CHECK (cardinality(jobs) BETWEEN 1 AND 50),
    requested_by text        NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT now(),
    status       text        NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued', 'running', 'finished', 'failed')),
    started_at   timestamptz,
    finished_at  timestamptz,
    -- Names the run's events file on the scanner box, so a restarted worker can
    -- find the run it started.
    nonce        text,
    run_id       text,
    ok           boolean,
    error        text
);

-- One queued request at a time: a run takes the instance's commit when it
-- starts, so a second request queued behind the first would mostly repeat it.
-- The app reports the unique violation as "a run is already queued".
CREATE UNIQUE INDEX IF NOT EXISTS run_request_one_queued
    ON run_request ((true)) WHERE status = 'queued';

-- The jobs the installed `lab` can run, as `lab worker` found them when it
-- started. `stores` is null for a job whose report is not stored.
CREATE TABLE IF NOT EXISTS lab_job (
    name   text PRIMARY KEY,
    stores text CHECK (stores IN ('package', 'code'))
);
-- `app` came with app_finding; the check above was created without it.
ALTER TABLE lab_job DROP CONSTRAINT IF EXISTS lab_job_stores_check,
    ADD CONSTRAINT lab_job_stores_check
    CHECK (stores IN ('package', 'code', 'app'));
-- How the app labels each job and groups its tab, from the job's definition.
ALTER TABLE lab_job ADD COLUMN IF NOT EXISTS title text;
-- The scanner that runs the job ("Trivy"), from its definition. Null from a
-- worker older than the column.
ALTER TABLE lab_job ADD COLUMN IF NOT EXISTS tool text;
ALTER TABLE lab_job ADD COLUMN IF NOT EXISTS section text;
-- `iac` came after the column; the check is replaced so an existing store
-- accepts it too.
ALTER TABLE lab_job DROP CONSTRAINT IF EXISTS lab_job_section_check,
    ADD CONSTRAINT lab_job_section_check
    CHECK (section IN ('image', 'code', 'iac', 'app'));

-- A requested run's events, as `lab run --events` wrote them (lab.events), one
-- row per line of the file: the app shows each job's progress from them. The
-- worker resends lines it may have sent before a restart, and the key turns
-- those into no-ops (ON CONFLICT DO NOTHING).
CREATE TABLE IF NOT EXISTS run_event (
    request_id bigint NOT NULL REFERENCES run_request (id),
    seq        integer NOT NULL CHECK (seq >= 0),
    event      jsonb   NOT NULL CHECK (jsonb_typeof(event) = 'object'),
    PRIMARY KEY (request_id, seq)
);

-- The scanner box logs in as lab_writer. It runs untrusted code, so the role
-- can add rows and do nothing else: no SELECT, UPDATE or DELETE, so a
-- compromised scanner cannot read or rewrite what earlier runs stored.
DO $$
BEGIN
    CREATE ROLE lab_writer LOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END
$$;
GRANT INSERT ON scan, finding, code_finding, app_finding TO lab_writer;
-- `lab worker` claims requests and records their outcome, and publishes its jobs.
GRANT SELECT, UPDATE (status, started_at, finished_at, nonce, run_id, ok, error)
    ON run_request TO lab_writer;
GRANT INSERT, DELETE ON lab_job TO lab_writer;
GRANT INSERT ON run_event TO lab_writer;

-- The findings app logs in as lab_reader. It serves anyone Access lets in, so
-- it can read, and add a run request, and nothing else.
DO $$
BEGIN
    CREATE ROLE lab_reader LOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END
$$;
GRANT SELECT ON scan, finding, code_finding, app_finding, run_request, lab_job,
    run_event TO lab_reader;
-- The one write: asking for a run. The status columns stay the worker's.
GRANT INSERT (jobs, requested_by) ON run_request TO lab_reader;
