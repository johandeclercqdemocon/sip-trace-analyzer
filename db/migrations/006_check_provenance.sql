-- Where checks come from: the rule mining run, the reviews, and the candidate checks.
--
-- ingest/mine_rules.py fills mining_run and mining_rule at every load: which required
-- rules a capture can show, and why each one survived. ingest/candidates.py is the
-- record of the reviews of those rules; the loader copies it into review,
-- check_candidate and check_candidate_rule, linking each candidate to the rules it
-- rests on. All of it is rebuilt from git at every load, like the check catalog.
-- header_usage now covers every method whose RFC has an applicability table, so it
-- says which RFC and section each row comes from.

ALTER TABLE header_usage ADD COLUMN IF NOT EXISTS rfc_number INTEGER;
ALTER TABLE header_usage ADD COLUMN IF NOT EXISTS section TEXT;

CREATE TABLE IF NOT EXISTS mining_run (
    name          TEXT PRIMARY KEY,            -- e.g. observable-required
    description   TEXT NOT NULL,               -- the filter, in prose
    script        TEXT NOT NULL,               -- the script in git that computes it
    script_sha256 TEXT NOT NULL,
    sources_sha256 TEXT NOT NULL,              -- mine_rules.py + candidates.py + headertables.py
    funnel        JSONB NOT NULL,              -- [{step, remaining}] for the corpus as loaded
    loaded_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mining_rule (
    run_name      TEXT NOT NULL REFERENCES mining_run(name) ON DELETE CASCADE,
    rule_id       INTEGER NOT NULL REFERENCES normative_rule(id) ON DELETE CASCADE,
    signals       TEXT[] NOT NULL,             -- what a capture shows: method, response, sdp ...
    section_cited BOOLEAN NOT NULL,            -- a diagnostic_check already cites the section
    PRIMARY KEY (run_name, rule_id)
);

CREATE TABLE IF NOT EXISTS review (
    id         TEXT PRIMARY KEY,               -- e.g. 2026-12-08-observable-rules
    run_name   TEXT,                           -- the mining_run it read
    held_on    DATE NOT NULL,
    requested  TEXT NOT NULL,                  -- what was asked, in the asker's words
    scope      TEXT NOT NULL,                  -- what was read, in what order
    outcome    TEXT NOT NULL,
    counts     JSONB NOT NULL                  -- the funnel as it stood that day
);

CREATE TABLE IF NOT EXISTS check_candidate (
    id              TEXT PRIMARY KEY,          -- the proposed check id, FIX-..., EXCLUDED-...
    review_id       TEXT NOT NULL REFERENCES review(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL CHECK (kind IN ('new', 'fix', 'excluded')),
    tier            TEXT CHECK (tier IN ('A', 'B', 'C')),
    status          TEXT NOT NULL
                    CHECK (status IN ('proposed', 'accepted', 'implemented', 'rejected')),
    category        TEXT,
    severity        TEXT,
    title           TEXT NOT NULL,
    catches         TEXT NOT NULL,
    rationale       TEXT,
    false_positives TEXT,
    check_ids       TEXT[] NOT NULL DEFAULT '{}',   -- checks it became or changes
    decided_on      DATE,
    decision        TEXT
);

CREATE TABLE IF NOT EXISTS check_candidate_rule (
    candidate_id TEXT NOT NULL REFERENCES check_candidate(id) ON DELETE CASCADE,
    rfc_number   INTEGER NOT NULL,
    section      TEXT NOT NULL,
    quote        TEXT NOT NULL,                -- as written in ingest/candidates.py
    rule_id      INTEGER REFERENCES normative_rule(id) ON DELETE SET NULL,   -- found at load
    PRIMARY KEY (candidate_id, rfc_number, section, quote)
);

CREATE OR REPLACE VIEW v_candidate_rule AS
SELECT c.id AS candidate, c.status, c.tier,
       'RFC' || cr.rfc_number || ' §' || cr.section AS citation,
       n.keyword, coalesce(n.text, cr.quote) AS text, cr.rule_id IS NOT NULL AS resolved
FROM check_candidate c
JOIN check_candidate_rule cr ON cr.candidate_id = c.id
LEFT JOIN normative_rule n ON n.id = cr.rule_id;
