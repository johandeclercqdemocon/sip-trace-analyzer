-- SIP knowledge base: everything the trace-analysis bot needs to reason from.
-- Layer 1 (rfc, rfc_section, normative_rule) is mechanically extracted from RFC text.
-- Layer 2 (sip_method, response_code, header_field, header_usage, timer) is structured
--   protocol facts, part extracted / part curated.
-- Layer 3 (diagnostic_check) is the bot's failure-mode catalog, curated and RFC-cited.
-- Layer 4 (mining_run, review, check_candidate) records how the checks were found.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- ---------------------------------------------------------------- layer 1: source
CREATE TABLE rfc (
    number       INTEGER PRIMARY KEY,
    title        TEXT NOT NULL,
    published    TEXT,
    obsoletes    TEXT,
    obsoleted_by TEXT,
    relevance    TEXT,              -- why this RFC matters to trace analysis
    area         TEXT,              -- ingest/corpus.py AREAS: sdp, webrtc, pstn, ...
    local_path   TEXT NOT NULL,
    line_count   INTEGER
);

CREATE TABLE rfc_section (
    id           SERIAL PRIMARY KEY,
    rfc_number   INTEGER NOT NULL REFERENCES rfc(number) ON DELETE CASCADE,
    section      TEXT NOT NULL,     -- e.g. "17.1.1.2"
    title        TEXT NOT NULL,
    depth        INTEGER NOT NULL,
    start_line   INTEGER NOT NULL,
    end_line     INTEGER NOT NULL,
    body         TEXT NOT NULL,     -- de-paginated text
    UNIQUE (rfc_number, section)
);
CREATE INDEX rfc_section_body_fts ON rfc_section USING GIN (to_tsvector('english', body));
CREATE INDEX rfc_section_title_trgm ON rfc_section USING GIN (title gin_trgm_ops);

-- Every RFC 2119 normative statement, so a finding can always cite chapter and verse.
CREATE TABLE normative_rule (
    id           SERIAL PRIMARY KEY,
    rfc_number   INTEGER NOT NULL REFERENCES rfc(number) ON DELETE CASCADE,
    section      TEXT NOT NULL,
    section_title TEXT,
    keyword      TEXT NOT NULL,     -- MUST | MUST NOT | SHOULD | SHOULD NOT | MAY | REQUIRED | RECOMMENDED
    strength     TEXT NOT NULL,     -- required | recommended | optional
    text         TEXT NOT NULL,     -- the sentence
    line_no      INTEGER,
    topics       TEXT[] DEFAULT '{}'   -- ack, cancel, via, route, sdp, timer, ...
);
CREATE INDEX normative_rule_kw ON normative_rule (keyword);
CREATE INDEX normative_rule_topics ON normative_rule USING GIN (topics);
CREATE INDEX normative_rule_fts ON normative_rule USING GIN (to_tsvector('english', text));

-- ---------------------------------------------------------------- layer 2: protocol facts
CREATE TABLE sip_method (
    name            TEXT PRIMARY KEY,
    rfc_number      INTEGER REFERENCES rfc(number),   -- set only if in local corpus
    defining_rfc    TEXT,                             -- IANA reference, e.g. 'RFC3515'
    section         TEXT,
    summary         TEXT NOT NULL,
    creates_dialog  BOOLEAN NOT NULL DEFAULT FALSE,
    within_dialog   BOOLEAN NOT NULL DEFAULT FALSE,   -- may be sent inside a dialog
    target_refresh  BOOLEAN NOT NULL DEFAULT FALSE,
    is_invite_txn   BOOLEAN NOT NULL DEFAULT FALSE,
    ack_required    BOOLEAN NOT NULL DEFAULT FALSE,
    cancellable     BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE response_code (
    code               INTEGER PRIMARY KEY,
    class              INTEGER NOT NULL,
    name               TEXT NOT NULL,
    rfc_number         INTEGER REFERENCES rfc(number),
    defining_rfc       TEXT,
    section            TEXT,
    rfc_text           TEXT,          -- verbatim from the RFC
    is_final           BOOLEAN NOT NULL,
    terminates_dialog  BOOLEAN,       -- for an in-dialog request, does this kill the dialog
    -- curated diagnostic layer
    meaning            TEXT,          -- what it really tells you in a trace
    likely_causes      TEXT[] DEFAULT '{}',
    next_checks        TEXT[] DEFAULT '{}',
    who_emits          TEXT,          -- uas | proxy | registrar | either
    severity           TEXT           -- info | warning | error
);

CREATE TABLE header_field (
    name        TEXT PRIMARY KEY,
    compact     TEXT,
    rfc_number  INTEGER REFERENCES rfc(number),
    defining_rfc TEXT,
    section     TEXT,
    summary     TEXT,
    is_dialog_id BOOLEAN NOT NULL DEFAULT FALSE,
    is_routing   BOOLEAN NOT NULL DEFAULT FALSE
);

-- RFC 3261 Tables 2 and 3, machine-readable: which header is mandatory where.
CREATE TABLE header_usage (
    id          SERIAL PRIMARY KEY,
    header      TEXT NOT NULL REFERENCES header_field(name) ON DELETE CASCADE,
    applies_to  TEXT NOT NULL,   -- 'R' (request), 'r' (response), '2xx', '401', '300-699', ...
    method      TEXT NOT NULL,   -- ACK BYE CAN INV OPT REG
    requirement TEXT NOT NULL,   -- m | m* | o | c | t | * | -
    proxy_flags TEXT,            -- a d m r combination from the table
    rfc_number  INTEGER,         -- the RFC whose table the row comes from
    section     TEXT,            -- the section that introduces that table
    UNIQUE (header, applies_to, method)
);

CREATE TABLE timer (
    name        TEXT PRIMARY KEY,
    default_value TEXT NOT NULL,
    seconds     NUMERIC,          -- resolved with T1=0.5, T2=4, T4=5 where applicable
    rfc_number  INTEGER REFERENCES rfc(number),
    section     TEXT,
    meaning     TEXT NOT NULL,
    applies_to  TEXT,             -- uac | uas | proxy
    transport   TEXT              -- udp | any
);

-- ---------------------------------------------------------------- layer 3: the bot's rules
CREATE TABLE diagnostic_check (
    id           TEXT PRIMARY KEY,          -- e.g. SIP-ACK-MISSING
    category     TEXT NOT NULL,             -- signalling | media | routing | registration | nat | auth | timer | interop
    severity     TEXT NOT NULL,             -- critical | major | minor | info
    title        TEXT NOT NULL,
    symptom      TEXT NOT NULL,             -- what you see in the trace
    detection    TEXT NOT NULL,             -- how to detect it, plain language / pseudo-conditions
    root_causes  TEXT[] DEFAULT '{}',
    remediation  TEXT,
    rfc_refs     TEXT[] DEFAULT '{}',       -- e.g. {'3261#17.1.1.3','3261#13.2.2.4'}
    confidence   TEXT DEFAULT 'high',       -- how safely this can be auto-asserted
    -- The check's code, copied from analyzer/checks/ at every load (the files are the
    -- master). analyze.py --from-db and kb.py run execute the copy in check_module.
    logic_module   TEXT,                    -- check_module.name, e.g. signalling
    logic_function TEXT,
    logic_line     INTEGER,                 -- first line in the file
    logic_source   TEXT                     -- the function itself, for reading
);
CREATE INDEX diagnostic_check_cat ON diagnostic_check (category);

-- Every module of analyzer/checks/, as loaded: helpers and constants included, so the
-- database copy can run on its own. sha256 tells whether it still matches the code.
CREATE TABLE check_module (
    name       TEXT PRIMARY KEY,            -- base, signalling, media, webrtc ...
    path       TEXT NOT NULL,               -- analyzer/checks/<name>.py
    source     TEXT NOT NULL,
    sha256     TEXT NOT NULL,
    loaded_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------- layer 4: provenance
-- How checks are found: the mining run over the rules, the reviews of what it kept,
-- and every candidate check with the rules it rests on. Rebuilt from ingest/mine_rules.py
-- and ingest/candidates.py at every load.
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

-- Free-text notes that don't fit elsewhere (interop lore, vendor quirks).
-- Two kinds share this table: curated notes, regenerated from ingest/curated.py on
-- every load, and reviewed notes, promoted from kb_fact_candidate by a human. The
-- loader replaces only the curated ones; reviewed notes exist nowhere else.
CREATE TABLE kb_note (
    id          SERIAL PRIMARY KEY,
    topic       TEXT NOT NULL,
    note        TEXT NOT NULL,
    rfc_refs    TEXT[] DEFAULT '{}',
    source      TEXT,
    curated     BOOLEAN NOT NULL DEFAULT FALSE
);

-- ---------------------------------------------------------------- IANA registries
-- The registries as published (iana/*.xml), one row per record. They name every SDP
-- attribute, RTP header extension, SIP header parameter and event package, with its
-- reference, including the ones defined outside the RFCs (3GPP, ITU-T), whose
-- specifications cannot be bundled. Regenerated by ingest/load_iana.py.
CREATE TABLE iana_registry (
    id          TEXT PRIMARY KEY,      -- IANA's own id, e.g. sdp-att-field
    source      TEXT NOT NULL,         -- sdp-parameters | rtp-parameters | sip-parameters | sip-events
    title       TEXT NOT NULL
);

CREATE TABLE iana_entry (
    id          SERIAL PRIMARY KEY,
    registry    TEXT NOT NULL REFERENCES iana_registry(id) ON DELETE CASCADE,
    value       TEXT NOT NULL,         -- the registered name or value
    fields      JSONB NOT NULL,        -- every other field of the record
    rfc_refs    INTEGER[] DEFAULT '{}',
    other_refs  TEXT[] DEFAULT '{}'    -- 3GPP, ITU-T, drafts, URLs
);
CREATE INDEX iana_entry_registry ON iana_entry (registry);
CREATE INDEX iana_entry_value ON iana_entry (lower(value));

CREATE VIEW sdp_attribute AS
SELECT e.value AS name, e.fields->>'usage' AS usage, e.fields->>'mux' AS mux_category,
       e.rfc_refs, e.other_refs,
       ARRAY(SELECT r FROM unnest(e.rfc_refs) r WHERE r NOT IN (SELECT number FROM rfc))
           AS rfc_refs_not_in_corpus
FROM iana_entry e WHERE e.registry = 'sdp-att-field';

CREATE VIEW rtp_header_extension AS
SELECT e.value AS uri, e.fields->>'description' AS description, e.rfc_refs, e.other_refs
FROM iana_entry e
WHERE e.registry IN ('rtp-parameters-10', 'sdes-compact-header-extensions');

-- ---------------------------------------------------------------- uploaded traces
CREATE TABLE trace (
    id           SERIAL PRIMARY KEY,
    filename     TEXT NOT NULL,
    uploaded_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    size_bytes   BIGINT NOT NULL,
    sha256       TEXT NOT NULL,
    kind         TEXT NOT NULL,             -- pcap | text | ocom-html
    stored_path  TEXT NOT NULL,
    report       JSONB,                     -- the analyser's full output
    message_count   INTEGER DEFAULT 0,
    call_count      INTEGER DEFAULT 0,
    finding_count   INTEGER DEFAULT 0,
    worst_severity  TEXT,
    archived_at  TIMESTAMPTZ            -- cleared from the working list, not deleted
);
CREATE INDEX trace_uploaded ON trace (uploaded_at DESC);
CREATE INDEX trace_active ON trace (uploaded_at DESC) WHERE archived_at IS NULL;

-- ---------------------------------------------------------------- LLM quarantine
-- Everything Anthropic returns lands here first. Nothing reaches the curated
-- knowledge base until a human approves it AND its citations resolve.
CREATE TABLE consultation (
    id             SERIAL PRIMARY KEY,
    trace_id       INTEGER REFERENCES trace(id) ON DELETE CASCADE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    model          TEXT NOT NULL,
    served_by      TEXT,                    -- differs from model if a fallback answered
    question       TEXT,
    interpretation TEXT,                    -- the prose answer
    stop_reason    TEXT,
    input_tokens   INTEGER,
    output_tokens  INTEGER,
    cache_read_tokens     INTEGER,
    cache_creation_tokens INTEGER,
    error          TEXT
);

CREATE TABLE kb_fact_candidate (
    id              SERIAL PRIMARY KEY,
    consultation_id INTEGER NOT NULL REFERENCES consultation(id) ON DELETE CASCADE,
    topic           TEXT NOT NULL,
    fact            TEXT NOT NULL,
    rfc_refs        TEXT[] DEFAULT '{}',
    unresolved_refs TEXT[] DEFAULT '{}',    -- citations with no matching rfc_section
    citations_ok    BOOLEAN NOT NULL DEFAULT FALSE,
    status          TEXT NOT NULL DEFAULT 'pending',   -- pending | approved | rejected
    reviewed_at     TIMESTAMPTZ,
    kb_note_id      INTEGER REFERENCES kb_note(id) ON DELETE SET NULL
);
CREATE INDEX kb_fact_candidate_status ON kb_fact_candidate (status);

-- ---------------------------------------------------------------- convenience views
CREATE VIEW v_mandatory_headers AS
SELECT method, applies_to, array_agg(header ORDER BY header) AS headers
FROM header_usage
WHERE requirement IN ('m', 'm*')
GROUP BY method, applies_to;

CREATE VIEW v_rule_search AS
SELECT r.id, r.rfc_number, r.section, r.section_title, r.keyword, r.strength,
       r.topics, r.text,
       'RFC' || r.rfc_number || ' §' || r.section AS citation
FROM normative_rule r;
