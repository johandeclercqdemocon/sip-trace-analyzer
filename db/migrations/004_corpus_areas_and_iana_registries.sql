-- A larger corpus: RFC areas and the IANA registries.
--
-- rfc.area groups the corpus (ingest/corpus.py AREAS). The IANA tables hold the SIP,
-- SDP, RTP and event-package registries as published, so every SDP attribute and RTP
-- header extension is known with its reference, even where the defining document is
-- not an RFC. Both are filled by the loaders; nothing here is hand-entered.
ALTER TABLE rfc ADD COLUMN IF NOT EXISTS area TEXT;

CREATE TABLE IF NOT EXISTS iana_registry (
    id          TEXT PRIMARY KEY,      -- IANA's own id, e.g. sdp-att-field
    source      TEXT NOT NULL,         -- sdp-parameters | rtp-parameters | sip-parameters | sip-events
    title       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS iana_entry (
    id          SERIAL PRIMARY KEY,
    registry    TEXT NOT NULL REFERENCES iana_registry(id) ON DELETE CASCADE,
    value       TEXT NOT NULL,         -- the registered name or value
    fields      JSONB NOT NULL,        -- every other field of the record
    rfc_refs    INTEGER[] DEFAULT '{}',
    other_refs  TEXT[] DEFAULT '{}'    -- 3GPP, ITU-T, drafts, URLs
);
CREATE INDEX IF NOT EXISTS iana_entry_registry ON iana_entry (registry);
CREATE INDEX IF NOT EXISTS iana_entry_value ON iana_entry (lower(value));

CREATE OR REPLACE VIEW sdp_attribute AS
SELECT e.value AS name, e.fields->>'usage' AS usage, e.fields->>'mux' AS mux_category,
       e.rfc_refs, e.other_refs,
       ARRAY(SELECT r FROM unnest(e.rfc_refs) r WHERE r NOT IN (SELECT number FROM rfc))
           AS rfc_refs_not_in_corpus
FROM iana_entry e WHERE e.registry = 'sdp-att-field';

CREATE OR REPLACE VIEW rtp_header_extension AS
SELECT e.value AS uri, e.fields->>'description' AS description, e.rfc_refs, e.other_refs
FROM iana_entry e
WHERE e.registry IN ('rtp-parameters-10', 'sdes-compact-header-extensions');
