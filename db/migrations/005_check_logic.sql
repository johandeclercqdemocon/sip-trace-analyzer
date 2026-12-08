-- The check logic in the knowledge base, next to its description.
--
-- ingest/load_protocol.py copies every module of analyzer/checks/ into check_module
-- and each check's function into diagnostic_check at every load. The Python files
-- stay the master; analyze.py --from-db and kb.py run execute the database copy.
ALTER TABLE diagnostic_check ADD COLUMN IF NOT EXISTS logic_module TEXT;
ALTER TABLE diagnostic_check ADD COLUMN IF NOT EXISTS logic_function TEXT;
ALTER TABLE diagnostic_check ADD COLUMN IF NOT EXISTS logic_line INTEGER;
ALTER TABLE diagnostic_check ADD COLUMN IF NOT EXISTS logic_source TEXT;

CREATE TABLE IF NOT EXISTS check_module (
    name       TEXT PRIMARY KEY,
    path       TEXT NOT NULL,
    source     TEXT NOT NULL,
    sha256     TEXT NOT NULL,
    loaded_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
