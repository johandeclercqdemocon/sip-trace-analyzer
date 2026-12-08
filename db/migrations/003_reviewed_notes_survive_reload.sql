-- Reviewed notes must survive a knowledge-base reload.
--
-- load_protocol.py used to TRUNCATE kb_note ... CASCADE. That removed the notes a
-- human had approved from kb_fact_candidate (they live only in kb_note), and the
-- CASCADE emptied kb_fact_candidate itself, pending candidates included, because
-- it references kb_note. `make load` silently threw away every review.
--
-- The loader now deletes only rows marked curated. Notes promoted by approve_fact
-- take the default, FALSE.
ALTER TABLE kb_note ADD COLUMN IF NOT EXISTS curated BOOLEAN NOT NULL DEFAULT FALSE;

-- Backfill: approve_fact writes source 'anthropic:<model> (reviewed)'; every other
-- row came from ingest/curated.py.
UPDATE kb_note SET curated = TRUE
WHERE source IS NULL OR source NOT LIKE 'anthropic:%';
