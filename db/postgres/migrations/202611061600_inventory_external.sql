-- One external exposure verdict on result.inventory (postgres_tables.md 3장, mapping_rules.md 11장, v1.4).
-- Copied out of payload like the other search columns: sade.external.

ALTER TABLE result.inventory
    ADD COLUMN IF NOT EXISTS external text NOT NULL DEFAULT 'unknown' CHECK (external IN ('public', 'none', 'unknown'));

-- Rows written before this migration: take the value from payload when it has one.
UPDATE result.inventory SET external = payload ->> 'sade.external' WHERE payload ? 'sade.external';

-- The default only fills existing rows. New rows must say what the Mapper found.
ALTER TABLE result.inventory ALTER COLUMN external DROP DEFAULT;

-- Filter for GET /apis?external= and the /status exposed_apis count.
CREATE INDEX IF NOT EXISTS inventory_external ON result.inventory (run_id, external);
