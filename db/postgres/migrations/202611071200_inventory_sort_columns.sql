-- Inventory sort and filter columns on result.inventory (postgres_tables.md 3장, api.md 3장 /apis, v1.6).
-- Copied out of payload like the other search columns:
--   auth_summary    = sade.access.auth_summary (mapping_rules.md 7장)
--   sensitive_count = number of sade.sensitive_labels (sort only)
--   base_url        = url of the first sade.base_urls entry, null when there is none (sort only)

ALTER TABLE result.inventory
    ADD COLUMN IF NOT EXISTS auth_summary text NOT NULL DEFAULT 'unknown'
        CHECK (auth_summary IN ('required', 'none', 'mismatch', 'unknown')),
    ADD COLUMN IF NOT EXISTS sensitive_count integer NOT NULL DEFAULT 0 CHECK (sensitive_count >= 0),
    ADD COLUMN IF NOT EXISTS base_url text;

-- Rows written before this migration: take the values from payload when it has them.
UPDATE result.inventory SET auth_summary = payload -> 'sade.access' ->> 'auth_summary'
    WHERE payload -> 'sade.access' ->> 'auth_summary' IN ('required', 'none', 'mismatch', 'unknown');
UPDATE result.inventory SET sensitive_count = jsonb_array_length(payload -> 'sade.sensitive_labels')
    WHERE jsonb_typeof(payload -> 'sade.sensitive_labels') = 'array';
UPDATE result.inventory SET base_url = payload -> 'sade.base_urls' -> 0 ->> 'url'
    WHERE jsonb_typeof(payload -> 'sade.base_urls') = 'array';

-- The defaults only fill existing rows. New rows must say what the Mapper found.
ALTER TABLE result.inventory ALTER COLUMN auth_summary DROP DEFAULT, ALTER COLUMN sensitive_count DROP DEFAULT;

-- Filter for GET /apis?auth=. The new sorts order by expressions (missing values last), so they sort one
-- run's rows without an index.
CREATE INDEX IF NOT EXISTS inventory_auth_summary ON result.inventory (run_id, auth_summary);
