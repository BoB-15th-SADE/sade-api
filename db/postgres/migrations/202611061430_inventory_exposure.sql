-- External exposure search columns on result.inventory (postgres_tables.md 3장, 11-06 v1.2; mapping_rules.md 11장).
-- Copied out of payload like the other search columns: sade.exposure, sade.reachable, sade.gateway_bypass.

ALTER TABLE result.inventory
    ADD COLUMN IF NOT EXISTS exposure       text NOT NULL DEFAULT 'unknown'
        CHECK (exposure IN ('public', 'partner', 'internal', 'unknown')),
    ADD COLUMN IF NOT EXISTS reachable      boolean,  -- null: nothing to judge from
    ADD COLUMN IF NOT EXISTS gateway_bypass boolean;  -- null: no gateway or no Clients call data

-- Rows written before this migration: take the values from payload when it has them.
UPDATE result.inventory SET
    exposure       = COALESCE(payload ->> 'sade.exposure', 'unknown'),
    reachable      = (payload ->> 'sade.reachable')::boolean,
    gateway_bypass = (payload ->> 'sade.gateway_bypass')::boolean
WHERE payload ?| ARRAY['sade.exposure', 'sade.reachable', 'sade.gateway_bypass'];

-- The default only fills existing rows. New rows must say what the Mapper found.
ALTER TABLE result.inventory ALTER COLUMN exposure DROP DEFAULT;

-- Filters for GET /apis?exposure=, reachable=, gateway_bypass=true.
CREATE INDEX IF NOT EXISTS inventory_exposure ON result.inventory (run_id, exposure);
CREATE INDEX IF NOT EXISTS inventory_reachable ON result.inventory (run_id, reachable);
CREATE INDEX IF NOT EXISTS inventory_gateway_bypass ON result.inventory (run_id) WHERE gateway_bypass;
