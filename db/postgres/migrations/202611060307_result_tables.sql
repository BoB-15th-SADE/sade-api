-- Result tables (docs/contracts/postgres_tables.md 3장). Only the Mapper writes them; the backend reads them.
-- result.finding is 2차 이후 and is not created here.

-- pg_trgm backs substring search on path_template (GET /apis?q=).
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE IF NOT EXISTS result.run (
    run_id           text PRIMARY KEY,
    -- staging rows the run read, per source: {"code": {"id": ..., "source_ref": ...}, "spec": {...}, "log": {...}}
    inputs           jsonb NOT NULL DEFAULT '{}'::jsonb,
    rule_version     text,
    settings_version text,
    -- log processing window: {"start": <datetime>, "end": <datetime>}
    log_window       jsonb,
    status           text NOT NULL CHECK (status IN ('running', 'done', 'failed')),
    is_latest        boolean NOT NULL DEFAULT false,
    started_at       timestamptz NOT NULL DEFAULT now(),
    finished_at      timestamptz,
    CHECK (status <> 'done' OR finished_at IS NOT NULL),
    CHECK (NOT is_latest OR status = 'done')
);

-- At most one latest run. The Mapper switches it in the same transaction that stores the results.
CREATE UNIQUE INDEX IF NOT EXISTS run_one_latest ON result.run (is_latest) WHERE is_latest;

-- One API per row. Search columns are copied out of payload (result_inventory.json sade.apis element, sade. names).
CREATE TABLE IF NOT EXISTS result.inventory (
    run_id        text NOT NULL REFERENCES result.run (run_id) ON DELETE CASCADE,
    api_key       text NOT NULL,
    service       text NOT NULL,
    method        text NOT NULL,
    path_template text NOT NULL,
    status        text NOT NULL CHECK (status IN ('documented', 'not_in_spec', 'shadow', 'unknown')),
    has_sensitive boolean NOT NULL,
    calls         bigint NOT NULL DEFAULT 0,
    last_seen     timestamptz,
    payload       jsonb NOT NULL,
    PRIMARY KEY (run_id, api_key)
);

-- Sort orders (api.md 3장), each ending with api_key so keyset pages never skip or repeat rows.
CREATE INDEX IF NOT EXISTS inventory_sort_path ON result.inventory (run_id, path_template, api_key);
CREATE INDEX IF NOT EXISTS inventory_sort_calls ON result.inventory (run_id, calls DESC, api_key);
CREATE INDEX IF NOT EXISTS inventory_sort_last_seen ON result.inventory (run_id, last_seen DESC NULLS LAST, api_key);
-- Filters.
CREATE INDEX IF NOT EXISTS inventory_service ON result.inventory (run_id, service);
CREATE INDEX IF NOT EXISTS inventory_method ON result.inventory (run_id, method);
CREATE INDEX IF NOT EXISTS inventory_status ON result.inventory (run_id, status);
CREATE INDEX IF NOT EXISTS inventory_sensitive ON result.inventory (run_id, has_sensitive);
CREATE INDEX IF NOT EXISTS inventory_source_code ON result.inventory (run_id) WHERE (payload -> 'sade.sources' ->> 'code')::boolean;
CREATE INDEX IF NOT EXISTS inventory_source_spec ON result.inventory (run_id) WHERE (payload -> 'sade.sources' ->> 'spec')::boolean;
CREATE INDEX IF NOT EXISTS inventory_source_log ON result.inventory (run_id) WHERE (payload -> 'sade.sources' ->> 'log')::boolean;
CREATE INDEX IF NOT EXISTS inventory_path_trgm ON result.inventory USING gin (path_template gin_trgm_ops);

-- One service per row. payload = result_inventory.json sade.services element.
CREATE TABLE IF NOT EXISTS result.service (
    run_id  text NOT NULL REFERENCES result.run (run_id) ON DELETE CASCADE,
    service text NOT NULL,
    payload jsonb NOT NULL,
    PRIMARY KEY (run_id, service)
);

-- One graph per run. payload = result_flow.json (nodes, edges, unresolved, layers).
CREATE TABLE IF NOT EXISTS result.flow (
    run_id  text PRIMARY KEY REFERENCES result.run (run_id) ON DELETE CASCADE,
    payload jsonb NOT NULL
);

COMMENT ON TABLE result.run IS 'One Mapper run. The backend reads the latest done run by default';
COMMENT ON TABLE result.inventory IS 'One API per row for GET /apis and /apis/{api_ref}';
COMMENT ON TABLE result.service IS 'One service per row for GET /services';
COMMENT ON TABLE result.flow IS 'Flow graph per run for GET /flow';
