-- Log analysis results are inputs of the Mapper: staging.log_inventory, staging.log_flow (postgres_tables.md 2장, 7장).
-- Common columns of every staging table. job_id stays empty until ops.jobs exists (log_analysis still runs on NOTIFY).
-- payload is log_inventory.json / log_flow.json as they are.

CREATE TABLE IF NOT EXISTS staging.log_inventory (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id       uuid UNIQUE,
    -- what the run read: {"window": {"from", "to"}} (sade.window of the payload)
    source_ref   jsonb NOT NULL,
    rule_version text,
    parent_id    uuid,
    status       text NOT NULL CHECK (status IN ('running', 'done', 'failed')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    payload      jsonb NOT NULL
);

CREATE TABLE IF NOT EXISTS staging.log_flow (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id       uuid UNIQUE,
    source_ref   jsonb NOT NULL,
    rule_version text,
    -- the log_inventory row of the same analysis run
    parent_id    uuid REFERENCES staging.log_inventory (id) ON DELETE CASCADE,
    status       text NOT NULL CHECK (status IN ('running', 'done', 'failed')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    payload      jsonb NOT NULL
);

-- The Mapper and backend read the newest finished row.
CREATE INDEX IF NOT EXISTS log_inventory_latest ON staging.log_inventory (created_at DESC, id DESC) WHERE status = 'done';
CREATE INDEX IF NOT EXISTS log_flow_latest ON staging.log_flow (created_at DESC, id DESC) WHERE status = 'done';

-- 0002_log_results.sql put them in result.*; nothing reads those any more.
DROP TABLE IF EXISTS result.log_flow;
DROP TABLE IF EXISTS result.log_inventory;
