-- Inputs and classification are Mapper INPUTS (postgres_tables.md chapter 2).
-- Only the Mapper writes result.*.
CREATE TABLE IF NOT EXISTS staging.code_inventory (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id uuid UNIQUE,
    source_ref jsonb NOT NULL,
    rule_version text,
    parent_id uuid,
    status text NOT NULL CHECK (status = 'scanned'),
    created_at timestamptz NOT NULL DEFAULT now(),
    payload jsonb NOT NULL,
    scan_id text NOT NULL,
    "commit" text,
    scan_status text NOT NULL CHECK (scan_status IN ('completed', 'partial', 'failed'))
);
CREATE TABLE IF NOT EXISTS staging.code_flow (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id uuid UNIQUE,
    source_ref jsonb NOT NULL,
    rule_version text,
    parent_id uuid NOT NULL UNIQUE REFERENCES staging.code_inventory(id) ON DELETE CASCADE,
    status text NOT NULL CHECK (status = 'scanned'),
    created_at timestamptz NOT NULL DEFAULT now(),
    payload jsonb NOT NULL,
    scan_id text NOT NULL,
    "commit" text,
    scan_status text NOT NULL CHECK (scan_status IN ('completed', 'partial', 'failed'))
);
CREATE TABLE IF NOT EXISTS staging.openapi_spec (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id uuid,
    source_ref jsonb NOT NULL,
    rule_version text,
    parent_id uuid REFERENCES staging.code_inventory(id) ON DELETE CASCADE,
    status text NOT NULL CHECK (status = 'scanned'),
    created_at timestamptz NOT NULL DEFAULT now(),
    payload jsonb NOT NULL,
    source text NOT NULL CHECK (source IN ('generated', 'upload')),
    service text NOT NULL,
    scan_id text,
    "commit" text,
    scan_status text CHECK (scan_status IN ('completed', 'partial', 'failed')),
    UNIQUE (parent_id, service),
    UNIQUE (job_id, service),
    CHECK ((source = 'generated' AND parent_id IS NOT NULL AND scan_id IS NOT NULL AND scan_status IS NOT NULL)
        OR (source = 'upload' AND parent_id IS NULL))
);
CREATE TABLE IF NOT EXISTS staging.sensitive_result (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id uuid,
    source_ref jsonb NOT NULL,
    rule_version text NOT NULL,
    -- Polymorphic parent: code_inventory or uploaded openapi_spec.
    parent_id uuid NOT NULL,
    status text NOT NULL CHECK (status IN ('done', 'failed')),
    created_at timestamptz NOT NULL DEFAULT now(),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'array'),
    -- Classifier detail, separate from the Mapper's common field list.
    analysis jsonb NOT NULL CHECK (jsonb_typeof(analysis) = 'object'),
    UNIQUE (parent_id, rule_version)
);
CREATE INDEX IF NOT EXISTS code_inventory_latest ON staging.code_inventory (created_at DESC, id DESC) WHERE scan_status <> 'failed';
CREATE INDEX IF NOT EXISTS code_flow_latest ON staging.code_flow (created_at DESC, id DESC) WHERE scan_status <> 'failed';
CREATE INDEX IF NOT EXISTS openapi_spec_latest ON staging.openapi_spec (source, service, created_at DESC, id DESC);
COMMENT ON COLUMN staging.sensitive_result.analysis IS 'Declaration report and normalized rules; preserves evidence and unresolved/exception states outside Mapper payload';
