CREATE TABLE IF NOT EXISTS ops.jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL,
    status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed', 'superseded')),
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    dedupe_key text,
    parent_job_id uuid REFERENCES ops.jobs(id),
    created_by text NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 3,
    run_after timestamptz NOT NULL DEFAULT now(),
    worker_id text,
    lease_token uuid,
    lease_until timestamptz,
    heartbeat_at timestamptz,
    stage text,
    progress integer NOT NULL DEFAULT 0,
    result_ref text,
    superseded_by uuid REFERENCES ops.jobs(id),
    error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz
);
CREATE INDEX IF NOT EXISTS jobs_ready_idx ON ops.jobs(status, kind, run_after, created_at);
CREATE INDEX IF NOT EXISTS jobs_lease_idx ON ops.jobs(status, lease_until);
CREATE INDEX IF NOT EXISTS jobs_code_scan_id_idx ON ops.jobs((payload->>'scan_id')) WHERE kind='code_scan';
CREATE UNIQUE INDEX IF NOT EXISTS jobs_queued_dedupe_idx ON ops.jobs(dedupe_key) WHERE status = 'queued' AND dedupe_key IS NOT NULL;

CREATE OR REPLACE FUNCTION ops.notify_jobs_ready() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('jobs_ready', NEW.kind);
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS jobs_ready_notify ON ops.jobs;
CREATE TRIGGER jobs_ready_notify AFTER INSERT ON ops.jobs FOR EACH ROW EXECUTE FUNCTION ops.notify_jobs_ready();

CREATE TABLE IF NOT EXISTS ops.connection (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider text NOT NULL CHECK (provider = 'github'),
    base_url text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ops.secrets (
    connection_id uuid PRIMARY KEY REFERENCES ops.connection(id) ON DELETE CASCADE,
    token_ciphertext bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS staging.code_inventory (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id uuid NOT NULL UNIQUE REFERENCES ops.jobs(id),
    source_ref jsonb NOT NULL,
    rule_version integer,
    parent_id uuid,
    status text NOT NULL CHECK (status = 'scanned'),
    created_at timestamptz NOT NULL DEFAULT now(),
    scan_id text NOT NULL,
    commit text,
    scan_status text NOT NULL CHECK (scan_status IN ('completed', 'partial', 'failed')),
    payload jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS code_inventory_scan_idx ON staging.code_inventory(scan_id, created_at DESC);

CREATE TABLE IF NOT EXISTS staging.code_flow (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id uuid NOT NULL UNIQUE REFERENCES ops.jobs(id),
    source_ref jsonb NOT NULL,
    rule_version integer,
    parent_id uuid,
    status text NOT NULL CHECK (status = 'scanned'),
    created_at timestamptz NOT NULL DEFAULT now(),
    scan_id text NOT NULL,
    commit text,
    scan_status text NOT NULL CHECK (scan_status IN ('completed', 'partial', 'failed')),
    payload jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS code_flow_scan_idx ON staging.code_flow(scan_id, created_at DESC);

CREATE TABLE IF NOT EXISTS staging.openapi_spec (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id uuid REFERENCES ops.jobs(id),
    source_ref jsonb NOT NULL,
    rule_version integer,
    parent_id uuid,
    status text NOT NULL CHECK (status = 'scanned'),
    created_at timestamptz NOT NULL DEFAULT now(),
    scan_id text,
    commit text,
    scan_status text CHECK (scan_status IN ('completed', 'partial', 'failed')),
    service text,
    source text NOT NULL CHECK (source IN ('generated', 'upload')),
    payload jsonb NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS openapi_generated_job_service_idx
    ON staging.openapi_spec(job_id, service) WHERE source = 'generated';
CREATE INDEX IF NOT EXISTS openapi_scan_idx ON staging.openapi_spec(scan_id, created_at DESC);
