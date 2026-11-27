-- docs/contracts/README.md "로그 (CSV 업로드)"
CREATE TABLE IF NOT EXISTS ops.log_mapping (
    source     text PRIMARY KEY,
    mapping    jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS result.log_inventory (
    job_id     text PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now(),
    document   jsonb NOT NULL
);

CREATE TABLE IF NOT EXISTS result.log_flow (
    job_id     text PRIMARY KEY REFERENCES result.log_inventory (job_id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    document   jsonb NOT NULL
);
