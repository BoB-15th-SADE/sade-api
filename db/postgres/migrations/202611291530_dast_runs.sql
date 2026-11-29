-- DAST runs (services/akto_dast): status, path and verdict per request only; bodies, headers and credentials stay out.
CREATE TABLE ops.dast_run (
    id uuid PRIMARY KEY,
    api_key text NOT NULL,
    origin text NOT NULL,
    selection jsonb NOT NULL,
    result jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX dast_run_api ON ops.dast_run (api_key, created_at DESC);
CREATE INDEX dast_run_origin ON ops.dast_run (origin, created_at DESC);
