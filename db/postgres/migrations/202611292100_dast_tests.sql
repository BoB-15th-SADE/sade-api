-- DAST test runs over many APIs (services/dast_batch). Status, path, verdict and field names only; response
-- bodies, headers and credentials stay out.
CREATE TABLE ops.dast_campaign (
    id uuid PRIMARY KEY,
    origin text NOT NULL,
    selection jsonb NOT NULL,
    progress jsonb NOT NULL DEFAULT '{}'::jsonb,
    result jsonb,
    state text NOT NULL CHECK (state IN ('running', 'done', 'interrupted')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX dast_campaign_recent ON ops.dast_campaign (created_at DESC);
CREATE INDEX dast_campaign_origin ON ops.dast_campaign (origin, state, updated_at);
