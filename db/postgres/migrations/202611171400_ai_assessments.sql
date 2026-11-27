-- AI review is separate from immutable mapping-run priorities and legacy policies.
CREATE TABLE IF NOT EXISTS ops.ai_context (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version integer NOT NULL DEFAULT 1,
    business_context text NOT NULL DEFAULT '',
    infrastructure_md text NOT NULL DEFAULT '',
    infrastructure_filename text NOT NULL DEFAULT '',
    active_provider text NOT NULL DEFAULT 'gemini',
    updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO ops.ai_context(singleton) VALUES(true) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS ops.ai_provider (
    provider text PRIMARY KEY CHECK(provider IN ('gemini','openai','bedrock')),
    model text NOT NULL,
    region text NOT NULL DEFAULT 'us-east-1',
    credential bytea,
    checked_at timestamptz,
    state text NOT NULL DEFAULT 'not_connected',
    error_code text,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ops.ai_assessment (
    id text PRIMARY KEY,
    run_id text NOT NULL REFERENCES result.run(run_id) ON DELETE CASCADE,
    parent_id text REFERENCES ops.ai_assessment(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK(kind IN ('priority_review','guidance')),
    state text NOT NULL CHECK(state IN ('queued','running','completed','failed')),
    provider text NOT NULL,
    model text NOT NULL,
    request_id uuid NOT NULL UNIQUE,
    snapshot jsonb NOT NULL,
    items jsonb NOT NULL DEFAULT '[]',
    summary text NOT NULL DEFAULT '',
    usage jsonb NOT NULL DEFAULT '{}',
    error_code text,
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz
);
CREATE INDEX IF NOT EXISTS ai_assessment_run ON ops.ai_assessment(run_id,started_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS ai_assessment_one_active
    ON ops.ai_assessment((true)) WHERE state IN ('queued','running');
