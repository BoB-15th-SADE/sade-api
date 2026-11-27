-- Saved AI chat conversations, kept only in SADE's own database. Questions are masked for secrets before saving.
-- The earlier AI review jobs (ops.ai_assessment) are no longer written or read. Their rows are left as they are.
CREATE TABLE IF NOT EXISTS ops.ai_chat (
    id text PRIMARY KEY,
    run_id text NOT NULL REFERENCES result.run(run_id) ON DELETE CASCADE,
    check_id text,
    title text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ai_chat_run ON ops.ai_chat(run_id, updated_at DESC);
CREATE TABLE IF NOT EXISTS ops.ai_chat_turn (
    chat_id text NOT NULL REFERENCES ops.ai_chat(id) ON DELETE CASCADE,
    seq integer NOT NULL,
    question text NOT NULL,
    answer text NOT NULL,
    provider text NOT NULL,
    model text NOT NULL,
    api_links jsonb NOT NULL DEFAULT '[]',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (chat_id, seq)
);
