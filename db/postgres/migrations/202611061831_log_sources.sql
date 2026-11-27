-- Syslog and Kafka connections set in the dashboard. state: preview (only samples) → live (rows stored).
CREATE TABLE IF NOT EXISTS ops.log_source (
    source     text PRIMARY KEY,
    config     jsonb NOT NULL,
    state      text NOT NULL CHECK (state IN ('preview', 'live')),
    updated_at timestamptz NOT NULL DEFAULT now()
);
