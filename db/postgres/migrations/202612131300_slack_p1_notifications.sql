-- generation prevents queued messages from an earlier enabled period being sent after re-enabling.
ALTER TABLE ops.slack_settings ADD COLUMN generation integer NOT NULL DEFAULT 0;
ALTER TABLE ops.slack_settings ADD COLUMN dashboard_url text NOT NULL DEFAULT '';

CREATE TABLE ops.slack_deliveries (
    job_id uuid NOT NULL REFERENCES ops.jobs(id) ON DELETE CASCADE,
    slack_user_id text NOT NULL,
    channel_id text,
    message_ts text,
    sent_at timestamptz,
    PRIMARY KEY (job_id, slack_user_id)
);
