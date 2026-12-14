-- Preserve saved Slack credentials, recipients and delivery identities while making dispatch channel-neutral.
ALTER TABLE ops.slack_settings RENAME TO notification_settings;

CREATE TABLE ops.notification_channels (
    channel text PRIMARY KEY,
    enabled boolean NOT NULL DEFAULT false,
    version integer NOT NULL DEFAULT 0,
    generation integer NOT NULL DEFAULT 0,
    credentials_ciphertext bytea,
    CHECK (NOT enabled OR credentials_ciphertext IS NOT NULL)
);
INSERT INTO ops.notification_channels(channel, enabled, credentials_ciphertext)
SELECT 'slack', enabled, token_ciphertext FROM ops.notification_settings;
ALTER TABLE ops.notification_settings DROP CONSTRAINT slack_settings_check;
ALTER TABLE ops.notification_settings DROP COLUMN token_ciphertext;

UPDATE ops.notification_settings s SET members = jsonb_build_object(
    'schema_version', 2,
    'users', COALESCE((SELECT jsonb_object_agg(u.key, jsonb_build_object(
        'enabled', COALESCE(u.value->'enabled', 'true'::jsonb),
        'destinations', jsonb_build_object('slack', jsonb_build_object(
            'user_id', u.value->'slack_user_id', 'enabled', true))))
        FROM jsonb_each(s.members->'users') u), '{}'::jsonb),
    'teams', COALESCE(s.members->'teams', '{}'::jsonb))
WHERE members IS NOT NULL;

ALTER TABLE ops.slack_deliveries RENAME TO notification_deliveries;
ALTER TABLE ops.notification_deliveries RENAME COLUMN slack_user_id TO recipient_id;
ALTER TABLE ops.notification_deliveries RENAME COLUMN channel_id TO conversation_id;
ALTER TABLE ops.notification_deliveries RENAME COLUMN message_ts TO external_message_id;
ALTER TABLE ops.notification_deliveries ADD COLUMN channel text NOT NULL DEFAULT 'slack';
ALTER TABLE ops.notification_deliveries DROP CONSTRAINT slack_deliveries_pkey;
ALTER TABLE ops.notification_deliveries ADD PRIMARY KEY (job_id, channel, recipient_id);
ALTER TABLE ops.notification_deliveries ALTER COLUMN channel DROP DEFAULT;

UPDATE ops.jobs SET kind='notification_p1',
    payload=payload || '{"channel":"slack","channel_generation":0}'::jsonb,
    dedupe_key=CASE WHEN dedupe_key LIKE 'slack-p1:%'
        THEN regexp_replace(dedupe_key, '^slack-p1:', 'notification-p1:') || ':slack' ELSE dedupe_key END
WHERE kind='slack_p1';
