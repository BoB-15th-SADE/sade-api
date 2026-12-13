CREATE TABLE ops.slack_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version integer NOT NULL DEFAULT 0,
    enabled boolean NOT NULL DEFAULT false,
    token_ciphertext bytea,
    members jsonb,
    members_filename text NOT NULL DEFAULT '',
    updated_at timestamptz,
    CHECK (NOT enabled OR (token_ciphertext IS NOT NULL AND members IS NOT NULL))
);

INSERT INTO ops.slack_settings (singleton) VALUES (true);
