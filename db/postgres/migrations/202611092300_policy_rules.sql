-- Policy tab storage (api.md 3-3장, contract v0 11-09). Safe to run again (python -m sade_common.migrate).

-- Data Types: one row per version, the highest is current (same pattern as ops.settings).
-- payload = {"enabled_types": [type id], "custom_rules": [{type_id, mode, names, pattern, enabled}]}
CREATE TABLE IF NOT EXISTS ops.sensitive_rules (
    version    integer     PRIMARY KEY CHECK (version >= 1),
    payload    jsonb       NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (jsonb_typeof(payload) = 'object')
);

COMMENT ON TABLE ops.sensitive_rules IS 'Data Types rules entered by people; one row per version, highest version is current';

-- Version 1 = the 19 built-in types on, no custom rules.
INSERT INTO ops.sensitive_rules (version, payload)
VALUES (1, '{"enabled_types": ["name", "email", "phone", "address", "rrn", "foreign_id", "ci", "di", "driver_license", "passport", "birth_date", "account_number", "card_number", "password", "access_token", "refresh_token", "api_key", "session_cookie", "secret"], "custom_rules": []}')
ON CONFLICT (version) DO NOTHING;

-- Policies: changes people made to the built-in policies. A missing row means the built-in default.
-- yaml null = the built-in YAML.
CREATE TABLE IF NOT EXISTS ops.policies (
    id         text        PRIMARY KEY,
    enabled    boolean     NOT NULL,
    yaml       text,
    updated_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE ops.policies IS 'Enabled flag and YAML changes for policies; built-in defaults live in the backend';
