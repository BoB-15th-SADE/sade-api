-- Settings people enter (postgres_tables.md 4장 ops.settings, api.md 3-2장).
-- Every change adds a row with the next version; the highest version is the current settings.
-- The primary key on version makes two changes from the same base version collide, so only one wins.

CREATE TABLE IF NOT EXISTS ops.settings (
    version    integer     PRIMARY KEY CHECK (version >= 1),
    payload    jsonb       NOT NULL,  -- internal_networks, partner_ips, service_aliases, gateway_rules, context_paths, address_services
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (jsonb_typeof(payload) = 'object')
);

COMMENT ON TABLE ops.settings IS 'Settings entered by people; one row per version, highest version is current';

INSERT INTO ops.settings (version, payload)
VALUES (1, '{"internal_networks": [], "partner_ips": [], "service_aliases": [], "gateway_rules": [], "context_paths": [], "address_services": []}')
ON CONFLICT (version) DO NOTHING;
