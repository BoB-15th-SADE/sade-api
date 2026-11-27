-- FLOW-CLIENT-IP-SNAPSHOT-v2: addresses classified by the mapping run's settings.
-- The Mapper publishes these rows, the small result.flow manifest and the run/job
-- completion in one transaction. Existing runs are not backfilled from previews.
CREATE TABLE result.flow_client_ip (
    run_id  text NOT NULL REFERENCES result.flow(run_id) ON DELETE CASCADE,
    node_id text NOT NULL,
    ip      inet NOT NULL,
    count   bigint NOT NULL CHECK (count > 0),
    PRIMARY KEY (run_id, node_id, ip),
    CHECK ((family(ip) = 4 AND masklen(ip) = 32)
        OR (family(ip) = 6 AND masklen(ip) = 128))
);

-- pg_trgm is installed by 202611060307_result_tables.sql. The primary key also
-- supports run/node keyset pages, exact host lookups and CIDR address ranges.
CREATE INDEX flow_client_ip_search_trgm
    ON result.flow_client_ip USING gin (lower(host(ip)) gin_trgm_ops);

COMMENT ON TABLE result.flow_client_ip IS
    'Immutable per-run origin IP counts; coverage is in result.flow client_origin.ip_snapshot';
