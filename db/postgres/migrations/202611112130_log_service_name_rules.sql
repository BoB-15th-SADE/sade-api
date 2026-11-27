CREATE TABLE IF NOT EXISTS ops.log_service_name_rule (
    position integer PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('host', 'ip_range', 'path_prefix')),
    pattern text NOT NULL,
    service text NOT NULL,
    UNIQUE (kind, pattern)
);
