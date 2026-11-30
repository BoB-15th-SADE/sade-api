CREATE TABLE IF NOT EXISTS ops.code_deployment_source (
    source_id uuid NOT NULL REFERENCES ops.connection(id) ON DELETE CASCADE,
    source_repo text NOT NULL,
    deployment_source_id uuid NOT NULL REFERENCES ops.connection(id) ON DELETE CASCADE,
    deployment_repo text NOT NULL,
    PRIMARY KEY (source_id, source_repo),
    CHECK (source_repo = lower(source_repo) AND deployment_repo = lower(deployment_repo)),
    CHECK (source_repo <> deployment_repo)
);
