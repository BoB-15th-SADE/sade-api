CREATE TABLE staging.code_evidence (
    inventory_id uuid PRIMARY KEY REFERENCES staging.code_inventory(id) ON DELETE CASCADE,
    payload jsonb NOT NULL,
    CHECK ((payload->>'schema_version' = 'code-evidence-v1'
        AND payload->>'kind' = 'code_artifact'
        AND jsonb_typeof(payload->'payload') = 'object') IS TRUE)
);

CREATE INDEX code_evidence_build_lookup ON staging.code_evidence (
    (payload #>> '{payload,build,repository_id}'),
    (payload #>> '{payload,build,commit}'),
    (payload #>> '{payload,build,module}')
);
