ALTER TABLE ops.code_deployment_source
    DROP CONSTRAINT code_deployment_source_check1,
    ADD CONSTRAINT code_deployment_source_same_repository_connection
        CHECK (source_repo <> deployment_repo OR source_id = deployment_source_id);
