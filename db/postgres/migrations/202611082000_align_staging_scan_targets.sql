-- Forward-only correction: never rewrite applied migrations or artifact rows.
-- The migration runner executes this file in one transaction. Invalid legacy
-- relationships must be resolved explicitly, not deleted or guessed here.
LOCK TABLE staging.code_inventory, staging.code_flow,
    staging.openapi_spec, staging.sensitive_result IN ACCESS EXCLUSIVE MODE;

ALTER TABLE staging.code_inventory ALTER COLUMN rule_version TYPE text USING rule_version::text;
ALTER TABLE staging.code_flow ALTER COLUMN rule_version TYPE text USING rule_version::text;
ALTER TABLE staging.openapi_spec ALTER COLUMN rule_version TYPE text USING rule_version::text;

-- job_id describes execution, parent_id is not a scan grouping key.
ALTER TABLE staging.code_inventory ALTER COLUMN job_id DROP NOT NULL;
ALTER TABLE staging.code_flow ALTER COLUMN job_id DROP NOT NULL;
ALTER TABLE staging.code_flow ALTER COLUMN parent_id DROP NOT NULL;
ALTER TABLE staging.code_flow DROP CONSTRAINT IF EXISTS code_flow_parent_id_key;
ALTER TABLE staging.code_flow DROP CONSTRAINT IF EXISTS code_flow_parent_id_fkey;
ALTER TABLE staging.openapi_spec DROP CONSTRAINT IF EXISTS openapi_spec_parent_id_service_key;
ALTER TABLE staging.openapi_spec DROP CONSTRAINT IF EXISTS openapi_spec_parent_id_fkey;
ALTER TABLE staging.openapi_spec DROP CONSTRAINT IF EXISTS openapi_spec_check;

CREATE UNIQUE INDEX code_inventory_scan_unique ON staging.code_inventory(scan_id);
CREATE UNIQUE INDEX code_flow_scan_unique ON staging.code_flow(scan_id);
CREATE UNIQUE INDEX openapi_generated_scan_service_unique
    ON staging.openapi_spec(scan_id, service) WHERE source = 'generated';
-- Retain the CodeScan publisher's existing retry keys on either legacy schema.
CREATE UNIQUE INDEX IF NOT EXISTS openapi_generated_job_service_idx
    ON staging.openapi_spec(job_id, service) WHERE source = 'generated';

ALTER TABLE staging.code_inventory ADD CONSTRAINT code_inventory_scan_nonempty CHECK (btrim(scan_id) <> '');
ALTER TABLE staging.code_flow ADD CONSTRAINT code_flow_scan_nonempty CHECK (btrim(scan_id) <> '');
ALTER TABLE staging.code_flow ADD CONSTRAINT code_flow_scan_fkey
    FOREIGN KEY (scan_id) REFERENCES staging.code_inventory(scan_id);
ALTER TABLE staging.openapi_spec ADD CONSTRAINT openapi_generated_identity CHECK (
    source <> 'generated' OR (scan_id IS NOT NULL AND btrim(scan_id) <> ''
    AND service IS NOT NULL AND btrim(service) <> '' AND scan_status IS NOT NULL));
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM staging.openapi_spec s WHERE source='generated'
               AND NOT EXISTS (SELECT 1 FROM staging.code_inventory i WHERE i.scan_id=s.scan_id)) THEN
        RAISE EXCEPTION 'Generated OpenAPI has no matching Inventory scan_id; legacy rows were not changed';
    END IF;
END $$;

ALTER TABLE staging.sensitive_result ADD COLUMN target_type text;
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM staging.sensitive_result r
        WHERE (EXISTS (SELECT 1 FROM staging.code_inventory i WHERE i.id=r.parent_id))::int
            + (EXISTS (SELECT 1 FROM staging.openapi_spec s WHERE s.id=r.parent_id AND s.source='upload'))::int <> 1
    ) THEN
        RAISE EXCEPTION 'Sensitive result target is missing or ambiguous; legacy rows were not changed';
    END IF;
END $$;
UPDATE staging.sensitive_result r SET target_type = CASE
    WHEN EXISTS (SELECT 1 FROM staging.code_inventory i WHERE i.id=r.parent_id)
    THEN 'code_inventory' ELSE 'openapi_spec' END;
ALTER TABLE staging.sensitive_result ALTER COLUMN target_type SET NOT NULL;
ALTER TABLE staging.sensitive_result ADD CONSTRAINT sensitive_result_target_type_check
    CHECK (target_type IN ('code_inventory', 'openapi_spec'));
ALTER TABLE staging.sensitive_result DROP CONSTRAINT sensitive_result_parent_id_rule_version_key;
ALTER TABLE staging.sensitive_result ADD CONSTRAINT sensitive_result_target_rule_unique
    UNIQUE (target_type, parent_id, rule_version);
COMMENT ON COLUMN staging.sensitive_result.target_type IS 'code_inventory or uploaded openapi_spec; parent_id identifies a row of this type';
