-- Preserve exact customer bytes next to the converted OpenAPI revision.
ALTER TABLE staging.openapi_spec
    ADD COLUMN logical_spec_id uuid,
    ADD COLUMN original_bytes bytea,
    ADD COLUMN original_sha256 text,
    ADD COLUMN original_filename text,
    ADD COLUMN conversion_status text;

ALTER TABLE staging.openapi_spec ADD CONSTRAINT openapi_upload_original_check CHECK (
    (original_bytes IS NULL AND original_sha256 IS NULL AND logical_spec_id IS NULL
        AND conversion_status IS NULL AND original_filename IS NULL)
    OR
    (source = 'upload' AND original_bytes IS NOT NULL AND logical_spec_id IS NOT NULL
        AND original_sha256 ~ '^[0-9a-f]{64}$'
        AND original_sha256 = encode(sha256(original_bytes), 'hex')
        AND conversion_status IN ('pending', 'converted', 'failed')
        AND scan_id IS NULL)
);

CREATE INDEX openapi_upload_logical_idx ON staging.openapi_spec(logical_spec_id, created_at DESC, id DESC)
    WHERE logical_spec_id IS NOT NULL;
