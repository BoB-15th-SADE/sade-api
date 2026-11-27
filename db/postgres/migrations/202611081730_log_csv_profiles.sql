-- CSV uploads (docs/contracts/README.md "로그 (CSV 업로드)").
-- One mapping per CSV header shape: profile = first 12 hex of sha1 over the sorted, lower-cased column names
-- (log_mapping.profile_id). Every uploaded row carries its profile and vector applies that mapping.
CREATE TABLE IF NOT EXISTS ops.log_csv_profile (
    profile    text PRIMARY KEY,
    columns    jsonb NOT NULL,
    mapping    jsonb NOT NULL,
    file_name  text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Rows already sent, so a file sent again, overlapping exports or the same rows in two files are stored once.
-- row_hash = sha256 of the row's column names and values (vector_client.row_key); the values themselves are not kept.
-- sent = how many equal rows were sent: two equal rows sent once each are two real requests, not a duplicate.
-- Hashes older than the log retention are deleted on the next upload.
CREATE TABLE IF NOT EXISTS ops.log_csv_row (
    profile    text NOT NULL,
    row_hash   text NOT NULL,
    sent       integer NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (profile, row_hash)
);
