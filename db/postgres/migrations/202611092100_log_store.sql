-- CSV uploads that can be cancelled and deletions of stored log rows (apps/backend/.../services/log_store.py).
--   log_csv_upload: one row per CSV upload. since/until are ClickHouse DateTime64(3) text (UTC): the CSV rows stored
--                   between them are this upload's, which "cancel this upload" deletes from sade.logs.
--   log_deletion:   every deletion (one upload, or everything one input stored). A deletion after the newest log
--                   analysis means its results still show the deleted rows (Log Sources, /api/v1/status).
-- backend also creates them at start (api/logs.py apply_schema): these files run only on an empty database.
CREATE TABLE IF NOT EXISTS ops.log_csv_upload (
    id bigserial PRIMARY KEY,
    file_name text NOT NULL DEFAULT '',
    profile text NOT NULL DEFAULT '',
    since text NOT NULL,
    until text NOT NULL,
    rows_in_file integer NOT NULL DEFAULT 0,
    rows_stored integer NOT NULL DEFAULT 0,
    time_mapped boolean NOT NULL DEFAULT true,
    deleted_at timestamptz,
    deleted_rows bigint,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ops.log_deletion (
    id bigserial PRIMARY KEY,
    source text NOT NULL,
    upload_id bigint,
    rows bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now()
);
