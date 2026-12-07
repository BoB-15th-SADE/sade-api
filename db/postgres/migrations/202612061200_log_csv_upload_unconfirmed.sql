-- Rows of a CSV or log line upload that could not be confirmed in ClickHouse after the send (12-06): not among the
-- lines that arrived, so neither stored nor already stored (api/logs.py rows_unconfirmed).
-- NULL: an upload stored before this column; its count was not kept.
-- backend also adds it at start (services/log_store.py TABLES).
ALTER TABLE ops.log_csv_upload ADD COLUMN IF NOT EXISTS rows_unconfirmed integer;
