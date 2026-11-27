-- Per-file counts of a CSV upload besides rows_stored, for the Log Sources uploads table (11-27).
--   rows_already_sent     rows equal to a log line already stored (sent before from any input, or repeated in the file)
--   rows_empty            rows vector dropped: no value in any mapped column
--   older_than_retention  rows vector dropped: the log time is older than the retention
-- NULL: an upload stored before these columns; its counts were not kept.
-- backend also adds them at start (services/log_store.py TABLES).
ALTER TABLE ops.log_csv_upload ADD COLUMN IF NOT EXISTS rows_already_sent integer;
ALTER TABLE ops.log_csv_upload ADD COLUMN IF NOT EXISTS rows_empty integer;
ALTER TABLE ops.log_csv_upload ADD COLUMN IF NOT EXISTS older_than_retention integer;
