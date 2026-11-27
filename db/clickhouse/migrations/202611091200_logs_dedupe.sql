-- One stored row per log line, from any input (CSV, syslog, Kafka). Replaces the CSV-only row ledger
-- (PostgreSQL ops.log_csv_row), which could not see a line that came from Kafka and again in a CSV export.
--   content_hash: sent by vector (transforms/normalize.yaml), a hash of the 19 schema fields before masking.
--   keep_rank:    bigger for the row stored first, so the merge keeps the first stored row of equal lines (its
--                 event_id and ingested_at stay; an upload preview never shows an old line as new).
-- Equal lines have the same (service.name, @timestamp, content_hash), the sorting key, so ClickHouse merges them.
-- Merging happens in the background: every reader uses `FROM logs FINAL` to see one row per line right away.
--
-- This file runs only on an empty volume (the table is empty here). backend converts an existing table at start,
-- copying its rows (api/logs.py apply_dedupe).
ALTER TABLE sade.logs ADD COLUMN IF NOT EXISTS `content_hash` String DEFAULT '' AFTER `log.source`;
ALTER TABLE sade.logs ADD COLUMN IF NOT EXISTS `keep_rank` UInt64
    DEFAULT toUInt64(4102444800000 - toUnixTimestamp64Milli(ingested_at)) AFTER `event_id`;
CREATE TABLE sade.logs_dedupe AS sade.logs
ENGINE = ReplacingMergeTree(keep_rank)
PARTITION BY toYYYYMM(`@timestamp`)
ORDER BY (`service.name`, `@timestamp`, `content_hash`)
TTL toDateTime(`@timestamp`) + INTERVAL 30 DAY;
EXCHANGE TABLES sade.logs AND sade.logs_dedupe;
DROP TABLE sade.logs_dedupe;
