-- Row ID for the /calls cursor (@timestamp, event_id) (implementation_guide.md 3번, postgres_tables.md 5장).
-- ClickHouse fills it; Vector does not send it, so the 19 output fields stay as they are.
ALTER TABLE sade.logs ADD COLUMN IF NOT EXISTS `event_id` UUID DEFAULT generateUUIDv4() AFTER `ingested_at`;
-- Rows already stored get a fixed ID now; otherwise the default would be computed again on every read.
ALTER TABLE sade.logs MATERIALIZE COLUMN `event_id`;
