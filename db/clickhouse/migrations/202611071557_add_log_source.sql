-- Which input wrote the row: csv, syslog or kafka. Set by the input-specific mapping transform, not by the user.
-- Rows stored before this column have '' (they came from the CSV upload).
ALTER TABLE sade.logs ADD COLUMN IF NOT EXISTS `log.source` LowCardinality(String) DEFAULT '' AFTER `http.response.body.content`;
