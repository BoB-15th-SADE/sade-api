-- Sensitive type codes backend found in the CSV body columns before vector masked them (docs/contracts/README.md).
-- Codes only, sorted, e.g. ['EMAIL', 'PHONE']. No values and no field positions. Rows without it store [].
ALTER TABLE sade.logs ADD COLUMN IF NOT EXISTS `sade.detections` Array(String) DEFAULT [] AFTER `http.response.body.content`;
