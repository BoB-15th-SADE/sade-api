ALTER TABLE sade.logs ADD COLUMN IF NOT EXISTS `http.route` String DEFAULT '';
ALTER TABLE sade.logs ADD COLUMN IF NOT EXISTS `service.version` String DEFAULT '';
ALTER TABLE sade.logs ADD COLUMN IF NOT EXISTS `deployment.environment.name` LowCardinality(String) DEFAULT '';
