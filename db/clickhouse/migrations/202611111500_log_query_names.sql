-- Query parameter names only. Vector removes the query string before inserting url.path.
ALTER TABLE sade.logs ADD COLUMN IF NOT EXISTS `url.query.names` Array(String) DEFAULT [] AFTER `url.path`;
