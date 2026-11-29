-- Optional observation from operator-configured PoC source topics. Empty is legacy/unobserved.
ALTER TABLE sade.logs ADD COLUMN IF NOT EXISTS `sade.access_event` String DEFAULT '';
