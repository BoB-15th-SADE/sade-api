-- Value-free event metadata. Empty means legacy/unavailable, never negative evidence.
-- Not part of content_hash: re-reading a line cannot create another call or backfill the first stored row.
ALTER TABLE sade.logs ADD COLUMN IF NOT EXISTS `sade.priority_evidence` String DEFAULT '';
