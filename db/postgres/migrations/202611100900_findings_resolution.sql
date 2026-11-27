-- Findings close on their own (api.md 3-4장, 11-10). Safe to run again (python -m sade_common.migrate).
-- An evaluation that no longer finds an open or acknowledged finding resolves it; one found again opens again.
--   resolution:   why it is resolved: target_removed (its API or flow edge is gone from the latest run),
--                 no_longer_detected (the target is there, the policy no longer matches), manual (PATCH). Null while open.
--   reopen_count: how many times it was found again after being resolved.

ALTER TABLE ops.findings
    ADD COLUMN IF NOT EXISTS resolution   text CHECK (resolution IN ('target_removed', 'no_longer_detected', 'manual')),
    ADD COLUMN IF NOT EXISTS reopen_count integer NOT NULL DEFAULT 0 CHECK (reopen_count >= 0),
    ADD COLUMN IF NOT EXISTS reopened_at  timestamptz;

-- Rows resolved by hand before this migration.
UPDATE ops.findings SET resolution = 'manual' WHERE status = 'resolved' AND resolution IS NULL;
