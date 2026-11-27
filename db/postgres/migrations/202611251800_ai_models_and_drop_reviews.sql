-- More than one model per provider: the chat lets the user pick any of them. The connection test uses `model`.
ALTER TABLE ops.ai_provider ADD COLUMN IF NOT EXISTS extra_models text[] NOT NULL DEFAULT '{}';
-- The AI review jobs (priority review, action guidance, check explanation) were removed with PR #227; nothing
-- reads or writes them any more.
DROP TABLE IF EXISTS ops.ai_assessment;
