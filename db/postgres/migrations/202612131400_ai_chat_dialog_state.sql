-- Local continuation metadata: selected topic and offered action, never raw API values.
ALTER TABLE ops.ai_chat_turn ADD COLUMN IF NOT EXISTS dialog_state jsonb;
