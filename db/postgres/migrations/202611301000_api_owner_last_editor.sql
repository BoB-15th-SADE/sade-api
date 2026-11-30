-- Keep the automatic assignment source visible and preserve manual decisions.
ALTER TABLE ops.api_owners DROP CONSTRAINT IF EXISTS api_owners_source_check;
ALTER TABLE ops.api_owners ADD CONSTRAINT api_owners_source_check
    CHECK (source IN ('codeowners', 'last_editor', 'manual', 'none'));

-- Upgrade empty automatic assignments from the latest completed inventory.
UPDATE ops.api_owners AS o
SET owners = ARRAY['@' || BTRIM(i.payload -> 'sade.code' -> 'last_change' ->> 'author_login')],
    source = 'last_editor', version = o.version + 1, updated_at = now()
FROM result.inventory AS i
JOIN result.run AS r ON r.run_id = i.run_id AND r.is_latest AND r.status = 'done'
WHERE o.api_key = i.api_key AND o.source = 'codeowners' AND o.owners = '{}'
  AND CASE WHEN jsonb_typeof(i.payload -> 'sade.code' -> 'owner_candidates') = 'array'
           THEN jsonb_array_length(i.payload -> 'sade.code' -> 'owner_candidates') = 0 ELSE false END
  AND NULLIF(BTRIM(i.payload -> 'sade.code' -> 'last_change' ->> 'author_login'), '') IS NOT NULL;

UPDATE ops.api_owners AS o
SET source = 'none', version = o.version + 1, updated_at = now()
FROM result.inventory AS i
JOIN result.run AS r ON r.run_id = i.run_id AND r.is_latest AND r.status = 'done'
WHERE o.api_key = i.api_key AND o.source = 'codeowners' AND o.owners = '{}'
  AND CASE WHEN jsonb_typeof(i.payload -> 'sade.code' -> 'owner_candidates') = 'array'
           THEN jsonb_array_length(i.payload -> 'sade.code' -> 'owner_candidates') = 0 ELSE false END;
