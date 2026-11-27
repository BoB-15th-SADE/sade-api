-- Confirmed API owners live across mapping runs. A manual edit takes precedence over later CODEOWNERS scans.
CREATE TABLE IF NOT EXISTS ops.api_owners (
    api_key text PRIMARY KEY,
    owners text[] NOT NULL DEFAULT '{}',
    source text NOT NULL CHECK (source IN ('codeowners', 'manual')),
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Existing installations already have candidates in the latest inventory. Treat those as confirmed.
INSERT INTO ops.api_owners (api_key, owners, source)
SELECT i.api_key,
       ARRAY(SELECT candidate ->> 'handle'
             FROM jsonb_array_elements(i.payload -> 'sade.code' -> 'owner_candidates') AS candidate
             WHERE candidate ? 'handle'),
       'codeowners'
FROM result.inventory i
JOIN result.run r ON r.run_id = i.run_id AND r.is_latest AND r.status = 'done'
WHERE jsonb_typeof(i.payload -> 'sade.code' -> 'owner_candidates') = 'array'
ON CONFLICT (api_key) DO NOTHING;
