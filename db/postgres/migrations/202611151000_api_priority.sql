-- API-PRIORITY-v1: additive search copies; legacy rows stay unassessed.
ALTER TABLE result.run ADD COLUMN IF NOT EXISTS priority_rule_version text;
ALTER TABLE result.inventory
    ADD COLUMN IF NOT EXISTS priority_grade text,
    ADD COLUMN IF NOT EXISTS priority_status text NOT NULL DEFAULT 'unassessed';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='result.inventory'::regclass
                   AND conname='inventory_priority_grade_check') THEN
        ALTER TABLE result.inventory ADD CONSTRAINT inventory_priority_grade_check
            CHECK (priority_grade IS NULL OR priority_grade IN ('P1','P2','P3','P4'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='result.inventory'::regclass
                   AND conname='inventory_priority_status_check') THEN
        ALTER TABLE result.inventory ADD CONSTRAINT inventory_priority_status_check
            CHECK (priority_status IN ('evaluated','provisional','unassessed'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='result.inventory'::regclass
                   AND conname='inventory_priority_pair_check') THEN
        ALTER TABLE result.inventory ADD CONSTRAINT inventory_priority_pair_check CHECK (
            (priority_status='unassessed' AND priority_grade IS NULL)
            OR (priority_status='evaluated' AND priority_grade IS NOT NULL)
            OR (priority_status='provisional' AND priority_grade IS NOT NULL
                AND priority_grade IN ('P2','P3'))
        );
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='result.inventory'::regclass
                   AND conname='inventory_priority_payload_check') THEN
        ALTER TABLE result.inventory ADD CONSTRAINT inventory_priority_payload_check CHECK (
            COALESCE(CASE
                WHEN COALESCE(jsonb_typeof(payload->'sade.priority'),'null')='null' THEN
                    priority_grade IS NULL AND priority_status='unassessed'
                ELSE
                    jsonb_typeof(payload->'sade.priority')='object'
                    AND (payload->'sade.priority') ?& ARRAY['grade','status','rule_version']
                    AND (payload->'sade.priority'->>'status')=priority_status
                    AND jsonb_typeof(payload->'sade.priority'->'rule_version')='string'
                    AND length(payload->'sade.priority'->>'rule_version')>0
                    AND CASE WHEN payload->'sade.priority'->'grade'='null'::jsonb
                        THEN priority_grade IS NULL
                        ELSE priority_grade IS NOT NULL
                            AND jsonb_typeof(payload->'sade.priority'->'grade')='string'
                            AND (payload->'sade.priority'->>'grade')=priority_grade
                        END
            END, false)
        );
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS inventory_sort_priority
    ON result.inventory (run_id, (priority_grade IS NULL), (COALESCE(priority_grade,'')), api_key);
CREATE INDEX IF NOT EXISTS inventory_priority_status
    ON result.inventory (run_id, priority_status, api_key);

COMMENT ON COLUMN result.run.priority_rule_version IS
    'Independent management-priority algorithm version; NULL on pre-priority runs';
COMMENT ON COLUMN result.inventory.priority_grade IS
    'Run-pinned P1-P4 management priority, not vulnerability severity; NULL is unassessed';
COMMENT ON COLUMN result.inventory.priority_status IS
    'Search copy of sade.priority.status; legacy default unassessed, never P4';
