-- Keep historical priorities and their search copies intact. V4 has no P4 or provisional grade.
ALTER TABLE result.inventory ADD CONSTRAINT inventory_priority_v4_check CHECK (
    payload->'sade.priority'->>'rule_version' IS DISTINCT FROM 'api-priority-v4'
    OR COALESCE(
        jsonb_typeof(payload->'sade.priority'->'assessment') = 'object'
        AND payload->'sade.priority'->'provisional' = 'false'::jsonb
        AND priority_grade IS DISTINCT FROM 'P4'
        AND priority_status IN ('evaluated', 'unassessed')
        AND (payload->'sade.priority'->'assessment') ?& ARRAY[
            'impact','reachability','matrix_rank','applied_rules','unknowns','evidence','sort']
        AND payload->'sade.priority'->'assessment'->'applied_rules' = payload->'sade.priority'->'matched_rules',
        false)
);
