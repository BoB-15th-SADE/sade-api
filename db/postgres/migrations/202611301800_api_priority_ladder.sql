-- Historical P4 remains P4. Only a ladder result may introduce the new P5 grade.
ALTER TABLE result.inventory DROP CONSTRAINT inventory_priority_grade_check;
ALTER TABLE result.inventory ADD CONSTRAINT inventory_priority_grade_check CHECK (
    priority_grade IS NULL OR priority_grade IN ('P1','P2','P3','P4')
    OR (priority_grade = 'P5' AND payload->'sade.priority'->>'rule_version'
                                  IS NOT DISTINCT FROM 'api-priority-v5')
);
ALTER TABLE result.inventory ADD CONSTRAINT inventory_priority_v5_check CHECK (
    payload->'sade.priority'->>'rule_version' IS DISTINCT FROM 'api-priority-v5'
    OR COALESCE(
        payload->'sade.priority'->>'evidence_version' = 'priority-evidence-v2'
        AND payload->'sade.priority'->'provisional' = 'false'::jsonb
        AND priority_status IN ('evaluated','unassessed')
        AND jsonb_typeof(payload->'sade.priority'->'assessment') = 'object'
        AND (payload->'sade.priority'->'assessment') ?& ARRAY[
            'impact','reachability','data_level','sensitive_write','checks','sort','unknowns','evidence']
        AND payload->'sade.priority'->'assessment'->'matrix_rank' = 'null'::jsonb
        AND jsonb_typeof(payload->'sade.priority'->'assessment'->'checks') = 'array'
        AND payload->'sade.priority'->'assessment'->'applied_rules' = payload->'sade.priority'->'matched_rules'
        AND jsonb_typeof(payload->'sade.priority'->'matched_rules') = 'array'
        AND ((priority_status = 'evaluated') =
             (jsonb_array_length(payload->'sade.priority'->'matched_rules') > 0)), false)
);
COMMENT ON COLUMN result.inventory.priority_grade IS
    'Versioned management priority P1-P5; NULL is unassessed. Historical grades remain unchanged.';
