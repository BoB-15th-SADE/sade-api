-- Optional AI explanation of the rule-judged framework checks (kind check_guidance). Existing rows are unchanged.
ALTER TABLE ops.ai_assessment DROP CONSTRAINT IF EXISTS ai_assessment_kind_check;
ALTER TABLE ops.ai_assessment ADD CONSTRAINT ai_assessment_kind_check
    CHECK (kind IN ('priority_review','guidance','check_guidance'));
