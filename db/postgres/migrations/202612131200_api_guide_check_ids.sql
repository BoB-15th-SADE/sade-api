-- 기업 API 보안 관리 안내서 numbers the change management item 3.1.3 (it was 3.1.4 in the earlier framework).
-- Saved document evidence follows its checks: 3.1.4-1 and 3.1.4-2 become 3.1.3-1 and 3.1.3-2.
ALTER TABLE ops.framework_evidence_review_links
    DROP CONSTRAINT framework_evidence_review_links_check_id_version_fkey,
    DROP CONSTRAINT framework_evidence_review_links_link_id_check_id_fkey;

UPDATE ops.framework_evidence_links SET check_id = '3.1.3-' || right(check_id, 1) WHERE check_id IN ('3.1.4-1', '3.1.4-2');
UPDATE ops.framework_evidence_reviews SET check_id = '3.1.3-' || right(check_id, 1) WHERE check_id IN ('3.1.4-1', '3.1.4-2');
UPDATE ops.framework_evidence_review_links SET check_id = '3.1.3-' || right(check_id, 1) WHERE check_id IN ('3.1.4-1', '3.1.4-2');

ALTER TABLE ops.framework_evidence_review_links
    ADD FOREIGN KEY (check_id, version) REFERENCES ops.framework_evidence_reviews(check_id, version),
    ADD FOREIGN KEY (link_id, check_id) REFERENCES ops.framework_evidence_links(id, check_id);
