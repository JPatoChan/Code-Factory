DROP INDEX IF EXISTS idx_findings_group;
ALTER TABLE findings DROP COLUMN finding_group_id;
DROP INDEX IF EXISTS idx_finding_groups_fingerprint;
ALTER TABLE finding_groups DROP COLUMN fingerprint;
ALTER TABLE finding_groups DROP COLUMN severity;
ALTER TABLE finding_groups DROP COLUMN risk_score;
ALTER TABLE finding_groups DROP COLUMN category;
