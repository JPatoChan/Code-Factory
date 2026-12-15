-- Deterministic deduplication: fingerprint identity, aggregated risk, and
-- finding -> group membership.
ALTER TABLE finding_groups ADD COLUMN fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE finding_groups ADD COLUMN severity TEXT NOT NULL DEFAULT 'info';
ALTER TABLE finding_groups ADD COLUMN risk_score INT NOT NULL DEFAULT 0;
ALTER TABLE finding_groups ADD COLUMN category TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX idx_finding_groups_fingerprint ON finding_groups(repository_id, fingerprint);

ALTER TABLE findings ADD COLUMN finding_group_id BIGINT REFERENCES finding_groups(id) ON DELETE SET NULL;
CREATE INDEX idx_findings_group ON findings(finding_group_id);
