DROP INDEX IF EXISTS idx_findings_risk_score;
ALTER TABLE findings DROP COLUMN risk_score;
ALTER TABLE findings DROP COLUMN cvss_score;
