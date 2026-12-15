-- Heuristic risk score (0-100) and standardized CVSS base score per finding.
ALTER TABLE findings ADD COLUMN risk_score INT NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN cvss_score DOUBLE PRECISION;
CREATE INDEX idx_findings_risk_score ON findings(risk_score DESC);
