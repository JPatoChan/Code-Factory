-- LLM-assisted remediation proposals. Proposals never modify the source
-- repository; approval only records a human decision.
CREATE TABLE IF NOT EXISTS remediation_proposals (
  id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  repository_id BIGINT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  scan_execution_id BIGINT REFERENCES scan_executions(id) ON DELETE SET NULL,
  provider TEXT NOT NULL,
  model TEXT,
  status TEXT NOT NULL DEFAULT 'proposed',
  title TEXT NOT NULL DEFAULT '',
  explanation TEXT NOT NULL DEFAULT '',
  diff TEXT NOT NULL DEFAULT '',
  affected_files TEXT[] NOT NULL DEFAULT '{}',
  redacted BOOLEAN NOT NULL DEFAULT FALSE,
  error_message TEXT,
  requested_by TEXT NOT NULL DEFAULT 'api',
  decided_by TEXT,
  decided_at TIMESTAMP WITH TIME ZONE,
  decision_reason TEXT,
  CONSTRAINT valid_proposal_status CHECK (status IN ('proposed', 'approved', 'rejected', 'failed', 'unsupported'))
);
CREATE INDEX IF NOT EXISTS idx_remediation_proposals_repo ON remediation_proposals(repository_id, status);
CREATE INDEX IF NOT EXISTS idx_remediation_proposals_finding ON remediation_proposals(finding_id);
