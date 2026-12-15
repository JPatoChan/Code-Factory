-- Patch validation runs and pull-request tracking for remediation proposals.
ALTER TABLE remediation_proposals DROP CONSTRAINT IF EXISTS valid_proposal_status;
ALTER TABLE remediation_proposals ADD CONSTRAINT valid_proposal_status
  CHECK (status IN ('proposed', 'approved', 'rejected', 'failed', 'unsupported', 'validating', 'validated', 'validation_failed', 'pr_created'));
ALTER TABLE remediation_proposals ADD COLUMN IF NOT EXISTS source_commit TEXT NOT NULL DEFAULT '';
ALTER TABLE remediation_proposals ADD COLUMN IF NOT EXISTS pr_url TEXT;
ALTER TABLE remediation_proposals ADD COLUMN IF NOT EXISTS pr_number INT;
ALTER TABLE remediation_proposals ADD COLUMN IF NOT EXISTS pr_branch TEXT;

CREATE TABLE IF NOT EXISTS proposal_validations (
  id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  proposal_id BIGINT NOT NULL REFERENCES remediation_proposals(id) ON DELETE CASCADE,
  repository_id BIGINT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'running',
  source_commit TEXT NOT NULL DEFAULT '',
  observed_commit TEXT NOT NULL DEFAULT '',
  patch_applied BOOLEAN NOT NULL DEFAULT FALSE,
  target_resolved BOOLEAN NOT NULL DEFAULT FALSE,
  new_findings_count INT NOT NULL DEFAULT 0,
  new_findings TEXT[] NOT NULL DEFAULT '{}',
  scanner TEXT NOT NULL DEFAULT '',
  tests_status TEXT NOT NULL DEFAULT 'skipped',
  tests_output TEXT NOT NULL DEFAULT '',
  error_message TEXT,
  requested_by TEXT NOT NULL DEFAULT 'api',
  started_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  completed_at TIMESTAMP WITH TIME ZONE,
  CONSTRAINT valid_validation_status CHECK (status IN ('running', 'passed', 'failed', 'stale', 'error')),
  CONSTRAINT valid_tests_status CHECK (tests_status IN ('skipped', 'passed', 'failed', 'timeout', 'error'))
);
CREATE INDEX IF NOT EXISTS idx_proposal_validations_proposal ON proposal_validations(proposal_id, created_at DESC);
