DROP TABLE IF EXISTS proposal_validations;
ALTER TABLE remediation_proposals DROP COLUMN IF EXISTS pr_branch;
ALTER TABLE remediation_proposals DROP COLUMN IF EXISTS pr_number;
ALTER TABLE remediation_proposals DROP COLUMN IF EXISTS pr_url;
ALTER TABLE remediation_proposals DROP COLUMN IF EXISTS source_commit;
ALTER TABLE remediation_proposals DROP CONSTRAINT IF EXISTS valid_proposal_status;
ALTER TABLE remediation_proposals ADD CONSTRAINT valid_proposal_status
  CHECK (status IN ('proposed', 'approved', 'rejected', 'failed', 'unsupported'));
