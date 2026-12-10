-- Initial schema: repositories, scans, findings, remediation, validation, pull requests, audit

CREATE TABLE IF NOT EXISTS repositories (
  id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  
  -- Repository identification
  url TEXT NOT NULL UNIQUE,
  owner TEXT NOT NULL,
  name TEXT NOT NULL,
  
  -- Authorization
  authorized BOOLEAN NOT NULL DEFAULT FALSE,
  authorization_token_encrypted TEXT,  -- Encrypted credentials, never logged or exposed
  
  -- Metadata
  default_branch TEXT,
  is_public BOOLEAN NOT NULL DEFAULT TRUE,
  last_accessed_at TIMESTAMP WITH TIME ZONE,
  
  -- Lifecycle
  status TEXT NOT NULL DEFAULT 'registered',  -- registered, active, suspended, removed
  status_message TEXT,
  
  CONSTRAINT valid_status CHECK (status IN ('registered', 'active', 'suspended', 'removed'))
);

CREATE INDEX idx_repositories_owner_name ON repositories(owner, name);
CREATE INDEX idx_repositories_status ON repositories(status);

-- Scan executions: when and why repositories were scanned
CREATE TABLE IF NOT EXISTS scan_executions (
  id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  
  repository_id BIGINT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  
  -- Scan metadata
  scan_type TEXT NOT NULL,  -- full, incremental, targeted
  triggered_by TEXT NOT NULL,  -- manual, scheduled, webhook, remediation_validation
  
  -- Execution
  started_at TIMESTAMP WITH TIME ZONE,
  completed_at TIMESTAMP WITH TIME ZONE,
  status TEXT NOT NULL DEFAULT 'queued',  -- queued, running, completed, failed, cancelled
  
  -- Results
  findings_count INT DEFAULT 0,
  error_message TEXT,
  
  CONSTRAINT valid_scan_type CHECK (scan_type IN ('full', 'incremental', 'targeted')),
  CONSTRAINT valid_scan_status CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled'))
);

CREATE INDEX idx_scan_executions_repository ON scan_executions(repository_id);
CREATE INDEX idx_scan_executions_status ON scan_executions(status);
CREATE INDEX idx_scan_executions_created ON scan_executions(created_at DESC);

-- Security findings: detected vulnerabilities, secrets, misconfigurations
CREATE TABLE IF NOT EXISTS findings (
  id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  
  scan_execution_id BIGINT NOT NULL REFERENCES scan_executions(id) ON DELETE CASCADE,
  repository_id BIGINT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  
  -- Finding identification
  external_id TEXT NOT NULL,  -- Scanner's unique ID (e.g. semgrep rule, trivy CVE)
  scanner TEXT NOT NULL,  -- semgrep, trivy, gitleaks, etc.
  
  -- Classification
  severity TEXT NOT NULL,  -- critical, high, medium, low, info
  category TEXT NOT NULL,  -- dependency, secret, misconfiguration, vulnerability, code-quality
  rule_id TEXT,
  rule_name TEXT NOT NULL,
  
  -- Location
  file_path TEXT NOT NULL,
  start_line INT,
  end_line INT,
  
  -- Content
  description TEXT,
  remediation_advice TEXT,
  
  -- Status lifecycle
  status TEXT NOT NULL DEFAULT 'open',  -- open, remediated, false_positive, ignored, suppressed
  status_changed_at TIMESTAMP WITH TIME ZONE,
  
  CONSTRAINT valid_severity CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
  CONSTRAINT valid_category CHECK (category IN ('dependency', 'secret', 'misconfiguration', 'vulnerability', 'code-quality')),
  CONSTRAINT valid_status CHECK (status IN ('open', 'remediated', 'false_positive', 'ignored', 'suppressed'))
);

CREATE INDEX idx_findings_repository ON findings(repository_id);
CREATE INDEX idx_findings_scan_execution ON findings(scan_execution_id);
CREATE INDEX idx_findings_severity ON findings(severity);
CREATE INDEX idx_findings_status ON findings(status);
CREATE INDEX idx_findings_external_id ON findings(external_id);
CREATE UNIQUE INDEX idx_findings_uniqueness ON findings(scan_execution_id, external_id);

-- Deduplication: map findings across scans to track when they persist or resolve
CREATE TABLE IF NOT EXISTS finding_groups (
  id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  
  repository_id BIGINT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  
  -- Canonical finding properties (from first occurrence)
  scanner TEXT NOT NULL,
  rule_id TEXT,
  rule_name TEXT NOT NULL,
  file_path TEXT NOT NULL,
  start_line INT,
  
  -- Aggregated state
  first_seen_at TIMESTAMP WITH TIME ZONE NOT NULL,
  last_seen_at TIMESTAMP WITH TIME ZONE NOT NULL,
  occurrence_count INT NOT NULL DEFAULT 1,
  
  -- Current status across all matching findings
  status TEXT NOT NULL DEFAULT 'open',  -- open, all_remediated, all_ignored, mixed
  
  CONSTRAINT valid_group_status CHECK (status IN ('open', 'all_remediated', 'all_ignored', 'mixed'))
);

CREATE INDEX idx_finding_groups_repository ON finding_groups(repository_id);
CREATE INDEX idx_finding_groups_status ON finding_groups(status);

-- Remediation jobs: attempts to fix security findings
CREATE TABLE IF NOT EXISTS remediation_jobs (
  id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  
  repository_id BIGINT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  
  -- Job metadata
  status TEXT NOT NULL DEFAULT 'pending',  -- pending, running, completed, failed, cancelled
  status_message TEXT,
  
  -- Execution
  started_at TIMESTAMP WITH TIME ZONE,
  completed_at TIMESTAMP WITH TIME ZONE,
  
  -- Result
  generated_patch TEXT,  -- Unified diff format
  patch_validation_status TEXT,  -- pending, valid, failed
  
  CONSTRAINT valid_job_status CHECK (status IN ('pending', 'running', 'completed', 'failed', 'cancelled')),
  CONSTRAINT valid_patch_validation CHECK (patch_validation_status IN ('pending', 'valid', 'failed'))
);

CREATE INDEX idx_remediation_jobs_repository ON remediation_jobs(repository_id);
CREATE INDEX idx_remediation_jobs_finding ON remediation_jobs(finding_id);
CREATE INDEX idx_remediation_jobs_status ON remediation_jobs(status);

-- Validation executions: testing generated patches in isolated environments
CREATE TABLE IF NOT EXISTS validation_executions (
  id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  
  remediation_job_id BIGINT NOT NULL REFERENCES remediation_jobs(id) ON DELETE CASCADE,
  
  -- Execution context
  status TEXT NOT NULL DEFAULT 'pending',  -- pending, running, completed, failed, error
  
  started_at TIMESTAMP WITH TIME ZONE,
  completed_at TIMESTAMP WITH TIME ZONE,
  
  -- Results
  applied_successfully BOOLEAN,
  build_succeeded BOOLEAN,
  tests_passed BOOLEAN,
  
  -- Security re-scan
  findings_before_count INT,
  findings_after_count INT,
  findings_resolved_count INT,
  
  -- Logs
  execution_log TEXT,
  error_message TEXT,
  
  CONSTRAINT valid_validation_status CHECK (status IN ('pending', 'running', 'completed', 'failed', 'error'))
);

CREATE INDEX idx_validation_executions_remediation_job ON validation_executions(remediation_job_id);
CREATE INDEX idx_validation_executions_status ON validation_executions(status);

-- Pull requests: proposed changes awaiting human review
CREATE TABLE IF NOT EXISTS pull_requests (
  id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  
  repository_id BIGINT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  remediation_job_id BIGINT NOT NULL REFERENCES remediation_jobs(id) ON DELETE CASCADE,
  validation_execution_id BIGINT REFERENCES validation_executions(id) ON DELETE SET NULL,
  
  -- Provider identifiers
  provider TEXT NOT NULL,  -- github, gitlab, gitea, etc.
  external_id TEXT NOT NULL UNIQUE,  -- Provider's PR/MR ID
  
  -- Branch and content
  branch_name TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  
  -- Status
  status TEXT NOT NULL DEFAULT 'draft',  -- draft, open, approved, merged, rejected, closed
  
  -- Result tracking
  merged_at TIMESTAMP WITH TIME ZONE,
  
  CONSTRAINT valid_pr_status CHECK (status IN ('draft', 'open', 'approved', 'merged', 'rejected', 'closed'))
);

CREATE INDEX idx_pull_requests_repository ON pull_requests(repository_id);
CREATE INDEX idx_pull_requests_remediation_job ON pull_requests(remediation_job_id);
CREATE INDEX idx_pull_requests_status ON pull_requests(status);
CREATE INDEX idx_pull_requests_external_id ON pull_requests(external_id);

-- Audit events: immutable record of all significant actions
CREATE TABLE IF NOT EXISTS audit_events (
  id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  
  -- Classification
  event_type TEXT NOT NULL,  -- repository.registered, scan.started, finding.status_changed, etc.
  severity TEXT NOT NULL,  -- info, warning, error
  
  -- Actor
  actor TEXT,  -- system, automated, user identifier
  
  -- Entity associations
  repository_id BIGINT REFERENCES repositories(id) ON DELETE SET NULL,
  scan_execution_id BIGINT REFERENCES scan_executions(id) ON DELETE SET NULL,
  finding_id BIGINT REFERENCES findings(id) ON DELETE SET NULL,
  remediation_job_id BIGINT REFERENCES remediation_jobs(id) ON DELETE SET NULL,
  pull_request_id BIGINT REFERENCES pull_requests(id) ON DELETE SET NULL,
  
  -- Details (never includes secrets or raw sensitive content)
  details JSONB,
  outcome TEXT,  -- success, failure, error
  error_message TEXT,
  
  CONSTRAINT valid_audit_severity CHECK (severity IN ('info', 'warning', 'error'))
);

CREATE INDEX idx_audit_events_created ON audit_events(created_at DESC);
CREATE INDEX idx_audit_events_event_type ON audit_events(event_type);
CREATE INDEX idx_audit_events_repository ON audit_events(repository_id);
CREATE INDEX idx_audit_events_severity ON audit_events(severity);
