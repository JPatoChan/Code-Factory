-- Rollback initial schema

DROP INDEX IF EXISTS idx_audit_events_severity;
DROP INDEX IF EXISTS idx_audit_events_repository;
DROP INDEX IF EXISTS idx_audit_events_event_type;
DROP INDEX IF EXISTS idx_audit_events_created;
DROP TABLE IF EXISTS audit_events;

DROP INDEX IF EXISTS idx_pull_requests_external_id;
DROP INDEX IF EXISTS idx_pull_requests_status;
DROP INDEX IF EXISTS idx_pull_requests_remediation_job;
DROP INDEX IF EXISTS idx_pull_requests_repository;
DROP TABLE IF EXISTS pull_requests;

DROP INDEX IF EXISTS idx_validation_executions_status;
DROP INDEX IF EXISTS idx_validation_executions_remediation_job;
DROP TABLE IF EXISTS validation_executions;

DROP INDEX IF EXISTS idx_remediation_jobs_status;
DROP INDEX IF EXISTS idx_remediation_jobs_finding;
DROP INDEX IF EXISTS idx_remediation_jobs_repository;
DROP TABLE IF EXISTS remediation_jobs;

DROP INDEX IF EXISTS idx_finding_groups_status;
DROP INDEX IF EXISTS idx_finding_groups_repository;
DROP TABLE IF EXISTS finding_groups;

DROP INDEX IF EXISTS idx_findings_uniqueness;
DROP INDEX IF EXISTS idx_findings_external_id;
DROP INDEX IF EXISTS idx_findings_status;
DROP INDEX IF EXISTS idx_findings_severity;
DROP INDEX IF EXISTS idx_findings_scan_execution;
DROP INDEX IF EXISTS idx_findings_repository;
DROP TABLE IF EXISTS findings;

DROP INDEX IF EXISTS idx_scan_executions_created;
DROP INDEX IF EXISTS idx_scan_executions_status;
DROP INDEX IF EXISTS idx_scan_executions_repository;
DROP TABLE IF EXISTS scan_executions;

DROP INDEX IF EXISTS idx_repositories_status;
DROP INDEX IF EXISTS idx_repositories_owner_name;
DROP TABLE IF EXISTS repositories;
