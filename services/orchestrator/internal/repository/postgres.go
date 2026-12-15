package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
)

// PostgresStore implements Store using PostgreSQL.
type PostgresStore struct {
	db *pgxpool.Pool
}

// NewPostgresStore creates a new PostgresStore instance.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{db: pool}
}

// RegisterRepository creates a new registered repository.
func (ps *PostgresStore) RegisterRepository(ctx context.Context, r *domain.Repository) (int64, error) {
	var id int64
	err := ps.db.QueryRow(ctx, `
		INSERT INTO repositories (url, owner, name, authorized, authorization_token_encrypted, default_branch, is_public, status)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id
	`, r.URL, r.Owner, r.Name, r.Authorized, r.AuthorizationToken, r.DefaultBranch, r.IsPublic, r.Status).Scan(&id)

	if err != nil {
		return 0, fmt.Errorf("failed to register repository: %w", err)
	}

	return id, nil
}

// GetRepository retrieves a repository by ID.
func (ps *PostgresStore) GetRepository(ctx context.Context, id int64) (*domain.Repository, error) {
	r := &domain.Repository{}
	err := ps.db.QueryRow(ctx, `
		SELECT id, created_at, updated_at, url, owner, name, authorized, COALESCE(authorization_token_encrypted, ''), COALESCE(default_branch, ''), is_public, last_accessed_at, status, status_message
		FROM repositories WHERE id = $1
	`, id).Scan(
		&r.ID, &r.CreatedAt, &r.UpdatedAt, &r.URL, &r.Owner, &r.Name, &r.Authorized, &r.AuthorizationToken, &r.DefaultBranch, &r.IsPublic, &r.LastAccessedAt, &r.Status, &r.StatusMessage,
	)

	if err == pgx.ErrNoRows {
		return nil, errors.New("repository not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get repository: %w", err)
	}

	return r, nil
}

// GetRepositoryByURL retrieves a repository by URL.
func (ps *PostgresStore) GetRepositoryByURL(ctx context.Context, url string) (*domain.Repository, error) {
	r := &domain.Repository{}
	err := ps.db.QueryRow(ctx, `
		SELECT id, created_at, updated_at, url, owner, name, authorized, COALESCE(authorization_token_encrypted, ''), COALESCE(default_branch, ''), is_public, last_accessed_at, status, status_message
		FROM repositories WHERE url = $1
	`, url).Scan(
		&r.ID, &r.CreatedAt, &r.UpdatedAt, &r.URL, &r.Owner, &r.Name, &r.Authorized, &r.AuthorizationToken, &r.DefaultBranch, &r.IsPublic, &r.LastAccessedAt, &r.Status, &r.StatusMessage,
	)

	if err == pgx.ErrNoRows {
		return nil, errors.New("repository not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get repository by URL: %w", err)
	}

	return r, nil
}

// ListRepositories retrieves repositories with optional filters.
func (ps *PostgresStore) ListRepositories(ctx context.Context, filters map[string]interface{}) ([]*domain.Repository, error) {
	query := `SELECT id, created_at, updated_at, url, owner, name, authorized, COALESCE(authorization_token_encrypted, ''), COALESCE(default_branch, ''), is_public, last_accessed_at, status, status_message FROM repositories WHERE 1=1`
	var args []interface{}
	argNum := 1

	if status, ok := filters["status"].(string); ok {
		query += fmt.Sprintf(" AND status = $%d", argNum)
		args = append(args, status)
		argNum++
	}

	if authorized, ok := filters["authorized"].(bool); ok {
		query += fmt.Sprintf(" AND authorized = $%d", argNum)
		args = append(args, authorized)
		argNum++
	}

	rows, err := ps.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list repositories: %w", err)
	}
	defer rows.Close()

	var repos []*domain.Repository
	for rows.Next() {
		r := &domain.Repository{}
		if err := rows.Scan(
			&r.ID, &r.CreatedAt, &r.UpdatedAt, &r.URL, &r.Owner, &r.Name, &r.Authorized, &r.AuthorizationToken, &r.DefaultBranch, &r.IsPublic, &r.LastAccessedAt, &r.Status, &r.StatusMessage,
		); err != nil {
			return nil, fmt.Errorf("failed to scan repository: %w", err)
		}
		repos = append(repos, r)
	}

	return repos, rows.Err()
}

// UpdateRepository updates an existing repository.
func (ps *PostgresStore) UpdateRepository(ctx context.Context, r *domain.Repository) error {
	_, err := ps.db.Exec(ctx, `
		UPDATE repositories 
		SET updated_at = NOW(), authorized = $1, default_branch = $2, status = $3, status_message = $4, last_accessed_at = $5, authorization_token_encrypted = $6
		WHERE id = $7
	`, r.Authorized, r.DefaultBranch, r.Status, r.StatusMessage, time.Now(), r.AuthorizationToken, r.ID)

	return err
}

// DeleteRepository marks a repository as removed.
func (ps *PostgresStore) DeleteRepository(ctx context.Context, id int64) error {
	_, err := ps.db.Exec(ctx, `UPDATE repositories SET status = 'removed', updated_at = NOW() WHERE id = $1`, id)
	return err
}

// CreateScanExecution creates a new scan execution record.
// scanner list persistence helpers (comma-separated TEXT column).
func joinScanners(s []string) string { return strings.Join(s, ",") }

func splitScanners(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// CreateScanExecution creates a scan execution record.
func (ps *PostgresStore) CreateScanExecution(ctx context.Context, se *domain.ScanExecution) (int64, error) {
	var id int64
	err := ps.db.QueryRow(ctx, `
		INSERT INTO scan_executions (repository_id, scan_type, triggered_by, status, scanners)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id
	`, se.RepositoryID, se.ScanType, se.TriggeredBy, se.Status, joinScanners(se.Scanners)).Scan(&id)

	return id, err
}

// GetScanExecution retrieves a scan execution by ID.
func (ps *PostgresStore) GetScanExecution(ctx context.Context, id int64) (*domain.ScanExecution, error) {
	se := &domain.ScanExecution{}
	var scanners string
	err := ps.db.QueryRow(ctx, `
		SELECT id, created_at, updated_at, repository_id, scan_type, triggered_by, started_at, completed_at, status, findings_count, error_message, scanners
		FROM scan_executions WHERE id = $1
	`, id).Scan(
		&se.ID, &se.CreatedAt, &se.UpdatedAt, &se.RepositoryID, &se.ScanType, &se.TriggeredBy, &se.StartedAt, &se.CompletedAt, &se.Status, &se.FindingsCount, &se.ErrorMessage, &scanners,
	)

	if err == pgx.ErrNoRows {
		return nil, errors.New("scan execution not found")
	}

	se.Scanners = splitScanners(scanners)
	return se, err
}

// ListScanExecutions retrieves scan executions for a repository.
func (ps *PostgresStore) ListScanExecutions(ctx context.Context, repositoryID int64) ([]*domain.ScanExecution, error) {
	rows, err := ps.db.Query(ctx, `
		SELECT id, created_at, updated_at, repository_id, scan_type, triggered_by, started_at, completed_at, status, findings_count, error_message
		FROM scan_executions WHERE repository_id = $1 ORDER BY created_at DESC
	`, repositoryID)

	if err != nil {
		return nil, fmt.Errorf("failed to list scan executions: %w", err)
	}
	defer rows.Close()

	var executions []*domain.ScanExecution
	for rows.Next() {
		se := &domain.ScanExecution{}
		var scanners string
		if err := rows.Scan(
			&se.ID, &se.CreatedAt, &se.UpdatedAt, &se.RepositoryID, &se.ScanType, &se.TriggeredBy, &se.StartedAt, &se.CompletedAt, &se.Status, &se.FindingsCount, &se.ErrorMessage, &scanners,
		); err != nil {
			return nil, fmt.Errorf("failed to scan execution: %w", err)
		}
		se.Scanners = splitScanners(scanners)
		executions = append(executions, se)
	}

	return executions, rows.Err()
}

// UpdateScanExecutionStatus updates a scan execution's status.
func (ps *PostgresStore) UpdateScanExecutionStatus(ctx context.Context, id int64, status string, errorMsg *string) error {
	_, err := ps.db.Exec(ctx, `
		UPDATE scan_executions 
		SET status = $1, error_message = $2, completed_at = NOW(), updated_at = NOW()
		WHERE id = $3
	`, status, errorMsg, id)

	return err
}

// UpdateScanExecutionResult records a scan's terminal status and findings count.
func (ps *PostgresStore) UpdateScanExecutionResult(ctx context.Context, id int64, status string, findingsCount int, errorMsg *string) error {
	_, err := ps.db.Exec(ctx, `
		UPDATE scan_executions
		SET status = $1, findings_count = $2, error_message = $3, completed_at = NOW(), updated_at = NOW()
		WHERE id = $4
	`, status, findingsCount, errorMsg, id)

	return err
}

// TransitionScanExecutionStatus atomically transitions a scan execution's
// status, succeeding only when the current status matches fromStatus.
func (ps *PostgresStore) TransitionScanExecutionStatus(ctx context.Context, id int64, fromStatus, toStatus string) (bool, error) {
	tag, err := ps.db.Exec(ctx, `
		UPDATE scan_executions
		SET status = $1,
		    started_at = CASE WHEN $1 = 'running' THEN NOW() ELSE started_at END,
		    updated_at = NOW()
		WHERE id = $2 AND status = $3
	`, toStatus, id, fromStatus)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// StoreFinding stores a new finding in the database.
func (ps *PostgresStore) StoreFinding(ctx context.Context, f *domain.Finding) (int64, error) {
	var id int64
	err := ps.db.QueryRow(ctx, `
		INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status, risk_score, cvss_score)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
		RETURNING id
	`, f.ScanExecutionID, f.RepositoryID, f.ExternalID, f.Scanner, f.Severity, f.Category, f.RuleID, f.RuleName, f.FilePath, f.StartLine, f.EndLine, f.Description, f.RemediationAdvice, f.Status, f.RiskScore, f.CVSSScore).Scan(&id)

	return id, err
}

// GetFinding retrieves a finding by ID.
func (ps *PostgresStore) GetFinding(ctx context.Context, id int64) (*domain.Finding, error) {
	f := &domain.Finding{}
	err := ps.db.QueryRow(ctx, `
		SELECT id, created_at, updated_at, scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status, status_changed_at, risk_score, cvss_score, finding_group_id
		FROM findings WHERE id = $1
	`, id).Scan(
		&f.ID, &f.CreatedAt, &f.UpdatedAt, &f.ScanExecutionID, &f.RepositoryID, &f.ExternalID, &f.Scanner, &f.Severity, &f.Category, &f.RuleID, &f.RuleName, &f.FilePath, &f.StartLine, &f.EndLine, &f.Description, &f.RemediationAdvice, &f.Status, &f.StatusChangedAt, &f.RiskScore, &f.CVSSScore, &f.FindingGroupID,
	)

	if err == pgx.ErrNoRows {
		return nil, errors.New("finding not found")
	}

	return f, err
}

// ListFindings retrieves findings for a repository.
func (ps *PostgresStore) ListFindings(ctx context.Context, repositoryID int64) ([]*domain.Finding, error) {
	rows, err := ps.db.Query(ctx, `
		SELECT id, created_at, updated_at, scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status, status_changed_at, risk_score, cvss_score, finding_group_id
		FROM findings WHERE repository_id = $1 ORDER BY risk_score DESC, created_at DESC
	`, repositoryID)

	if err != nil {
		return nil, fmt.Errorf("failed to list findings: %w", err)
	}
	defer rows.Close()

	var findings []*domain.Finding
	for rows.Next() {
		f := &domain.Finding{}
		if err := rows.Scan(
			&f.ID, &f.CreatedAt, &f.UpdatedAt, &f.ScanExecutionID, &f.RepositoryID, &f.ExternalID, &f.Scanner, &f.Severity, &f.Category, &f.RuleID, &f.RuleName, &f.FilePath, &f.StartLine, &f.EndLine, &f.Description, &f.RemediationAdvice, &f.Status, &f.StatusChangedAt, &f.RiskScore, &f.CVSSScore, &f.FindingGroupID,
		); err != nil {
			return nil, fmt.Errorf("failed to scan finding: %w", err)
		}
		findings = append(findings, f)
	}

	return findings, rows.Err()
}

// FindingsByStatus retrieves findings for a repository with a specific status.
func (ps *PostgresStore) FindingsByStatus(ctx context.Context, repositoryID int64, status string) ([]*domain.Finding, error) {
	rows, err := ps.db.Query(ctx, `
		SELECT id, created_at, updated_at, scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status, status_changed_at, risk_score, cvss_score, finding_group_id
		FROM findings WHERE repository_id = $1 AND status = $2 ORDER BY severity DESC, created_at DESC
	`, repositoryID, status)

	if err != nil {
		return nil, fmt.Errorf("failed to list findings by status: %w", err)
	}
	defer rows.Close()

	var findings []*domain.Finding
	for rows.Next() {
		f := &domain.Finding{}
		if err := rows.Scan(
			&f.ID, &f.CreatedAt, &f.UpdatedAt, &f.ScanExecutionID, &f.RepositoryID, &f.ExternalID, &f.Scanner, &f.Severity, &f.Category, &f.RuleID, &f.RuleName, &f.FilePath, &f.StartLine, &f.EndLine, &f.Description, &f.RemediationAdvice, &f.Status, &f.StatusChangedAt, &f.RiskScore, &f.CVSSScore, &f.FindingGroupID,
		); err != nil {
			return nil, fmt.Errorf("failed to scan finding: %w", err)
		}
		findings = append(findings, f)
	}

	return findings, rows.Err()
}

// UpdateFindingStatus updates a finding's status.
func (ps *PostgresStore) UpdateFindingStatus(ctx context.Context, id int64, status string) error {
	_, err := ps.db.Exec(ctx, `
		UPDATE findings SET status = $1, status_changed_at = NOW(), updated_at = NOW() WHERE id = $2
	`, status, id)

	return err
}

// CreateRemediationJob creates a new remediation job.
func (ps *PostgresStore) CreateRemediationJob(ctx context.Context, rj *domain.RemediationJob) (int64, error) {
	var id int64
	err := ps.db.QueryRow(ctx, `
		INSERT INTO remediation_jobs (repository_id, finding_id, status)
		VALUES ($1, $2, $3)
		RETURNING id
	`, rj.RepositoryID, rj.FindingID, rj.Status).Scan(&id)

	return id, err
}

// GetRemediationJob retrieves a remediation job by ID.
func (ps *PostgresStore) GetRemediationJob(ctx context.Context, id int64) (*domain.RemediationJob, error) {
	rj := &domain.RemediationJob{}
	err := ps.db.QueryRow(ctx, `
		SELECT id, created_at, updated_at, repository_id, finding_id, status, status_message, started_at, completed_at, generated_patch, patch_validation_status
		FROM remediation_jobs WHERE id = $1
	`, id).Scan(
		&rj.ID, &rj.CreatedAt, &rj.UpdatedAt, &rj.RepositoryID, &rj.FindingID, &rj.Status, &rj.StatusMessage, &rj.StartedAt, &rj.CompletedAt, &rj.GeneratedPatch, &rj.PatchValidationStatus,
	)

	if err == pgx.ErrNoRows {
		return nil, errors.New("remediation job not found")
	}

	return rj, err
}

// ListRemediationJobs retrieves remediation jobs for a repository.
func (ps *PostgresStore) ListRemediationJobs(ctx context.Context, repositoryID int64) ([]*domain.RemediationJob, error) {
	rows, err := ps.db.Query(ctx, `
		SELECT id, created_at, updated_at, repository_id, finding_id, status, status_message, started_at, completed_at, generated_patch, patch_validation_status
		FROM remediation_jobs WHERE repository_id = $1 ORDER BY created_at DESC
	`, repositoryID)

	if err != nil {
		return nil, fmt.Errorf("failed to list remediation jobs: %w", err)
	}
	defer rows.Close()

	var jobs []*domain.RemediationJob
	for rows.Next() {
		rj := &domain.RemediationJob{}
		if err := rows.Scan(
			&rj.ID, &rj.CreatedAt, &rj.UpdatedAt, &rj.RepositoryID, &rj.FindingID, &rj.Status, &rj.StatusMessage, &rj.StartedAt, &rj.CompletedAt, &rj.GeneratedPatch, &rj.PatchValidationStatus,
		); err != nil {
			return nil, fmt.Errorf("failed to scan remediation job: %w", err)
		}
		jobs = append(jobs, rj)
	}

	return jobs, rows.Err()
}

// UpdateRemediationJobStatus updates a remediation job's status.
func (ps *PostgresStore) UpdateRemediationJobStatus(ctx context.Context, id int64, status, msg *string) error {
	_, err := ps.db.Exec(ctx, `
		UPDATE remediation_jobs SET status = $1, status_message = $2, updated_at = NOW() WHERE id = $3
	`, status, msg, id)

	return err
}

// UpdateRemediationJobPatch updates a remediation job's generated patch.
func (ps *PostgresStore) UpdateRemediationJobPatch(ctx context.Context, id int64, patch string) error {
	_, err := ps.db.Exec(ctx, `
		UPDATE remediation_jobs SET generated_patch = $1, patch_validation_status = 'pending', updated_at = NOW() WHERE id = $2
	`, patch, id)

	return err
}

// CreateValidationExecution creates a new validation execution.
func (ps *PostgresStore) CreateValidationExecution(ctx context.Context, ve *domain.ValidationExecution) (int64, error) {
	var id int64
	err := ps.db.QueryRow(ctx, `
		INSERT INTO validation_executions (remediation_job_id, status)
		VALUES ($1, $2)
		RETURNING id
	`, ve.RemediationJobID, ve.Status).Scan(&id)

	return id, err
}

// GetValidationExecution retrieves a validation execution by ID.
func (ps *PostgresStore) GetValidationExecution(ctx context.Context, id int64) (*domain.ValidationExecution, error) {
	ve := &domain.ValidationExecution{}
	err := ps.db.QueryRow(ctx, `
		SELECT id, created_at, updated_at, remediation_job_id, status, started_at, completed_at, applied_successfully, build_succeeded, tests_passed, findings_before_count, findings_after_count, findings_resolved_count, execution_log, error_message
		FROM validation_executions WHERE id = $1
	`, id).Scan(
		&ve.ID, &ve.CreatedAt, &ve.UpdatedAt, &ve.RemediationJobID, &ve.Status, &ve.StartedAt, &ve.CompletedAt, &ve.AppliedSuccessfully, &ve.BuildSucceeded, &ve.TestsPassed, &ve.FindingsBeforeCount, &ve.FindingsAfterCount, &ve.FindingsResolvedCount, &ve.ExecutionLog, &ve.ErrorMessage,
	)

	if err == pgx.ErrNoRows {
		return nil, errors.New("validation execution not found")
	}

	return ve, err
}

// UpdateValidationExecution updates a validation execution.
func (ps *PostgresStore) UpdateValidationExecution(ctx context.Context, ve *domain.ValidationExecution) error {
	_, err := ps.db.Exec(ctx, `
		UPDATE validation_executions 
		SET status = $1, started_at = $2, completed_at = $3, applied_successfully = $4, build_succeeded = $5, tests_passed = $6, findings_before_count = $7, findings_after_count = $8, findings_resolved_count = $9, execution_log = $10, error_message = $11, updated_at = NOW()
		WHERE id = $12
	`, ve.Status, ve.StartedAt, ve.CompletedAt, ve.AppliedSuccessfully, ve.BuildSucceeded, ve.TestsPassed, ve.FindingsBeforeCount, ve.FindingsAfterCount, ve.FindingsResolvedCount, ve.ExecutionLog, ve.ErrorMessage, ve.ID)

	return err
}

// CreatePullRequest creates a new pull request.
func (ps *PostgresStore) CreatePullRequest(ctx context.Context, pr *domain.PullRequest) (int64, error) {
	var id int64
	err := ps.db.QueryRow(ctx, `
		INSERT INTO pull_requests (repository_id, remediation_job_id, validation_execution_id, provider, external_id, branch_name, title, description, status)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING id
	`, pr.RepositoryID, pr.RemediationJobID, pr.ValidationExecutionID, pr.Provider, pr.ExternalID, pr.BranchName, pr.Title, pr.Description, pr.Status).Scan(&id)

	return id, err
}

// GetPullRequest retrieves a pull request by ID.
func (ps *PostgresStore) GetPullRequest(ctx context.Context, id int64) (*domain.PullRequest, error) {
	pr := &domain.PullRequest{}
	err := ps.db.QueryRow(ctx, `
		SELECT id, created_at, updated_at, repository_id, remediation_job_id, validation_execution_id, provider, external_id, branch_name, title, description, status, merged_at
		FROM pull_requests WHERE id = $1
	`, id).Scan(
		&pr.ID, &pr.CreatedAt, &pr.UpdatedAt, &pr.RepositoryID, &pr.RemediationJobID, &pr.ValidationExecutionID, &pr.Provider, &pr.ExternalID, &pr.BranchName, &pr.Title, &pr.Description, &pr.Status, &pr.MergedAt,
	)

	if err == pgx.ErrNoRows {
		return nil, errors.New("pull request not found")
	}

	return pr, err
}

// GetPullRequestByExternalID retrieves a pull request by provider's ID.
func (ps *PostgresStore) GetPullRequestByExternalID(ctx context.Context, externalID string) (*domain.PullRequest, error) {
	pr := &domain.PullRequest{}
	err := ps.db.QueryRow(ctx, `
		SELECT id, created_at, updated_at, repository_id, remediation_job_id, validation_execution_id, provider, external_id, branch_name, title, description, status, merged_at
		FROM pull_requests WHERE external_id = $1
	`, externalID).Scan(
		&pr.ID, &pr.CreatedAt, &pr.UpdatedAt, &pr.RepositoryID, &pr.RemediationJobID, &pr.ValidationExecutionID, &pr.Provider, &pr.ExternalID, &pr.BranchName, &pr.Title, &pr.Description, &pr.Status, &pr.MergedAt,
	)

	if err == pgx.ErrNoRows {
		return nil, errors.New("pull request not found")
	}

	return pr, err
}

// ListPullRequests retrieves pull requests for a repository.
func (ps *PostgresStore) ListPullRequests(ctx context.Context, repositoryID int64) ([]*domain.PullRequest, error) {
	rows, err := ps.db.Query(ctx, `
		SELECT id, created_at, updated_at, repository_id, remediation_job_id, validation_execution_id, provider, external_id, branch_name, title, description, status, merged_at
		FROM pull_requests WHERE repository_id = $1 ORDER BY created_at DESC
	`, repositoryID)

	if err != nil {
		return nil, fmt.Errorf("failed to list pull requests: %w", err)
	}
	defer rows.Close()

	var prs []*domain.PullRequest
	for rows.Next() {
		pr := &domain.PullRequest{}
		if err := rows.Scan(
			&pr.ID, &pr.CreatedAt, &pr.UpdatedAt, &pr.RepositoryID, &pr.RemediationJobID, &pr.ValidationExecutionID, &pr.Provider, &pr.ExternalID, &pr.BranchName, &pr.Title, &pr.Description, &pr.Status, &pr.MergedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan pull request: %w", err)
		}
		prs = append(prs, pr)
	}

	return prs, rows.Err()
}

// UpdatePullRequestStatus updates a pull request's status.
func (ps *PostgresStore) UpdatePullRequestStatus(ctx context.Context, id int64, status string) error {
	_, err := ps.db.Exec(ctx, `
		UPDATE pull_requests SET status = $1, updated_at = NOW() WHERE id = $2
	`, status, id)

	return err
}

// LogAuditEvent creates an audit event record.
func (ps *PostgresStore) LogAuditEvent(ctx context.Context, ae *domain.AuditEvent) (int64, error) {
	details, _ := json.Marshal(ae.Details)

	var id int64
	err := ps.db.QueryRow(ctx, `
		INSERT INTO audit_events (event_type, severity, actor, repository_id, scan_execution_id, finding_id, remediation_job_id, pull_request_id, details, outcome, error_message)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		RETURNING id
	`, ae.EventType, ae.Severity, ae.Actor, ae.RepositoryID, ae.ScanExecutionID, ae.FindingID, ae.RemediationJobID, ae.PullRequestID, details, ae.Outcome, ae.ErrorMessage).Scan(&id)

	return id, err
}

// ListAuditEvents retrieves audit events with optional filters.
func (ps *PostgresStore) ListAuditEvents(ctx context.Context, filters map[string]interface{}) ([]*domain.AuditEvent, error) {
	query := `SELECT id, created_at, event_type, severity, actor, repository_id, scan_execution_id, finding_id, remediation_job_id, pull_request_id, details, outcome, error_message FROM audit_events WHERE 1=1`
	var args []interface{}
	argNum := 1

	if eventType, ok := filters["event_type"].(string); ok {
		query += fmt.Sprintf(" AND event_type = $%d", argNum)
		args = append(args, eventType)
		argNum++
	}

	if severity, ok := filters["severity"].(string); ok {
		query += fmt.Sprintf(" AND severity = $%d", argNum)
		args = append(args, severity)
		argNum++
	}

	if repoID, ok := filters["repository_id"].(int64); ok {
		query += fmt.Sprintf(" AND repository_id = $%d", argNum)
		args = append(args, repoID)
		argNum++
	}

	// Bounded pagination: callers may narrow the limit but never exceed the cap.
	limit := 50
	if l, ok := filters["limit"].(int); ok && l > 0 && l <= 200 {
		limit = l
	}
	offset := 0
	if o, ok := filters["offset"].(int); ok && o > 0 {
		offset = o
	}
	query += fmt.Sprintf(" ORDER BY created_at DESC LIMIT %d OFFSET %d", limit, offset)

	rows, err := ps.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list audit events: %w", err)
	}
	defer rows.Close()

	var events []*domain.AuditEvent
	for rows.Next() {
		ae := &domain.AuditEvent{}
		var detailsJSON []byte

		if err := rows.Scan(
			&ae.ID, &ae.CreatedAt, &ae.EventType, &ae.Severity, &ae.Actor, &ae.RepositoryID, &ae.ScanExecutionID, &ae.FindingID, &ae.RemediationJobID, &ae.PullRequestID, &detailsJSON, &ae.Outcome, &ae.ErrorMessage,
		); err != nil {
			return nil, fmt.Errorf("failed to scan audit event: %w", err)
		}

		if len(detailsJSON) > 0 {
			json.Unmarshal(detailsJSON, &ae.Details)
		}

		events = append(events, ae)
	}

	return events, rows.Err()
}

// CreateFinding creates a new finding (alias for StoreFinding).
func (ps *PostgresStore) CreateFinding(ctx context.Context, f *domain.Finding) (int64, error) {
	var id int64
	err := ps.db.QueryRow(ctx, `
		INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status, created_at, updated_at, risk_score, cvss_score)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
		RETURNING id
	`, f.ScanExecutionID, f.RepositoryID, f.ExternalID, f.Scanner, f.Severity, f.Category, f.RuleID, f.RuleName, f.FilePath, f.StartLine, f.EndLine, f.Description, f.RemediationAdvice, f.Status, f.CreatedAt, f.UpdatedAt, f.RiskScore, f.CVSSScore).Scan(&id)

	return id, err
}

// GetFindingByExternalID retrieves a finding by external scanner ID.
func (ps *PostgresStore) GetFindingByExternalID(ctx context.Context, repositoryID int64, externalID string) (*domain.Finding, error) {
	f := &domain.Finding{}
	err := ps.db.QueryRow(ctx, `
		SELECT id, created_at, updated_at, scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status, status_changed_at, risk_score, cvss_score, finding_group_id
		FROM findings WHERE repository_id = $1 AND external_id = $2
	`, repositoryID, externalID).Scan(
		&f.ID, &f.CreatedAt, &f.UpdatedAt, &f.ScanExecutionID, &f.RepositoryID, &f.ExternalID, &f.Scanner, &f.Severity, &f.Category, &f.RuleID, &f.RuleName, &f.FilePath, &f.StartLine, &f.EndLine, &f.Description, &f.RemediationAdvice, &f.Status, &f.StatusChangedAt, &f.RiskScore, &f.CVSSScore, &f.FindingGroupID,
	)

	if err == pgx.ErrNoRows {
		return nil, nil
	}

	return f, err
}

// ListFindingsByScan retrieves findings for a specific scan execution.
func (ps *PostgresStore) ListFindingsByScan(ctx context.Context, scanExecutionID int64) ([]*domain.Finding, error) {
	rows, err := ps.db.Query(ctx, `
		SELECT id, created_at, updated_at, scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status, status_changed_at, risk_score, cvss_score, finding_group_id
		FROM findings WHERE scan_execution_id = $1 ORDER BY risk_score DESC, created_at DESC
	`, scanExecutionID)

	if err != nil {
		return nil, fmt.Errorf("failed to list findings by scan: %w", err)
	}
	defer rows.Close()

	var findings []*domain.Finding
	for rows.Next() {
		f := &domain.Finding{}
		if err := rows.Scan(
			&f.ID, &f.CreatedAt, &f.UpdatedAt, &f.ScanExecutionID, &f.RepositoryID, &f.ExternalID, &f.Scanner, &f.Severity, &f.Category, &f.RuleID, &f.RuleName, &f.FilePath, &f.StartLine, &f.EndLine, &f.Description, &f.RemediationAdvice, &f.Status, &f.StatusChangedAt, &f.RiskScore, &f.CVSSScore, &f.FindingGroupID,
		); err != nil {
			return nil, fmt.Errorf("failed to scan finding: %w", err)
		}
		findings = append(findings, f)
	}

	return findings, rows.Err()
}

// UpdateFinding updates an existing finding.
func (ps *PostgresStore) UpdateFinding(ctx context.Context, f *domain.Finding) error {
	_, err := ps.db.Exec(ctx, `
		UPDATE findings 
		SET scan_execution_id = $1, severity = $2, category = $3, rule_id = $4, rule_name = $5, 
		    file_path = $6, start_line = $7, end_line = $8, description = $9, remediation_advice = $10,
		    status = $11, updated_at = $12, risk_score = $13, cvss_score = $14
		WHERE id = $15
	`, f.ScanExecutionID, f.Severity, f.Category, f.RuleID, f.RuleName, f.FilePath, f.StartLine, f.EndLine, f.Description, f.RemediationAdvice, f.Status, time.Now(), f.RiskScore, f.CVSSScore, f.ID)

	return err
}

// UpsertFindingGroup creates or updates a deduplication group keyed by
// (repository_id, fingerprint), refreshing all aggregated columns.
func (ps *PostgresStore) UpsertFindingGroup(ctx context.Context, g *domain.FindingGroup) (int64, error) {
	var id int64
	err := ps.db.QueryRow(ctx, `
		INSERT INTO finding_groups (repository_id, fingerprint, scanner, category, rule_id, rule_name, file_path, start_line, severity, risk_score, first_seen_at, last_seen_at, occurrence_count, status)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (repository_id, fingerprint) DO UPDATE SET
			scanner = EXCLUDED.scanner,
			category = EXCLUDED.category,
			severity = EXCLUDED.severity,
			risk_score = EXCLUDED.risk_score,
			last_seen_at = EXCLUDED.last_seen_at,
			occurrence_count = EXCLUDED.occurrence_count,
			status = EXCLUDED.status,
			updated_at = NOW()
		RETURNING id
	`, g.RepositoryID, g.Fingerprint, g.Scanner, g.Category, g.RuleID, g.RuleName, g.FilePath, g.StartLine, g.Severity, g.RiskScore, g.FirstSeenAt, g.LastSeenAt, g.OccurrenceCount, g.Status).Scan(&id)
	return id, err
}

// AssignFindingGroup links findings to their deduplication group.
func (ps *PostgresStore) AssignFindingGroup(ctx context.Context, groupID int64, findingIDs []int64) error {
	_, err := ps.db.Exec(ctx, `
		UPDATE findings SET finding_group_id = $1, updated_at = NOW() WHERE id = ANY($2)
	`, groupID, findingIDs)
	return err
}

// ListFindingGroups retrieves deduplication groups for a repository,
// highest risk first.
func (ps *PostgresStore) ListFindingGroups(ctx context.Context, repositoryID int64) ([]*domain.FindingGroup, error) {
	rows, err := ps.db.Query(ctx, `
		SELECT id, created_at, updated_at, repository_id, fingerprint, scanner, category, rule_id, rule_name, file_path, start_line, severity, risk_score, first_seen_at, last_seen_at, occurrence_count, status
		FROM finding_groups WHERE repository_id = $1 ORDER BY risk_score DESC, id
	`, repositoryID)
	if err != nil {
		return nil, fmt.Errorf("failed to list finding groups: %w", err)
	}
	defer rows.Close()

	var groups []*domain.FindingGroup
	for rows.Next() {
		g := &domain.FindingGroup{}
		if err := rows.Scan(
			&g.ID, &g.CreatedAt, &g.UpdatedAt, &g.RepositoryID, &g.Fingerprint, &g.Scanner, &g.Category, &g.RuleID, &g.RuleName, &g.FilePath, &g.StartLine, &g.Severity, &g.RiskScore, &g.FirstSeenAt, &g.LastSeenAt, &g.OccurrenceCount, &g.Status,
		); err != nil {
			return nil, fmt.Errorf("failed to scan finding group: %w", err)
		}
		groups = append(groups, g)
	}
	return groups, rows.Err()
}

const proposalColumns = `id, created_at, updated_at, repository_id, finding_id, scan_execution_id, provider, model, status, title, explanation, diff, affected_files, redacted, error_message, requested_by, decided_by, decided_at, decision_reason, source_commit, pr_url, pr_number, pr_branch`

func scanProposal(row pgx.Row) (*domain.RemediationProposal, error) {
	p := &domain.RemediationProposal{}
	err := row.Scan(&p.ID, &p.CreatedAt, &p.UpdatedAt, &p.RepositoryID, &p.FindingID, &p.ScanExecutionID, &p.Provider, &p.Model, &p.Status, &p.Title, &p.Explanation, &p.Diff, &p.AffectedFiles, &p.Redacted, &p.ErrorMessage, &p.RequestedBy, &p.DecidedBy, &p.DecidedAt, &p.DecisionReason, &p.SourceCommit, &p.PRURL, &p.PRNumber, &p.PRBranch)
	if err != nil {
		return nil, err
	}
	if p.AffectedFiles == nil {
		p.AffectedFiles = []string{}
	}
	return p, nil
}

// CreateRemediationProposal persists a new proposal.
func (ps *PostgresStore) CreateRemediationProposal(ctx context.Context, p *domain.RemediationProposal) (int64, error) {
	var id int64
	err := ps.db.QueryRow(ctx, `
		INSERT INTO remediation_proposals (repository_id, finding_id, scan_execution_id, provider, model, status, title, explanation, diff, affected_files, redacted, error_message, requested_by, source_commit)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		RETURNING id
	`, p.RepositoryID, p.FindingID, p.ScanExecutionID, p.Provider, p.Model, p.Status, p.Title, p.Explanation, p.Diff, p.AffectedFiles, p.Redacted, p.ErrorMessage, p.RequestedBy, p.SourceCommit).Scan(&id)
	return id, err
}

// GetRemediationProposal retrieves a proposal by ID.
func (ps *PostgresStore) GetRemediationProposal(ctx context.Context, id int64) (*domain.RemediationProposal, error) {
	p, err := scanProposal(ps.db.QueryRow(ctx, `SELECT `+proposalColumns+` FROM remediation_proposals WHERE id = $1`, id))
	if err == pgx.ErrNoRows {
		return nil, errors.New("remediation proposal not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get remediation proposal: %w", err)
	}
	return p, nil
}

// ListRemediationProposals lists proposals, optionally filtered by
// repository_id, finding_id, or status. Newest first.
func (ps *PostgresStore) ListRemediationProposals(ctx context.Context, filters map[string]interface{}) ([]*domain.RemediationProposal, error) {
	query := `SELECT ` + proposalColumns + ` FROM remediation_proposals WHERE 1=1`
	var args []interface{}
	for _, key := range []string{"repository_id", "finding_id", "status"} {
		if v, ok := filters[key]; ok {
			args = append(args, v)
			query += fmt.Sprintf(" AND %s = $%d", key, len(args))
		}
	}
	query += " ORDER BY created_at DESC, id DESC"

	rows, err := ps.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list remediation proposals: %w", err)
	}
	defer rows.Close()

	proposals := []*domain.RemediationProposal{}
	for rows.Next() {
		p, err := scanProposal(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan remediation proposal: %w", err)
		}
		proposals = append(proposals, p)
	}
	return proposals, rows.Err()
}

// UpdateRemediationProposalDecision records a human decision on a proposal.
func (ps *PostgresStore) UpdateRemediationProposalDecision(ctx context.Context, id int64, status, decidedBy string, reason *string) error {
	_, err := ps.db.Exec(ctx, `
		UPDATE remediation_proposals
		SET status = $1, decided_by = $2, decision_reason = $3, decided_at = NOW(), updated_at = NOW()
		WHERE id = $4
	`, status, decidedBy, reason, id)
	return err
}

// UpdateRemediationProposalStatus sets a lifecycle status outside of human
// decisions (validating, validated, validation_failed, pr_created).
func (ps *PostgresStore) UpdateRemediationProposalStatus(ctx context.Context, id int64, status string, errorMsg *string) error {
	_, err := ps.db.Exec(ctx, `UPDATE remediation_proposals SET status = $1, error_message = $2, updated_at = NOW() WHERE id = $3`, status, errorMsg, id)
	return err
}

// SetRemediationProposalPullRequest records the created pull request.
func (ps *PostgresStore) SetRemediationProposalPullRequest(ctx context.Context, id int64, url string, number int, branch string) error {
	_, err := ps.db.Exec(ctx, `
		UPDATE remediation_proposals SET pr_url = $1, pr_number = $2, pr_branch = $3, status = 'pr_created', updated_at = NOW() WHERE id = $4
	`, url, number, branch, id)
	return err
}

const validationColumns = `id, created_at, updated_at, proposal_id, repository_id, status, source_commit, observed_commit, patch_applied, target_resolved, new_findings_count, new_findings, scanner, tests_status, tests_output, error_message, requested_by, started_at, completed_at`

func scanValidation(row pgx.Row) (*domain.ProposalValidation, error) {
	v := &domain.ProposalValidation{}
	err := row.Scan(&v.ID, &v.CreatedAt, &v.UpdatedAt, &v.ProposalID, &v.RepositoryID, &v.Status, &v.SourceCommit, &v.ObservedCommit, &v.PatchApplied, &v.TargetResolved, &v.NewFindingsCount, &v.NewFindings, &v.Scanner, &v.TestsStatus, &v.TestsOutput, &v.ErrorMessage, &v.RequestedBy, &v.StartedAt, &v.CompletedAt)
	if err != nil {
		return nil, err
	}
	if v.NewFindings == nil {
		v.NewFindings = []string{}
	}
	return v, nil
}

// CreateProposalValidation persists a new validation run.
func (ps *PostgresStore) CreateProposalValidation(ctx context.Context, v *domain.ProposalValidation) (int64, error) {
	var id int64
	err := ps.db.QueryRow(ctx, `
		INSERT INTO proposal_validations (proposal_id, repository_id, status, source_commit, scanner, requested_by, started_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id
	`, v.ProposalID, v.RepositoryID, v.Status, v.SourceCommit, v.Scanner, v.RequestedBy, v.StartedAt).Scan(&id)
	return id, err
}

// UpdateProposalValidation stores the outcome of a validation run.
func (ps *PostgresStore) UpdateProposalValidation(ctx context.Context, v *domain.ProposalValidation) error {
	if v.NewFindings == nil {
		v.NewFindings = []string{}
	}
	_, err := ps.db.Exec(ctx, `
		UPDATE proposal_validations
		SET status = $1, observed_commit = $2, patch_applied = $3, target_resolved = $4, new_findings_count = $5, new_findings = $6,
		    tests_status = $7, tests_output = $8, error_message = $9, completed_at = $10, updated_at = NOW()
		WHERE id = $11
	`, v.Status, v.ObservedCommit, v.PatchApplied, v.TargetResolved, v.NewFindingsCount, v.NewFindings, v.TestsStatus, v.TestsOutput, v.ErrorMessage, v.CompletedAt, v.ID)
	return err
}

// ListProposalValidations returns validation runs for a proposal, newest first.
func (ps *PostgresStore) ListProposalValidations(ctx context.Context, proposalID int64) ([]*domain.ProposalValidation, error) {
	rows, err := ps.db.Query(ctx, `SELECT `+validationColumns+` FROM proposal_validations WHERE proposal_id = $1 ORDER BY created_at DESC, id DESC`, proposalID)
	if err != nil {
		return nil, fmt.Errorf("failed to list proposal validations: %w", err)
	}
	defer rows.Close()
	out := []*domain.ProposalValidation{}
	for rows.Next() {
		v, err := scanValidation(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan proposal validation: %w", err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
