package repository

import (
	"context"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
)

// Store defines database operations.
type Store interface {
	// Repositories
	RegisterRepository(ctx context.Context, r *domain.Repository) (int64, error)
	GetRepository(ctx context.Context, id int64) (*domain.Repository, error)
	GetRepositoryByURL(ctx context.Context, url string) (*domain.Repository, error)
	ListRepositories(ctx context.Context, filters map[string]interface{}) ([]*domain.Repository, error)
	UpdateRepository(ctx context.Context, r *domain.Repository) error
	DeleteRepository(ctx context.Context, id int64) error

	// Scan Executions
	CreateScanExecution(ctx context.Context, se *domain.ScanExecution) (int64, error)
	GetScanExecution(ctx context.Context, id int64) (*domain.ScanExecution, error)
	ListScanExecutions(ctx context.Context, repositoryID int64) ([]*domain.ScanExecution, error)
	UpdateScanExecutionStatus(ctx context.Context, id int64, status string, errorMsg *string) error
	// TransitionScanExecutionStatus atomically moves a scan from one status to
	// another, returning false when the scan was not in the expected status.
	TransitionScanExecutionStatus(ctx context.Context, id int64, fromStatus, toStatus string) (bool, error)

	// Findings
	StoreFinding(ctx context.Context, f *domain.Finding) (int64, error)
	CreateFinding(ctx context.Context, f *domain.Finding) (int64, error)
	GetFinding(ctx context.Context, id int64) (*domain.Finding, error)
	GetFindingByExternalID(ctx context.Context, repositoryID int64, externalID string) (*domain.Finding, error)
	ListFindings(ctx context.Context, repositoryID int64) ([]*domain.Finding, error)
	ListFindingsByScan(ctx context.Context, scanExecutionID int64) ([]*domain.Finding, error)
	FindingsByStatus(ctx context.Context, repositoryID int64, status string) ([]*domain.Finding, error)
	UpdateFinding(ctx context.Context, f *domain.Finding) error
	UpdateFindingStatus(ctx context.Context, id int64, status string) error

	// Remediation Jobs
	CreateRemediationJob(ctx context.Context, rj *domain.RemediationJob) (int64, error)
	GetRemediationJob(ctx context.Context, id int64) (*domain.RemediationJob, error)
	ListRemediationJobs(ctx context.Context, repositoryID int64) ([]*domain.RemediationJob, error)
	UpdateRemediationJobStatus(ctx context.Context, id int64, status, msg *string) error
	UpdateRemediationJobPatch(ctx context.Context, id int64, patch string) error

	// Validation Executions
	CreateValidationExecution(ctx context.Context, ve *domain.ValidationExecution) (int64, error)
	GetValidationExecution(ctx context.Context, id int64) (*domain.ValidationExecution, error)
	UpdateValidationExecution(ctx context.Context, ve *domain.ValidationExecution) error

	// Pull Requests
	CreatePullRequest(ctx context.Context, pr *domain.PullRequest) (int64, error)
	GetPullRequest(ctx context.Context, id int64) (*domain.PullRequest, error)
	GetPullRequestByExternalID(ctx context.Context, externalID string) (*domain.PullRequest, error)
	ListPullRequests(ctx context.Context, repositoryID int64) ([]*domain.PullRequest, error)
	UpdatePullRequestStatus(ctx context.Context, id int64, status string) error

	// Audit Events
	LogAuditEvent(ctx context.Context, ae *domain.AuditEvent) (int64, error)
	ListAuditEvents(ctx context.Context, filters map[string]interface{}) ([]*domain.AuditEvent, error)
}
