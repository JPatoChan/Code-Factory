package domain

import (
	"time"
)

// Repository represents a registered source code repository.
type Repository struct {
	ID                      int64
	CreatedAt              time.Time
	UpdatedAt              time.Time
	URL                    string
	Owner                  string
	Name                   string
	Authorized             bool
	AuthorizationToken     string // Never logged or exposed
	DefaultBranch          string
	IsPublic               bool
	LastAccessedAt         *time.Time
	Status                 string // registered, active, suspended, removed
	StatusMessage          *string
}

// ScanExecution represents a repository scan.
type ScanExecution struct {
	ID             int64
	CreatedAt      time.Time
	UpdatedAt      time.Time
	RepositoryID   int64
	ScanType       string // full, incremental, targeted
	TriggeredBy    string // manual, scheduled, webhook, remediation_validation
	StartedAt      *time.Time
	CompletedAt    *time.Time
	Status         string // queued, running, completed, failed, cancelled
	FindingsCount  int
	ErrorMessage   *string
	Scanners       []string // requested scanners, persisted across restarts
}

// Finding represents a detected security issue.
type Finding struct {
	ID                    int64
	CreatedAt             time.Time
	UpdatedAt             time.Time
	ScanExecutionID       int64
	RepositoryID          int64
	ExternalID            string // Scanner's unique ID
	Scanner               string // semgrep, trivy, gitleaks, etc.
	Severity              string // critical, high, medium, low, info
	Category              string // dependency, secret, misconfiguration, vulnerability, code-quality
	RuleID                *string
	RuleName              string
	FilePath              string
	StartLine             *int
	EndLine               *int
	Description           *string
	RemediationAdvice     *string
	Status                string // open, remediated, false_positive, ignored, suppressed
	StatusChangedAt       *time.Time
	RiskScore             int      // heuristic 0-100, see internal/risk
	CVSSScore             *float64 // standardized CVSS base score, when reported
	FindingGroupID        *int64   // deduplication group membership
}

// FindingGroup represents one unique vulnerability deduplicated across scans
// and scanners. Original findings are preserved and linked via FindingGroupID.
type FindingGroup struct {
	ID              int64
	CreatedAt       time.Time
	UpdatedAt       time.Time
	RepositoryID    int64
	Fingerprint     string
	Scanner         string // comma-joined distinct detection sources
	Category        string
	RuleID          *string
	RuleName        string
	FilePath        string
	StartLine       *int
	Severity        string
	RiskScore       int
	FirstSeenAt     time.Time
	LastSeenAt      time.Time
	OccurrenceCount int
	Status          string
}

// RemediationProposal is a reviewable, LLM-assisted patch for one finding.
// Proposals are persisted only; approval never touches the repository.
type RemediationProposal struct {
	ID              int64
	CreatedAt       time.Time
	UpdatedAt       time.Time
	RepositoryID    int64
	FindingID       int64
	ScanExecutionID *int64
	Provider        string
	Model           *string
	Status          string // proposed, approved, rejected, failed, unsupported
	Title           string
	Explanation     string
	Diff            string // unified diff, secret values redacted
	AffectedFiles   []string
	Redacted        bool
	ErrorMessage    *string
	RequestedBy     string
	DecidedBy       *string
	DecidedAt       *time.Time
	DecisionReason  *string
	SourceCommit    string // repository revision the diff was generated against
	PRURL           *string
	PRNumber        *int
	PRBranch        *string
}

// ProposalValidation records one disposable-workspace verification of an
// approved proposal: patch application, targeted re-scan, and isolated tests.
type ProposalValidation struct {
	ID               int64
	CreatedAt        time.Time
	UpdatedAt        time.Time
	ProposalID       int64
	RepositoryID     int64
	Status           string // running, passed, failed, stale, error
	SourceCommit     string
	ObservedCommit   string
	PatchApplied     bool
	TargetResolved   bool
	NewFindingsCount int
	NewFindings      []string
	Scanner          string
	TestsStatus      string // skipped, passed, failed, timeout, error
	TestsOutput      string
	ErrorMessage     *string
	RequestedBy      string
	StartedAt        time.Time
	CompletedAt      *time.Time
}

// RemediationJob represents an attempt to fix a finding.
type RemediationJob struct {
	ID                      int64
	CreatedAt               time.Time
	UpdatedAt               time.Time
	RepositoryID            int64
	FindingID               int64
	Status                  string // pending, running, completed, failed, cancelled
	StatusMessage           *string
	StartedAt               *time.Time
	CompletedAt             *time.Time
	GeneratedPatch          *string // Unified diff
	PatchValidationStatus   *string // pending, valid, failed
}

// ValidationExecution represents testing a generated patch.
type ValidationExecution struct {
	ID                      int64
	CreatedAt               time.Time
	UpdatedAt               time.Time
	RemediationJobID        int64
	Status                  string // pending, running, completed, failed, error
	StartedAt               *time.Time
	CompletedAt             *time.Time
	AppliedSuccessfully     *bool
	BuildSucceeded          *bool
	TestsPassed             *bool
	FindingsBeforeCount     *int
	FindingsAfterCount      *int
	FindingsResolvedCount   *int
	ExecutionLog            *string
	ErrorMessage            *string
}

// PullRequest represents a proposed code change.
type PullRequest struct {
	ID                      int64
	CreatedAt               time.Time
	UpdatedAt               time.Time
	RepositoryID            int64
	RemediationJobID        int64
	ValidationExecutionID   *int64
	Provider                string // github, gitlab, gitea, etc.
	ExternalID              string // Provider's PR/MR ID
	BranchName              string
	Title                   string
	Description             *string
	Status                  string // draft, open, approved, merged, rejected, closed
	MergedAt                *time.Time
}

// AuditEvent represents a recorded action.
type AuditEvent struct {
	ID                      int64
	CreatedAt               time.Time
	EventType               string
	Severity                string // info, warning, error
	Actor                   *string
	RepositoryID            *int64
	ScanExecutionID         *int64
	FindingID               *int64
	RemediationJobID        *int64
	PullRequestID           *int64
	Details                 map[string]interface{}
	Outcome                 *string // success, failure, error
	ErrorMessage            *string
}
