package scanner

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/risk"
)

// Result represents the output from a scanner execution.
type Result struct {
	Findings []Finding
	Error    error
	Duration time.Duration
}

// Finding represents a normalized finding from any scanner.
type Finding struct {
	ExternalID        string    // Scanner's unique ID
	Severity          string    // critical, high, medium, low, info
	Category          string    // dependency, secret, misconfiguration, vulnerability, code-quality
	RuleID            string    // e.g., semgrep rule ID
	RuleName          string    // Human-readable rule name
	FilePath          string    // Relative to repository root
	StartLine         int
	EndLine           *int
	Description       string
	RemediationAdvice string
	CVSS              *float64 // standardized CVSS base score, when reported
}

// RelPath normalizes a scanner-reported file path to a repository-relative,
// forward-slash form so all scanners report comparable locations.
func RelPath(repoPath, p string) string {
	if p == "" {
		return p
	}
	if filepath.IsAbs(p) {
		if rel, err := filepath.Rel(repoPath, p); err == nil && !strings.HasPrefix(rel, "..") {
			p = rel
		}
	}
	p = filepath.ToSlash(p)
	p = strings.TrimPrefix(p, "./")
	return strings.TrimPrefix(p, "/")
}

// Scanner defines the interface for a security scanner.
type Scanner interface {
	Name() string
	Scan(ctx context.Context, repoPath string) ([]Finding, error)
}

// Config holds scanner configuration options.
type Config struct {
	Timeout time.Duration
}

// DefaultConfig returns default scanner configuration.
func DefaultConfig() Config {
	return Config{
		Timeout: 5 * time.Minute,
	}
}

// Execute runs a scanner on a repository and returns normalized findings.
func Execute(ctx context.Context, scanner Scanner, repoPath string, cfg Config) Result {
	start := time.Now()
	
	// Apply timeout
	scanCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	
	findings, err := scanner.Scan(scanCtx, repoPath)
	
	return Result{
		Findings: findings,
		Error:    err,
		Duration: time.Since(start),
	}
}

// PersistFindings converts normalized findings into domain findings and persists them.
func PersistFindings(ctx context.Context, findings []Finding, scanExecutionID, repositoryID int64, scannerName string, store interface {
	CreateFinding(context.Context, *domain.Finding) (int64, error)
	GetFindingByExternalID(context.Context, int64, string) (*domain.Finding, error)
	UpdateFinding(context.Context, *domain.Finding) error
}) ([]domain.Finding, error) {
	var persisted []domain.Finding
	
	for _, f := range findings {
		// Check if finding already exists
		existing, _ := store.GetFindingByExternalID(ctx, repositoryID, f.ExternalID)
		
		domainFinding := &domain.Finding{
			ScanExecutionID:   scanExecutionID,
			RepositoryID:      repositoryID,
			ExternalID:        f.ExternalID,
			Scanner:           scannerName,
			Severity:          f.Severity,
			Category:          f.Category,
			RuleID:            &f.RuleID,
			RuleName:          f.RuleName,
			FilePath:          f.FilePath,
			StartLine:         &f.StartLine,
			EndLine:           f.EndLine,
			Description:       &f.Description,
			RemediationAdvice: &f.RemediationAdvice,
			Status:            "open",
			RiskScore:         risk.Score(f.Severity, f.Category, f.RuleID, f.CVSS),
			CVSSScore:         f.CVSS,
		}
		
		var id int64
		var err error
		
		if existing != nil {
			// Update existing finding, preserving triage decisions and any
			// previously recorded CVSS score the rescan did not report.
			domainFinding.ID = existing.ID
			domainFinding.CreatedAt = existing.CreatedAt
			domainFinding.UpdatedAt = time.Now()
			switch existing.Status {
			case "ignored", "suppressed", "false_positive":
				domainFinding.Status = existing.Status
			}
			if domainFinding.CVSSScore == nil && existing.CVSSScore != nil {
				domainFinding.CVSSScore = existing.CVSSScore
				domainFinding.RiskScore = risk.Score(f.Severity, f.Category, f.RuleID, existing.CVSSScore)
			}
			err = store.UpdateFinding(ctx, domainFinding)
			id = existing.ID
		} else {
			// Create new finding
			domainFinding.CreatedAt = time.Now()
			domainFinding.UpdatedAt = time.Now()
			id, err = store.CreateFinding(ctx, domainFinding)
			domainFinding.ID = id
		}
		
		if err != nil {
			return nil, fmt.Errorf("failed to persist finding: %w", err)
		}
		
		persisted = append(persisted, *domainFinding)
	}
	
	return persisted, nil
}
