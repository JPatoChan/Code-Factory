package service

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/repository"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/scanner"
)

// ScanService orchestrates security scanning workflows.
type ScanService struct {
	log   *slog.Logger
	store repository.Store
}

// NewScanService creates a new ScanService instance.
func NewScanService(log *slog.Logger, store repository.Store) *ScanService {
	return &ScanService{
		log:   log,
		store: store,
	}
}

// InitiateScan starts a new security scan for a repository.
func (s *ScanService) InitiateScan(ctx context.Context, repositoryID int64, scanType string, triggeredBy string, scannerNames []string) (*domain.ScanExecution, error) {
	repo, err := s.store.GetRepository(ctx, repositoryID)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve repository: %w", err)
	}

	if repo == nil {
		return nil, fmt.Errorf("repository not found")
	}

	// Create scan execution record
	scanExecution := &domain.ScanExecution{
		RepositoryID: repositoryID,
		ScanType:     scanType,
		TriggeredBy:  triggeredBy,
		Status:       "queued",
	}

	scanID, err := s.store.CreateScanExecution(ctx, scanExecution)
	if err != nil {
		return nil, fmt.Errorf("failed to create scan execution: %w", err)
	}

	scanExecution.ID = scanID
	scanExecution.CreatedAt = time.Now()
	scanExecution.UpdatedAt = time.Now()

	// Log audit event
	s.log.InfoContext(ctx, "scan initiated", "scan_id", scanID, "repo_id", repositoryID, "triggered_by", triggeredBy)

	return scanExecution, nil
}

// ExecuteScan runs the actual scanning against a repository.
func (s *ScanService) ExecuteScan(ctx context.Context, scanExecutionID int64, repositoryID int64, scannerNames []string) error {
	scan, err := s.store.GetScanExecution(ctx, scanExecutionID)
	if err != nil {
		return fmt.Errorf("failed to retrieve scan execution: %w", err)
	}

	repo, err := s.store.GetRepository(ctx, repositoryID)
	if err != nil {
		return fmt.Errorf("failed to retrieve repository: %w", err)
	}

	// Mark scan as running
	startTime := time.Now()
	if err := s.store.UpdateScanExecutionStatus(ctx, scanExecutionID, "running", nil); err != nil {
		s.log.ErrorContext(ctx, "failed to update scan status to running", "scan_id", scanExecutionID, "error", err)
	}

	// Prepare temporary workspace
	workspaceDir := filepath.Join(os.TempDir(), fmt.Sprintf("scan_%d_%d", repositoryID, scanExecutionID))
	if err := os.MkdirAll(workspaceDir, 0755); err != nil {
		errorMsg := fmt.Sprintf("failed to create workspace: %v", err)
		s.updateScanFailure(ctx, scanExecutionID, errorMsg)
		return err
	}

	defer func() {
		// Cleanup workspace
		if err := os.RemoveAll(workspaceDir); err != nil {
			s.log.WarnContext(ctx, "failed to clean up workspace", "path", workspaceDir, "error", err)
		}
	}()

	// Clone or prepare repository
	repoPath := filepath.Join(workspaceDir, "repo")
	if err := cloneRepository(ctx, repo.URL, repoPath); err != nil {
		errorMsg := fmt.Sprintf("failed to prepare repository: %v", err)
		s.updateScanFailure(ctx, scanExecutionID, errorMsg)
		return err
	}

	// Execute scanners
	var totalFindings int
	var scanErrors []string

	scannerNames = determineScanners(scannerNames)

	for _, scannerName := range scannerNames {
		s.log.InfoContext(ctx, "executing scanner", "scan_id", scanExecutionID, "scanner", scannerName)

		var sc scanner.Scanner
		switch scannerName {
		case "semgrep":
			sc = scanner.NewSemgrep("p/security-audit")
		case "trivy":
			sc = scanner.NewTrivy()
		case "gitleaks":
			sc = scanner.NewGitLeaks()
		default:
			s.log.WarnContext(ctx, "unknown scanner", "scanner", scannerName)
			continue
		}

		cfg := scanner.DefaultConfig()
		result := scanner.Execute(ctx, sc, repoPath, cfg)

		if result.Error != nil {
			s.log.ErrorContext(ctx, "scanner execution failed", "scan_id", scanExecutionID, "scanner", scannerName, "error", result.Error)
			scanErrors = append(scanErrors, fmt.Sprintf("%s: %v", scannerName, result.Error))
			continue
		}

		s.log.InfoContext(ctx, "scanner completed", "scan_id", scanExecutionID, "scanner", scannerName, "findings_count", len(result.Findings), "duration", result.Duration)

		// Persist findings
		if _, err := scanner.PersistFindings(ctx, result.Findings, scanExecutionID, repositoryID, scannerName, s.store); err != nil {
			s.log.ErrorContext(ctx, "failed to persist findings", "scan_id", scanExecutionID, "scanner", scannerName, "error", err)
			scanErrors = append(scanErrors, fmt.Sprintf("%s findings persistence: %v", scannerName, err))
			continue
		}

		totalFindings += len(result.Findings)
	}

	// Update scan status
	status := "completed"
	var errorMsg *string
	if len(scanErrors) > 0 {
		status = "failed"
		msg := "scan completed with errors"
		errorMsg = &msg
		s.log.ErrorContext(ctx, "scan completed with errors", "scan_id", scanExecutionID, "errors", scanErrors)
	}

	endTime := time.Now()
	scan.Status = status
	scan.FindingsCount = totalFindings
	scan.StartedAt = &startTime
	scan.CompletedAt = &endTime
	scan.ErrorMessage = errorMsg
	scan.UpdatedAt = endTime

	if err := s.store.UpdateScanExecutionStatus(ctx, scanExecutionID, status, errorMsg); err != nil {
		s.log.ErrorContext(ctx, "failed to update final scan status", "scan_id", scanExecutionID, "error", err)
	}

	return nil
}

func (s *ScanService) updateScanFailure(ctx context.Context, scanExecutionID int64, errorMsg string) {
	msg := errorMsg
	if err := s.store.UpdateScanExecutionStatus(ctx, scanExecutionID, "failed", &msg); err != nil {
		s.log.ErrorContext(ctx, "failed to update scan status to failed", "scan_id", scanExecutionID, "error", err)
	}
}

// determineScanners returns the list of scanners to execute.
func determineScanners(requested []string) []string {
	if len(requested) > 0 {
		return requested
	}
	// Default scanners
	return []string{"semgrep", "trivy"}
}

// cloneRepository clones a repository to a local path.
func cloneRepository(ctx context.Context, repoURL, destPath string) error {
	cmd := exec.CommandContext(ctx, "git", "clone", repoURL, destPath)
	if err := cmd.Run(); err != nil {
		// Fallback for local repository paths
		if _, err := os.Stat(repoURL); err == nil {
			// Copy local directory
			return copyDir(repoURL, destPath)
		}
		return fmt.Errorf("failed to clone repository: %w", err)
	}
	return nil
}

// copyDir recursively copies a directory.
func copyDir(src, dst string) error {
	cmd := exec.Command("cp", "-r", src+"/.", dst)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to copy directory: %w", err)
	}
	return nil
}
