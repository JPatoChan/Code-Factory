package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/crypto"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/repository"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/scanner"
)

// Typed errors for authorization and scan lifecycle enforcement.
var (
	ErrRepositoryNotAuthorized = errors.New("repository is not authorized for scanning")
	ErrScanNotQueued           = errors.New("scan is not in a queued state")
	ErrUnsupportedScanner      = errors.New("unsupported scanner")
)

// supportedScanners is the allow-list of scanner names that can be requested.
var supportedScanners = map[string]bool{
	"semgrep":  true,
	"trivy":    true,
	"gitleaks": true,
}

const auditActor = "orchestrator"

// ScanService orchestrates security scanning workflows.
type ScanService struct {
	log    *slog.Logger
	store  repository.Store
	cipher *crypto.Cipher
}

// NewScanService creates a new ScanService instance.
func NewScanService(log *slog.Logger, store repository.Store, cipher *crypto.Cipher) *ScanService {
	return &ScanService{
		log:   log,
		store: store,
		cipher: cipher,
	}
}

// audit persists an audit event. Persistence failures are logged at error
// level so they are never silently discarded.
func (s *ScanService) audit(ctx context.Context, ev *domain.AuditEvent) {
	if _, err := s.store.LogAuditEvent(ctx, ev); err != nil {
		s.log.ErrorContext(ctx, "failed to persist audit event", "event_type", ev.EventType, "error", err)
	}
}

func auditEvent(eventType, severity, outcome string, repoID, scanID *int64) *domain.AuditEvent {
	actor := auditActor
	return &domain.AuditEvent{
		EventType:       eventType,
		Severity:        severity,
		Actor:           &actor,
		RepositoryID:    repoID,
		ScanExecutionID: scanID,
		Outcome:         &outcome,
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

	if !repo.Authorized {
		s.audit(ctx, auditEvent("scan_denied_unauthorized", "warning", "failure", &repositoryID, nil))
		return nil, ErrRepositoryNotAuthorized
	}

	// Validate the requested scanners and resolve defaults at initiation time
	// so the selection is persisted and survives service restarts.
	for _, name := range scannerNames {
		if !supportedScanners[name] {
			return nil, fmt.Errorf("%w: %s", ErrUnsupportedScanner, name)
		}
	}
	scannerNames = determineScanners(scannerNames)

	// Create scan execution record
	scanExecution := &domain.ScanExecution{
		RepositoryID: repositoryID,
		ScanType:     scanType,
		TriggeredBy:  triggeredBy,
		Status:       "queued",
		Scanners:     scannerNames,
	}

	scanID, err := s.store.CreateScanExecution(ctx, scanExecution)
	if err != nil {
		return nil, fmt.Errorf("failed to create scan execution: %w", err)
	}

	scanExecution.ID = scanID
	scanExecution.CreatedAt = time.Now()
	scanExecution.UpdatedAt = time.Now()

	s.audit(ctx, auditEvent("scan_initiated", "info", "success", &repositoryID, &scanID))
	s.log.InfoContext(ctx, "scan initiated", "scan_id", scanID, "repo_id", repositoryID, "triggered_by", triggeredBy)

	return scanExecution, nil
}

// PrepareExecution validates authorization and atomically transitions the scan
// from queued to running. It must be called before Run and before any
// repository content is cloned or scanned.
func (s *ScanService) PrepareExecution(ctx context.Context, scanExecutionID int64) (*domain.ScanExecution, error) {
	scan, err := s.store.GetScanExecution(ctx, scanExecutionID)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve scan execution: %w", err)
	}

	repo, err := s.store.GetRepository(ctx, scan.RepositoryID)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve repository: %w", err)
	}
	if repo == nil {
		return nil, fmt.Errorf("repository not found")
	}

	if !repo.Authorized {
		s.audit(ctx, auditEvent("scan_denied_unauthorized", "warning", "failure", &scan.RepositoryID, &scanExecutionID))
		return nil, ErrRepositoryNotAuthorized
	}

	// Atomic queued -> running transition prevents duplicate execution.
	ok, err := s.store.TransitionScanExecutionStatus(ctx, scanExecutionID, "queued", "running")
	if err != nil {
		return nil, fmt.Errorf("failed to transition scan status: %w", err)
	}
	if !ok {
		return nil, ErrScanNotQueued
	}

	s.audit(ctx, auditEvent("scan_started", "info", "success", &scan.RepositoryID, &scanExecutionID))
	return scan, nil
}

// ExecuteScan runs the actual scanning against a repository using the scan's
// persisted scanner selection. PrepareExecution must have succeeded for this
// scan before calling it.
func (s *ScanService) ExecuteScan(ctx context.Context, scan *domain.ScanExecution) error {
	scanExecutionID := scan.ID
	repositoryID := scan.RepositoryID
	scannerNames := determineScanners(scan.Scanners)

	repo, err := s.store.GetRepository(ctx, repositoryID)
	if err != nil {
		return fmt.Errorf("failed to retrieve repository: %w", err)
	}

	startTime := time.Now()

	// Prepare temporary workspace
	workspaceDir := filepath.Join(os.TempDir(), fmt.Sprintf("scan_%d_%d", repositoryID, scanExecutionID))
	if err := os.MkdirAll(workspaceDir, 0755); err != nil {
		errorMsg := fmt.Sprintf("failed to create workspace: %v", err)
		s.updateScanFailure(ctx, scanExecutionID, repositoryID, errorMsg)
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
	token, err := cloneToken(repo, s.cipher)
	if err != nil {
		s.updateScanFailure(ctx, scanExecutionID, repositoryID, "stored repository credential could not be decrypted")
		return err
	}
	if err := cloneRepository(ctx, repo.URL, repoPath, token); err != nil {
		errorMsg := fmt.Sprintf("failed to prepare repository: %v", err)
		s.updateScanFailure(ctx, scanExecutionID, repositoryID, errorMsg)
		return err
	}

	// Execute scanners
	var totalFindings int
	var scanErrors []string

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
		persisted, err := scanner.PersistFindings(ctx, result.Findings, scanExecutionID, repositoryID, scannerName, s.store)
		if err != nil {
			s.log.ErrorContext(ctx, "failed to persist findings", "scan_id", scanExecutionID, "scanner", scannerName, "error", err)
			scanErrors = append(scanErrors, fmt.Sprintf("%s findings persistence: %v", scannerName, err))
			continue
		}

		totalFindings += len(persisted)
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

	if err := s.store.UpdateScanExecutionResult(ctx, scanExecutionID, status, totalFindings, errorMsg); err != nil {
		s.log.ErrorContext(ctx, "failed to update final scan status", "scan_id", scanExecutionID, "error", err)
	}

	// Recompute deduplication groups from the full finding set.
	if err := GroupFindings(ctx, s.store, repositoryID); err != nil {
		s.log.ErrorContext(ctx, "failed to group findings", "scan_id", scanExecutionID, "error", err)
	}

	if status == "completed" {
		s.audit(ctx, auditEvent("scan_completed", "info", "success", &repositoryID, &scanExecutionID))
	} else {
		ev := auditEvent("scan_failed", "error", "failure", &repositoryID, &scanExecutionID)
		ev.ErrorMessage = errorMsg
		s.audit(ctx, ev)
	}

	return nil
}

func (s *ScanService) updateScanFailure(ctx context.Context, scanExecutionID, repositoryID int64, errorMsg string) {
	msg := errorMsg
	if err := s.store.UpdateScanExecutionStatus(ctx, scanExecutionID, "failed", &msg); err != nil {
		s.log.ErrorContext(ctx, "failed to update scan status to failed", "scan_id", scanExecutionID, "error", err)
	}
	ev := auditEvent("scan_failed", "error", "failure", &repositoryID, &scanExecutionID)
	ev.ErrorMessage = &msg
	s.audit(ctx, ev)
}

// determineScanners returns the list of scanners to execute.
func determineScanners(requested []string) []string {
	if len(requested) > 0 {
		return requested
	}
	// Default scanners
	return []string{"semgrep", "trivy"}
}

// cloneToken returns the credential used to clone a repository: the
// repository's own authorization token, falling back to the platform-wide
// GITHUB_TOKEN. Only authorized repositories may use credentials.
func cloneToken(repo *domain.Repository, c *crypto.Cipher) (string, error) {
	if !repo.Authorized {
		return "", nil
	}
	if repo.AuthorizationToken != "" {
		return c.Decrypt(repo.AuthorizationToken)
	}
	return os.Getenv("GITHUB_TOKEN"), nil
}

// PrepareWorkspace materializes a repository checkout for read-only analysis
// (used by remediation). The caller must invoke the returned cleanup.
func (s *ScanService) PrepareWorkspace(ctx context.Context, repo *domain.Repository) (string, func(), error) {
	dir, err := os.MkdirTemp("", fmt.Sprintf("remediation_%d_", repo.ID))
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	token, err := cloneToken(repo, s.cipher)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	repoPath := filepath.Join(dir, "repo")
	if err := cloneRepository(ctx, repo.URL, repoPath, token); err != nil {
		cleanup()
		return "", nil, err
	}
	return repoPath, cleanup, nil
}

// gitAuthEnv builds the environment for an authenticated git invocation.
// The token is passed as an HTTP extra header through git's environment
// configuration so it never appears in the URL, argv, logs, or the clone's
// .git/config, and scoped to the repository host only.
func gitAuthEnv(repoURL, token string) []string {
	env := append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if token == "" {
		return env
	}
	u, err := url.Parse(repoURL)
	if err != nil || u.Host == "" || u.Scheme != "https" {
		return env
	}
	// Preserve any GIT_CONFIG_* entries already present in the environment.
	idx := 0
	if n, err := strconv.Atoi(os.Getenv("GIT_CONFIG_COUNT")); err == nil && n > 0 {
		idx = n
	}
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	return append(env,
		fmt.Sprintf("GIT_CONFIG_COUNT=%d", idx+1),
		fmt.Sprintf("GIT_CONFIG_KEY_%d=http.%s://%s/.extraheader", idx, u.Scheme, u.Host),
		fmt.Sprintf("GIT_CONFIG_VALUE_%d=AUTHORIZATION: basic %s", idx, basic),
	)
}

// cloneRepository clones a repository to a local path.
func cloneRepository(ctx context.Context, repoURL, destPath, token string) error {
	// Local repository paths are copied rather than cloned.
	if info, err := os.Stat(repoURL); err == nil && info.IsDir() {
		return copyDir(repoURL, destPath)
	}

	cmd := exec.CommandContext(ctx, "git", "clone", "--depth", "1", repoURL, destPath)
	cmd.Env = gitAuthEnv(repoURL, token)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if strings.Contains(msg, "Authentication failed") || strings.Contains(msg, "could not read Username") || strings.Contains(msg, "Repository not found") {
			return fmt.Errorf("failed to clone repository: authentication required or repository not accessible (set a repository token or GITHUB_TOKEN)")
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
