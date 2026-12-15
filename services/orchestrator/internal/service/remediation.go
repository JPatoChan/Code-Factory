package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/remediation"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/repository"
)

var (
	ErrProposalNotFound      = errors.New("remediation proposal not found")
	ErrInvalidTransition     = errors.New("proposal is not in a state that allows this decision")
	ErrFindingNotActionable  = errors.New("finding is not open")
	ErrProviderUnavailable   = errors.New("remediation provider unavailable")
	ErrUnsafeProposal        = errors.New("provider proposed an unsafe change")
	errProposalNoChanges     = errors.New("provider returned no changes")
	maxProposalAffectedFiles = 5
)

// Workspace materializes an authorized repository for read-only analysis and
// returns its root plus a cleanup function.
type Workspace func(ctx context.Context, repo *domain.Repository) (string, func(), error)

// RemediationService generates and tracks human-reviewed fix proposals.
// Approval records a decision only; the repository is never modified here.
type RemediationService struct {
	log       *slog.Logger
	store     repository.Store
	provider  remediation.Provider
	workspace Workspace
	deps      ValidationDeps
}

func NewRemediationService(log *slog.Logger, store repository.Store, provider remediation.Provider, ws Workspace, deps ValidationDeps) *RemediationService {
	return &RemediationService{log: log, store: store, provider: provider, workspace: ws, deps: deps}
}

// Generate produces a proposal for a finding. Provider failures and
// unsupported findings are persisted as terminal proposals rather than
// surfaced as errors so reviewers can see what was attempted.
func (rs *RemediationService) Generate(ctx context.Context, findingID int64, requestedBy string) (*domain.RemediationProposal, error) {
	if rs.provider == nil {
		return nil, ErrProviderUnavailable
	}
	finding, err := rs.store.GetFinding(ctx, findingID)
	if err != nil || finding == nil {
		return nil, fmt.Errorf("finding not found")
	}
	repo, err := rs.store.GetRepository(ctx, finding.RepositoryID)
	if err != nil {
		return nil, err
	}
	if !repo.Authorized {
		return nil, ErrRepositoryNotAuthorized
	}
	if finding.Status != "open" {
		return nil, ErrFindingNotActionable
	}

	scanID := finding.ScanExecutionID
	model := rs.provider.Model()
	proposal := &domain.RemediationProposal{
		RepositoryID:    repo.ID,
		FindingID:       finding.ID,
		ScanExecutionID: &scanID,
		Provider:        rs.provider.Name(),
		Model:           &model,
		RequestedBy:     requestedBy,
		AffectedFiles:   []string{},
	}

	status, err := rs.build(ctx, repo, finding, proposal)
	proposal.Status = status
	if err != nil {
		msg := err.Error()
		proposal.ErrorMessage = &msg
	}

	id, err := rs.store.CreateRemediationProposal(ctx, proposal)
	if err != nil {
		return nil, fmt.Errorf("failed to persist proposal: %w", err)
	}
	proposal.ID = id
	proposal.CreatedAt = time.Now()
	proposal.UpdatedAt = proposal.CreatedAt

	outcome := "success"
	if status != "proposed" {
		outcome = "failure"
	}
	ev := auditEvent("remediation_proposed", "info", outcome, &repo.ID, &scanID)
	ev.ErrorMessage = proposal.ErrorMessage
	rs.audit(ctx, ev)
	return proposal, nil
}

// build fills title/explanation/diff and returns the resulting status.
func (rs *RemediationService) build(ctx context.Context, repo *domain.Repository, f *domain.Finding, p *domain.RemediationProposal) (string, error) {
	root, cleanup, err := rs.workspace(ctx, repo)
	if err != nil {
		rs.log.ErrorContext(ctx, "remediation workspace failed", "finding_id", f.ID, "error", err)
		return "failed", fmt.Errorf("repository could not be prepared for analysis")
	}
	defer cleanup()

	rel, err := remediation.ValidatePath(root, f.FilePath)
	if err != nil {
		return "unsupported", fmt.Errorf("finding path is not a safe repository file")
	}
	p.SourceCommit = remediation.Revision(ctx, root, []string{rel})
	content, err := readBounded(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return "unsupported", fmt.Errorf("affected file is not available in the repository")
	}

	start, end := 0, 0
	if f.StartLine != nil {
		start = *f.StartLine
	}
	if f.EndLine != nil {
		end = *f.EndLine
	}
	if f.Category == "secret" {
		content, p.Redacted = remediation.RedactLines(content, start, end)
	}

	req := remediation.Request{
		Finding: remediation.FindingContext{
			ID: f.ID, Scanner: f.Scanner, Severity: f.Severity, Category: f.Category,
			RuleID: deref(f.RuleID), RuleName: f.RuleName, FilePath: rel,
			StartLine: start, EndLine: end, Description: deref(f.Description), Advice: deref(f.RemediationAdvice),
		},
		Files: []remediation.File{{Path: rel, Content: content}},
	}

	resp, err := rs.provider.Propose(ctx, req)
	if err != nil {
		if errors.Is(err, remediation.ErrUnsupported) {
			return "unsupported", err
		}
		rs.log.ErrorContext(ctx, "remediation provider failed", "finding_id", f.ID, "provider", rs.provider.Name(), "error", err)
		return "failed", fmt.Errorf("%w: %s", ErrProviderUnavailable, rs.provider.Name())
	}

	// Only files sent to the provider may change, and every path must be
	// safe; anything else is rejected outright.
	if len(resp.Files) == 0 || len(resp.Files) > maxProposalAffectedFiles {
		return "failed", errProposalNoChanges
	}
	allowed := map[string]string{rel: content}
	var diff string
	for _, file := range resp.Files {
		clean, err := remediation.ValidatePath(root, file.Path)
		if err != nil {
			rs.audit(ctx, auditEvent("remediation_rejected_unsafe", "warning", "failure", &repo.ID, nil))
			return "failed", fmt.Errorf("%w: %s", ErrUnsafeProposal, file.Path)
		}
		original, ok := allowed[clean]
		if !ok {
			rs.audit(ctx, auditEvent("remediation_rejected_unsafe", "warning", "failure", &repo.ID, nil))
			return "failed", fmt.Errorf("%w: %s is outside the finding scope", ErrUnsafeProposal, clean)
		}
		if len(file.Content) > remediation.MaxFileBytes {
			return "failed", fmt.Errorf("%w: proposed content too large", ErrUnsafeProposal)
		}
		if d := remediation.UnifiedDiff(clean, original, file.Content); d != "" {
			diff += d
			p.AffectedFiles = append(p.AffectedFiles, clean)
		}
	}
	if diff == "" {
		return "failed", errProposalNoChanges
	}
	p.Title = resp.Title
	if p.Title == "" {
		p.Title = fmt.Sprintf("Fix %s in %s", f.RuleName, rel)
	}
	p.Explanation = resp.Explanation
	p.Diff = diff
	return "proposed", nil
}

// Approve records human approval. It requires an authorized repository and
// a pending proposal, and does not apply the change.
func (rs *RemediationService) Approve(ctx context.Context, id int64, decidedBy string) (*domain.RemediationProposal, error) {
	return rs.decide(ctx, id, "approved", decidedBy, nil, []string{"proposed"})
}

// Reject records human rejection of a pending or approved proposal.
func (rs *RemediationService) Reject(ctx context.Context, id int64, decidedBy string, reason *string) (*domain.RemediationProposal, error) {
	return rs.decide(ctx, id, "rejected", decidedBy, reason, []string{"proposed", "approved"})
}

func (rs *RemediationService) decide(ctx context.Context, id int64, status, decidedBy string, reason *string, from []string) (*domain.RemediationProposal, error) {
	p, err := rs.store.GetRemediationProposal(ctx, id)
	if err != nil || p == nil {
		return nil, ErrProposalNotFound
	}
	repo, err := rs.store.GetRepository(ctx, p.RepositoryID)
	if err != nil {
		return nil, err
	}
	if !repo.Authorized {
		return nil, ErrRepositoryNotAuthorized
	}
	ok := false
	for _, s := range from {
		ok = ok || p.Status == s
	}
	if !ok {
		return nil, ErrInvalidTransition
	}
	if decidedBy == "" {
		decidedBy = "api"
	}
	if err := rs.store.UpdateRemediationProposalDecision(ctx, id, status, decidedBy, reason); err != nil {
		return nil, err
	}
	now := time.Now()
	p.Status, p.DecidedBy, p.DecidedAt, p.DecisionReason, p.UpdatedAt = status, &decidedBy, &now, reason, now
	ev := auditEvent("remediation_"+status, "info", "success", &p.RepositoryID, p.ScanExecutionID)
	ev.Actor = &decidedBy
	rs.audit(ctx, ev)
	return p, nil
}

func (rs *RemediationService) Get(ctx context.Context, id int64) (*domain.RemediationProposal, error) {
	p, err := rs.store.GetRemediationProposal(ctx, id)
	if err != nil || p == nil {
		return nil, ErrProposalNotFound
	}
	return p, nil
}

func (rs *RemediationService) List(ctx context.Context, filters map[string]interface{}) ([]*domain.RemediationProposal, error) {
	return rs.store.ListRemediationProposals(ctx, filters)
}

func (rs *RemediationService) audit(ctx context.Context, ev *domain.AuditEvent) {
	if _, err := rs.store.LogAuditEvent(ctx, ev); err != nil {
		rs.log.ErrorContext(ctx, "failed to persist audit event", "event_type", ev.EventType, "error", err)
	}
}

func readBounded(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() > remediation.MaxFileBytes {
		return "", fmt.Errorf("unreadable file")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
