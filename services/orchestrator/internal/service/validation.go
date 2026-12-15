package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"strings"
	"time"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/crypto"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/dedup"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/remediation"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/scanner"
)

var (
	ErrStaleProposal          = errors.New("repository has changed since the proposal was generated; regenerate it")
	ErrValidationRequired     = errors.New("proposal must pass validation before a pull request can be created")
	ErrExplicitAuthorization  = errors.New("explicit authorization is required to open a pull request")
	ErrNoCredential           = errors.New("no repository credential available to push the remediation branch")
	ErrUnsupportedHost        = errors.New("pull requests are only supported for GitHub repositories")
	ErrDefaultBranchForbidden = errors.New("refusing to push to the repository default branch")
)

// ScanRunner runs one scanner against a workspace.
type ScanRunner func(ctx context.Context, scannerName, root string) ([]scanner.Finding, error)

// TestRunner runs repository tests in isolation.
type TestRunner func(ctx context.Context, root string) remediation.TestResult

// Publisher commits the patched files on a new branch and pushes it. It must
// never push to the default branch.
type Publisher func(ctx context.Context, repo *domain.Repository, token, root, branch, message string, files []string) error

// ValidationDeps groups the side-effecting collaborators of validation and
// pull-request creation so tests can substitute fakes.
type ValidationDeps struct {
	Scan    ScanRunner
	Tests   TestRunner
	GitHub  remediation.GitHubClient
	Publish Publisher
	Token   func(repo *domain.Repository) (string, error)
}

// DefaultValidationDeps wires real scanners, the docker sandbox, git, and
// the GitHub REST API.
func DefaultValidationDeps(c *crypto.Cipher, testTimeout time.Duration, githubAPI string) ValidationDeps {
	return ValidationDeps{
		Scan: func(ctx context.Context, name, root string) ([]scanner.Finding, error) {
			var sc scanner.Scanner
			switch name {
			case "semgrep":
				sc = scanner.NewSemgrep("p/security-audit")
			case "trivy":
				sc = scanner.NewTrivy()
			case "gitleaks":
				sc = scanner.NewGitLeaks()
			default:
				return nil, fmt.Errorf("unknown scanner %q", name)
			}
			res := scanner.Execute(ctx, sc, root, scanner.DefaultConfig())
			return res.Findings, res.Error
		},
		Tests: func(ctx context.Context, root string) remediation.TestResult {
			return remediation.RunTestsIsolated(ctx, root, remediation.SandboxOptions{Timeout: testTimeout})
		},
		GitHub:  &remediation.GitHubREST{BaseURL: githubAPI},
		Publish: gitPublish,
		Token:   func(repo *domain.Repository) (string, error) { return cloneToken(repo, c) },
	}
}

// Validate verifies an approved proposal in a disposable workspace: the
// source revision must match, the patch must apply, the targeted finding
// must disappear without new findings, and isolated tests must not fail.
func (rs *RemediationService) Validate(ctx context.Context, id int64, requestedBy string) (*domain.ProposalValidation, error) {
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
	if p.Status != "approved" && p.Status != "validation_failed" && p.Status != "validated" {
		return nil, ErrInvalidTransition
	}
	finding, err := rs.store.GetFinding(ctx, p.FindingID)
	if err != nil || finding == nil {
		return nil, fmt.Errorf("finding not found")
	}
	if requestedBy == "" {
		requestedBy = "api"
	}

	v := &domain.ProposalValidation{
		ProposalID: p.ID, RepositoryID: p.RepositoryID, Status: "running", SourceCommit: p.SourceCommit,
		Scanner: finding.Scanner, TestsStatus: "skipped", NewFindings: []string{}, RequestedBy: requestedBy, StartedAt: time.Now(),
	}
	vid, err := rs.store.CreateProposalValidation(ctx, v)
	if err != nil {
		return nil, fmt.Errorf("failed to persist validation: %w", err)
	}
	v.ID = vid
	_ = rs.store.UpdateRemediationProposalStatus(ctx, p.ID, "validating", nil)

	rs.runValidation(ctx, repo, p, finding, v)

	now := time.Now()
	v.CompletedAt = &now
	if err := rs.store.UpdateProposalValidation(ctx, v); err != nil {
		rs.log.ErrorContext(ctx, "failed to persist validation result", "validation_id", v.ID, "error", err)
	}
	next := "validation_failed"
	if v.Status == "passed" {
		next = "validated"
	}
	_ = rs.store.UpdateRemediationProposalStatus(ctx, p.ID, next, v.ErrorMessage)

	outcome := "failure"
	if v.Status == "passed" {
		outcome = "success"
	}
	ev := auditEvent("remediation_validated", "info", outcome, &p.RepositoryID, p.ScanExecutionID)
	ev.Actor, ev.ErrorMessage = &requestedBy, v.ErrorMessage
	rs.audit(ctx, ev)
	return v, nil
}

func (rs *RemediationService) runValidation(ctx context.Context, repo *domain.Repository, p *domain.RemediationProposal, f *domain.Finding, v *domain.ProposalValidation) {
	fail := func(status, msg string) {
		v.Status = status
		v.ErrorMessage = &msg
	}
	if rs.deps.Scan == nil {
		fail("error", "validation is not configured")
		return
	}
	root, cleanup, err := rs.workspace(ctx, repo)
	if err != nil {
		rs.log.ErrorContext(ctx, "validation workspace failed", "proposal_id", p.ID, "error", err)
		fail("error", "repository could not be prepared for validation")
		return
	}
	defer cleanup()

	v.ObservedCommit = remediation.Revision(ctx, root, p.AffectedFiles)
	if p.SourceCommit == "" || v.ObservedCommit != p.SourceCommit {
		fail("stale", ErrStaleProposal.Error())
		return
	}

	target := fingerprintDomain(f)
	before, err := rs.deps.Scan(ctx, f.Scanner, root)
	if err != nil {
		fail("error", fmt.Sprintf("baseline scan failed: %s unavailable", f.Scanner))
		return
	}
	baseline := fingerprintSet(repo.ID, f.Scanner, before)

	var red *remediation.Redaction
	if p.Redacted {
		red = &remediation.Redaction{Path: f.FilePath, Start: deref0(f.StartLine), End: deref0(f.EndLine)}
	}
	if err := remediation.ApplyPatch(ctx, root, p.Diff, red); err != nil {
		fail("failed", err.Error())
		return
	}
	v.PatchApplied = true

	after, err := rs.deps.Scan(ctx, f.Scanner, root)
	if err != nil {
		fail("error", fmt.Sprintf("post-patch scan failed: %s unavailable", f.Scanner))
		return
	}
	patched := fingerprintSet(repo.ID, f.Scanner, after)
	_, stillPresent := patched[target]
	v.TargetResolved = !stillPresent
	for fp, label := range patched {
		if _, existed := baseline[fp]; !existed {
			v.NewFindings = append(v.NewFindings, label)
		}
	}
	v.NewFindingsCount = len(v.NewFindings)

	if rs.deps.Tests != nil {
		tr := rs.deps.Tests(ctx, root)
		v.TestsStatus = tr.Status
		v.TestsOutput = tr.Output
	}

	var reasons []string
	if !v.TargetResolved {
		reasons = append(reasons, "targeted finding still detected")
	}
	if v.NewFindingsCount > 0 {
		reasons = append(reasons, fmt.Sprintf("%d new finding(s) introduced", v.NewFindingsCount))
	}
	if v.TestsStatus == "failed" || v.TestsStatus == "timeout" {
		reasons = append(reasons, "repository tests "+v.TestsStatus)
	}
	if len(reasons) > 0 {
		fail("failed", strings.Join(reasons, "; "))
		return
	}
	v.Status = "passed"
}

// CreatePullRequest pushes a validated proposal to a dedicated branch and
// opens a pull request. It never merges and never pushes the default branch.
func (rs *RemediationService) CreatePullRequest(ctx context.Context, id int64, requestedBy string, explicitlyAuthorized bool) (*domain.RemediationProposal, error) {
	if !explicitlyAuthorized {
		return nil, ErrExplicitAuthorization
	}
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
	if p.Status == "pr_created" && p.PRURL != nil {
		return p, nil // idempotent: never open a duplicate
	}
	if p.Status != "validated" {
		return nil, ErrValidationRequired
	}
	if rs.deps.GitHub == nil || rs.deps.Publish == nil || rs.deps.Token == nil {
		return nil, ErrProviderUnavailable
	}
	owner, name, ok := githubOwnerRepo(repo.URL)
	if !ok {
		return nil, ErrUnsupportedHost
	}
	token, err := rs.deps.Token(repo)
	if err != nil || token == "" {
		return nil, ErrNoCredential
	}
	base := repo.DefaultBranch
	if base == "" {
		base = "main"
	}
	branch := fmt.Sprintf("codefactory/fix-%d-%d", p.FindingID, p.ID)
	if branch == base {
		return nil, ErrDefaultBranchForbidden
	}
	if requestedBy == "" {
		requestedBy = "api"
	}

	// Duplicate prevention against the provider as well as our own record.
	if existing, err := rs.deps.GitHub.FindOpenPullRequest(ctx, token, owner, name, branch); err == nil && existing != nil {
		return rs.recordPR(ctx, p, existing, branch, requestedBy)
	}

	finding, err := rs.store.GetFinding(ctx, p.FindingID)
	if err != nil || finding == nil {
		return nil, fmt.Errorf("finding not found")
	}
	root, cleanup, err := rs.workspace(ctx, repo)
	if err != nil {
		return nil, fmt.Errorf("repository could not be prepared")
	}
	defer cleanup()
	if rev := remediation.Revision(ctx, root, p.AffectedFiles); rev != p.SourceCommit {
		_ = rs.store.UpdateRemediationProposalStatus(ctx, p.ID, "validation_failed", strPtr(ErrStaleProposal.Error()))
		return nil, ErrStaleProposal
	}
	var red *remediation.Redaction
	if p.Redacted {
		red = &remediation.Redaction{Path: finding.FilePath, Start: deref0(finding.StartLine), End: deref0(finding.EndLine)}
	}
	if err := remediation.ApplyPatch(ctx, root, p.Diff, red); err != nil {
		return nil, fmt.Errorf("patch no longer applies: %w", err)
	}

	title := fmt.Sprintf("fix(security): %s", p.Title)
	body := rs.prBody(ctx, p, finding)
	if err := rs.deps.Publish(ctx, repo, token, root, branch, title, p.AffectedFiles); err != nil {
		rs.log.ErrorContext(ctx, "failed to publish remediation branch", "proposal_id", p.ID, "error", err)
		return nil, fmt.Errorf("failed to push remediation branch")
	}
	pr, err := rs.deps.GitHub.CreatePullRequest(ctx, token, remediation.PullRequestInput{Owner: owner, Repo: name, Title: title, Body: body, Head: branch, Base: base})
	if err != nil {
		rs.log.ErrorContext(ctx, "failed to create pull request", "proposal_id", p.ID, "error", err)
		return nil, fmt.Errorf("failed to create pull request")
	}
	return rs.recordPR(ctx, p, pr, branch, requestedBy)
}

func (rs *RemediationService) recordPR(ctx context.Context, p *domain.RemediationProposal, pr *remediation.PullRequest, branch, by string) (*domain.RemediationProposal, error) {
	if err := rs.store.SetRemediationProposalPullRequest(ctx, p.ID, pr.URL, pr.Number, branch); err != nil {
		return nil, err
	}
	p.Status, p.PRURL, p.PRNumber, p.PRBranch = "pr_created", &pr.URL, &pr.Number, &branch
	ev := auditEvent("remediation_pr_created", "info", "success", &p.RepositoryID, p.ScanExecutionID)
	ev.Actor = &by
	rs.audit(ctx, ev)
	return p, nil
}

func (rs *RemediationService) prBody(ctx context.Context, p *domain.RemediationProposal, f *domain.Finding) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "## Security remediation\n\n**Finding #%d** · %s · %s severity · `%s`", f.ID, f.Scanner, f.Severity, f.RuleName)
	if f.StartLine != nil {
		fmt.Fprintf(&sb, " · `%s:%d`", f.FilePath, *f.StartLine)
	}
	fmt.Fprintf(&sb, "\n\n### Explanation\n%s\n\n", p.Explanation)
	if p.Redacted {
		sb.WriteString("> Secret values were redacted during generation and never left the scanning environment. **Rotate the exposed credential.**\n\n")
	}
	sb.WriteString("### Validation\n")
	vals, _ := rs.store.ListProposalValidations(ctx, p.ID)
	for _, v := range vals {
		if v.Status != "passed" {
			continue
		}
		fmt.Fprintf(&sb, "- Revision `%s`: patch applied, `%s` re-scan confirms the finding is resolved, %d new finding(s), tests: %s\n", short(v.ObservedCommit), v.Scanner, v.NewFindingsCount, v.TestsStatus)
		break
	}
	fmt.Fprintf(&sb, "\n_Proposed by CodeFactory (%s) — proposal #%d. Review carefully; this PR was not merged automatically._\n", p.Provider, p.ID)
	return sb.String()
}

// gitPublish creates the branch, commits only the affected files, and pushes
// using header-based auth so the token never appears in argv or .git/config.
func gitPublish(ctx context.Context, repo *domain.Repository, token, root, branch, message string, files []string) error {
	base := repo.DefaultBranch
	if base == "" {
		base = "main"
	}
	if branch == base || branch == "master" || branch == "main" {
		return ErrDefaultBranchForbidden
	}
	env := append(gitAuthEnv(repo.URL, token),
		"GIT_AUTHOR_NAME=CodeFactory", "GIT_AUTHOR_EMAIL=codefactory-bot@users.noreply.github.com",
		"GIT_COMMITTER_NAME=CodeFactory", "GIT_COMMITTER_EMAIL=codefactory-bot@users.noreply.github.com")
	run := func(args ...string) error {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = root
		cmd.Env = env
		var stderr strings.Builder
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(stderr.String()))
		}
		return nil
	}
	if err := run("checkout", "-b", branch); err != nil {
		return err
	}
	if err := run(append([]string{"add", "--"}, files...)...); err != nil {
		return err
	}
	if err := run("commit", "-q", "-m", message); err != nil {
		return err
	}
	return run("push", "--no-verify", "origin", "HEAD:refs/heads/"+branch)
}

func githubOwnerRepo(raw string) (string, string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "github.com") {
		return "", "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], strings.TrimSuffix(parts[1], ".git"), true
}

func fingerprintDomain(f *domain.Finding) string {
	return dedup.Fingerprint(f.RepositoryID, f.Category, deref(f.RuleID), f.RuleName, f.FilePath, f.Scanner, f.ExternalID, f.StartLine)
}

// fingerprintSet maps fingerprint -> human label for scanner output.
func fingerprintSet(repoID int64, scannerName string, findings []scanner.Finding) map[string]string {
	out := make(map[string]string, len(findings))
	for _, sf := range findings {
		line := sf.StartLine
		fp := dedup.Fingerprint(repoID, sf.Category, sf.RuleID, sf.RuleName, sf.FilePath, scannerName, sf.ExternalID, &line)
		out[fp] = fmt.Sprintf("%s %s:%d", sf.RuleID, sf.FilePath, sf.StartLine)
	}
	return out
}

func deref0(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func strPtr(s string) *string { return &s }

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
