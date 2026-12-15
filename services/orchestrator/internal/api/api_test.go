package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/crypto"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/platform"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/remediation"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/repository"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/scanner"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/service"
)

type fake struct {
	name string
	err  error
}

func (f fake) Name() string                { return f.name }
func (f fake) Check(context.Context) error { return f.err }

// stubStore implements only the Store methods exercised by these tests; the
// embedded interface panics if an unimplemented method is called.
type stubStore struct {
	repository.Store
	mu           sync.Mutex
	repo         *domain.Repository
	scan         *domain.ScanExecution
	transitionOK bool
	audits       []*domain.AuditEvent
	events       []*domain.AuditEvent
	createdScan  *domain.ScanExecution
	findings     []*domain.Finding
	groups       []*domain.FindingGroup
	finding      *domain.Finding
	proposals    map[int64]*domain.RemediationProposal
	validations  []*domain.ProposalValidation
}

func (s *stubStore) UpdateRemediationProposalStatus(_ context.Context, id int64, status string, msg *string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proposals[id].Status, s.proposals[id].ErrorMessage = status, msg
	return nil
}

func (s *stubStore) SetRemediationProposalPullRequest(_ context.Context, id int64, url string, number int, branch string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.proposals[id]
	p.Status, p.PRURL, p.PRNumber, p.PRBranch = "pr_created", &url, &number, &branch
	return nil
}

func (s *stubStore) CreateProposalValidation(_ context.Context, v *domain.ProposalValidation) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *v
	cp.ID = int64(len(s.validations) + 1)
	s.validations = append(s.validations, &cp)
	return cp.ID, nil
}

func (s *stubStore) UpdateProposalValidation(_ context.Context, v *domain.ProposalValidation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *v
	s.validations[v.ID-1] = &cp
	return nil
}

func (s *stubStore) ListProposalValidations(_ context.Context, id int64) ([]*domain.ProposalValidation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*domain.ProposalValidation
	for i := len(s.validations) - 1; i >= 0; i-- {
		if s.validations[i].ProposalID == id {
			out = append(out, s.validations[i])
		}
	}
	return out, nil
}

func (s *stubStore) GetFinding(context.Context, int64) (*domain.Finding, error) {
	if s.finding == nil {
		return nil, errors.New("not found")
	}
	return s.finding, nil
}

func (s *stubStore) CreateRemediationProposal(_ context.Context, p *domain.RemediationProposal) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.proposals == nil {
		s.proposals = map[int64]*domain.RemediationProposal{}
	}
	id := int64(len(s.proposals) + 1)
	cp := *p
	cp.ID = id
	s.proposals[id] = &cp
	return id, nil
}

func (s *stubStore) GetRemediationProposal(_ context.Context, id int64) (*domain.RemediationProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.proposals[id]
	if !ok {
		return nil, errors.New("not found")
	}
	cp := *p
	return &cp, nil
}

func (s *stubStore) ListRemediationProposals(context.Context, map[string]interface{}) ([]*domain.RemediationProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*domain.RemediationProposal
	for _, p := range s.proposals {
		out = append(out, p)
	}
	return out, nil
}

func (s *stubStore) UpdateRemediationProposalDecision(_ context.Context, id int64, status, by string, reason *string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.proposals[id]
	p.Status, p.DecidedBy, p.DecisionReason = status, &by, reason
	return nil
}

func (s *stubStore) GetRepository(context.Context, int64) (*domain.Repository, error) {
	return s.repo, nil
}

func (s *stubStore) GetScanExecution(context.Context, int64) (*domain.ScanExecution, error) {
	if s.scan == nil {
		return nil, errors.New("not found")
	}
	return s.scan, nil
}

func (s *stubStore) CreateScanExecution(_ context.Context, se *domain.ScanExecution) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.createdScan = se
	return 1, nil
}

func (s *stubStore) TransitionScanExecutionStatus(context.Context, int64, string, string) (bool, error) {
	return s.transitionOK, nil
}

func (s *stubStore) UpdateScanExecutionStatus(context.Context, int64, string, *string) error {
	return nil
}

func (s *stubStore) LogAuditEvent(_ context.Context, ae *domain.AuditEvent) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audits = append(s.audits, ae)
	return int64(len(s.audits)), nil
}

func (s *stubStore) ListAuditEvents(context.Context, map[string]interface{}) ([]*domain.AuditEvent, error) {
	return s.events, nil
}

func (s *stubStore) auditTypes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var types []string
	for _, a := range s.audits {
		types = append(types, a.EventType)
	}
	return types
}

const testAPIKey = "test-key"

func do(t *testing.T, h http.Handler, method, path string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	return doBody(t, h, method, path, "")
}

func doBody(t *testing.T, h http.Handler, method, path, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	return doAuth(t, h, method, path, body, testAPIKey)
}

func doAuth(t *testing.T, h http.Handler, method, path, body, apiKey string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var parsed map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	return rec, parsed
}

func handler(req, opt []platform.Checker) http.Handler {
	return handlerWithStore(req, opt, &stubStore{})
}

func handlerWithStore(req, opt []platform.Checker, store repository.Store) http.Handler {
	return handlerWithKey(req, opt, store, testAPIKey)
}

func handlerWithKey(req, opt []platform.Checker, store repository.Store, apiKey string) http.Handler {
	return New(slog.New(slog.NewTextHandler(io.Discard, nil)), req, opt, time.Second, store, apiKey, Options{})
}

func TestHealth(t *testing.T) {
	rec, body := do(t, handler(nil, nil), "GET", "/healthz")
	if rec.Code != 200 || body["data"].(map[string]any)["status"] != "ok" {
		t.Fatalf("unexpected: %d %v", rec.Code, body)
	}
}

func TestReadyUpAndDown(t *testing.T) {
	rec, _ := do(t, handler([]platform.Checker{fake{"postgres", nil}}, nil), "GET", "/readyz")
	if rec.Code != 200 {
		t.Fatalf("want 200, got %d", rec.Code)
	}
	rec, body := do(t, handler([]platform.Checker{fake{"redis", errors.New("secret detail")}}, nil), "GET", "/readyz")
	if rec.Code != 503 || body["error"].(map[string]any)["code"] != "not_ready" {
		t.Fatalf("want 503 not_ready, got %d %v", rec.Code, body)
	}
	if got := rec.Body.String(); contains(got, "secret detail") {
		t.Fatal("error detail leaked to client")
	}
}

func TestStatusDegradedWhenOptionalDown(t *testing.T) {
	h := handler([]platform.Checker{fake{"postgres", nil}}, []platform.Checker{fake{"remediation", errors.New("x")}})
	rec, body := do(t, h, "GET", "/api/v1/status")
	if rec.Code != 200 || body["data"].(map[string]any)["status"] != "degraded" {
		t.Fatalf("unexpected: %d %v", rec.Code, body)
	}
}

func TestNotFoundUsesErrorFormat(t *testing.T) {
	rec, body := do(t, handler(nil, nil), "GET", "/nope")
	if rec.Code != 404 || body["error"].(map[string]any)["code"] != "not_found" {
		t.Fatalf("unexpected: %d %v", rec.Code, body)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

const scanBody = `{"scan_type":"full","triggered_by":"manual"}`

func TestAuthMissingOrWrongKey(t *testing.T) {
	h := handler(nil, nil)
	rec, body := doAuth(t, h, "GET", "/api/v1/status", "", "")
	if rec.Code != http.StatusUnauthorized || body["error"].(map[string]any)["code"] != "unauthorized" {
		t.Fatalf("want 401 unauthorized without key, got %d %v", rec.Code, body)
	}
	rec, _ = doAuth(t, h, "GET", "/api/v1/status", "", "wrong-key")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401 with wrong key, got %d", rec.Code)
	}
}

func TestAuthHealthProbesOpen(t *testing.T) {
	h := handler(nil, nil)
	for _, path := range []string{"/healthz", "/readyz"} {
		rec, _ := doAuth(t, h, "GET", path, "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("want 200 for %s without key, got %d", path, rec.Code)
		}
	}
}

func TestAuthFailsSecurelyWhenUnconfigured(t *testing.T) {
	h := handlerWithKey(nil, nil, &stubStore{}, "")
	rec, body := doAuth(t, h, "GET", "/api/v1/status", "", "")
	if rec.Code != http.StatusServiceUnavailable || body["error"].(map[string]any)["code"] != "auth_not_configured" {
		t.Fatalf("want 503 auth_not_configured, got %d %v", rec.Code, body)
	}
	// Even an empty provided key must not match an empty configured key.
	rec, _ = doAuth(t, h, "GET", "/api/v1/status", "", "anything")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("want 503 regardless of provided key, got %d", rec.Code)
	}
}

func TestInitiateScanInvalidScannerRejected(t *testing.T) {
	store := &stubStore{repo: &domain.Repository{ID: 1, Authorized: true}}
	h := handlerWithStore(nil, nil, store)
	rec, body := doBody(t, h, "POST", "/api/v1/repositories/1/scans",
		`{"scan_type":"full","triggered_by":"manual","scanners":["semgrep","bogus"]}`)
	if rec.Code != http.StatusBadRequest || body["error"].(map[string]any)["code"] != "invalid_scanner" {
		t.Fatalf("want 400 invalid_scanner, got %d %v", rec.Code, body)
	}
	if store.createdScan != nil {
		t.Fatal("scan must not be created for invalid scanner selection")
	}
}

func TestInitiateScanPersistsScannerSelection(t *testing.T) {
	store := &stubStore{repo: &domain.Repository{ID: 1, Authorized: true}}
	h := handlerWithStore(nil, nil, store)
	rec, body := doBody(t, h, "POST", "/api/v1/repositories/1/scans",
		`{"scan_type":"full","triggered_by":"manual","scanners":["gitleaks"]}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("want 202, got %d %v", rec.Code, body)
	}
	if store.createdScan == nil || len(store.createdScan.Scanners) != 1 || store.createdScan.Scanners[0] != "gitleaks" {
		t.Fatalf("scanner selection not persisted: %+v", store.createdScan)
	}
	scanners := body["data"].(map[string]any)["scanners"].([]any)
	if len(scanners) != 1 || scanners[0] != "gitleaks" {
		t.Fatalf("scanner selection not returned: %v", scanners)
	}
}

func TestInitiateScanUnauthorizedRepository(t *testing.T) {
	store := &stubStore{repo: &domain.Repository{ID: 1, Authorized: false}}
	h := handlerWithStore(nil, nil, store)
	rec, body := doBody(t, h, "POST", "/api/v1/repositories/1/scans", scanBody)
	if rec.Code != http.StatusForbidden || body["error"].(map[string]any)["code"] != "repository_not_authorized" {
		t.Fatalf("want 403 repository_not_authorized, got %d %v", rec.Code, body)
	}
	if types := store.auditTypes(); len(types) != 1 || types[0] != "scan_denied_unauthorized" {
		t.Fatalf("want scan_denied_unauthorized audit event, got %v", types)
	}
}

func TestInitiateScanAuthorizedPersistsAudit(t *testing.T) {
	store := &stubStore{repo: &domain.Repository{ID: 1, Authorized: true}}
	h := handlerWithStore(nil, nil, store)
	rec, _ := doBody(t, h, "POST", "/api/v1/repositories/1/scans", scanBody)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("want 202, got %d", rec.Code)
	}
	if types := store.auditTypes(); len(types) != 1 || types[0] != "scan_initiated" {
		t.Fatalf("want scan_initiated audit event, got %v", types)
	}
}

func TestExecuteScanUnauthorizedRepository(t *testing.T) {
	store := &stubStore{
		repo: &domain.Repository{ID: 1, Authorized: false},
		scan: &domain.ScanExecution{ID: 5, RepositoryID: 1, Status: "queued"},
	}
	h := handlerWithStore(nil, nil, store)
	rec, body := do(t, h, "POST", "/api/v1/scans/5/execute")
	if rec.Code != http.StatusForbidden || body["error"].(map[string]any)["code"] != "repository_not_authorized" {
		t.Fatalf("want 403 repository_not_authorized, got %d %v", rec.Code, body)
	}
	if types := store.auditTypes(); len(types) != 1 || types[0] != "scan_denied_unauthorized" {
		t.Fatalf("want scan_denied_unauthorized audit event, got %v", types)
	}
}

func TestExecuteScanDuplicateRejected(t *testing.T) {
	store := &stubStore{
		repo:         &domain.Repository{ID: 1, Authorized: true},
		scan:         &domain.ScanExecution{ID: 5, RepositoryID: 1, Status: "running"},
		transitionOK: false, // atomic queued->running transition fails
	}
	h := handlerWithStore(nil, nil, store)
	rec, body := do(t, h, "POST", "/api/v1/scans/5/execute")
	if rec.Code != http.StatusConflict || body["error"].(map[string]any)["code"] != "scan_not_queued" {
		t.Fatalf("want 409 scan_not_queued, got %d %v", rec.Code, body)
	}
	if types := store.auditTypes(); len(types) != 0 {
		t.Fatalf("want no audit events for rejected duplicate, got %v", types)
	}
}

func TestListAuditEvents(t *testing.T) {
	actor := "orchestrator"
	store := &stubStore{events: []*domain.AuditEvent{
		{ID: 1, EventType: "scan_initiated", Severity: "info", Actor: &actor},
	}}
	h := handlerWithStore(nil, nil, store)
	rec, body := do(t, h, "GET", "/api/v1/audit-events?limit=10")
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", rec.Code)
	}
	events := body["data"].([]any)
	if len(events) != 1 || events[0].(map[string]any)["event_type"] != "scan_initiated" {
		t.Fatalf("unexpected events: %v", events)
	}

	rec, body = do(t, h, "GET", "/api/v1/audit-events?limit=5000")
	if rec.Code != http.StatusBadRequest || body["error"].(map[string]any)["code"] != "invalid_limit" {
		t.Fatalf("want 400 invalid_limit, got %d %v", rec.Code, body)
	}
}

func (s *stubStore) UpdateRepository(_ context.Context, r *domain.Repository) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.repo = r
	return nil
}

func (s *stubStore) ListRepositories(context.Context, map[string]interface{}) ([]*domain.Repository, error) {
	if s.repo == nil {
		return nil, nil
	}
	return []*domain.Repository{s.repo}, nil
}

func (s *stubStore) ListFindings(context.Context, int64) ([]*domain.Finding, error) {
	return s.findings, nil
}

func (s *stubStore) ListFindingGroups(context.Context, int64) ([]*domain.FindingGroup, error) {
	return s.groups, nil
}

func (s *stubStore) ListScanExecutions(context.Context, int64) ([]*domain.ScanExecution, error) {
	return nil, nil
}

func testCipher(t *testing.T) *crypto.Cipher {
	t.Helper()
	c, err := crypto.New(base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func handlerWithOptions(store repository.Store, opts Options) http.Handler {
	return New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, time.Second, store, testAPIKey, opts)
}

func TestUpdateRepositoryTokenRequiresEncryptionKey(t *testing.T) {
	store := &stubStore{repo: &domain.Repository{ID: 1, URL: "https://github.com/a/b", Authorized: true}}
	rec, _ := doBody(t, handlerWithStore(nil, nil, store), http.MethodPut, "/api/v1/repositories/1", `{"auth_token":"ghp_x"}`)
	if rec.Code != http.StatusServiceUnavailable || store.repo.AuthorizationToken != "" {
		t.Fatalf("plaintext credential must not be stored without a key: %d %q", rec.Code, store.repo.AuthorizationToken)
	}
}

func TestUpdateRepositoryAuthorizationAndToken(t *testing.T) {
	store := &stubStore{repo: &domain.Repository{ID: 1, URL: "https://github.com/a/b", Authorized: false, DefaultBranch: "main"}}
	cipher := testCipher(t)
	h := handlerWithOptions(store, Options{Cipher: cipher})

	rec, body := doBody(t, h, http.MethodPut, "/api/v1/repositories/1", `{"authorized":true,"auth_token":"ghp_x","default_branch":"develop"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %v", rec.Code, body)
	}
	data := body["data"].(map[string]any)
	if data["authorized"] != true || data["has_token"] != true || data["default_branch"] != "develop" {
		t.Fatalf("unexpected response: %v", data)
	}
	if _, leaked := data["auth_token"]; leaked || strings.Contains(rec.Body.String(), "ghp_x") {
		t.Fatal("token echoed in response")
	}
	if !crypto.IsEncrypted(store.repo.AuthorizationToken) || strings.Contains(store.repo.AuthorizationToken, "ghp_x") {
		t.Fatalf("token must be encrypted at rest, got %q", store.repo.AuthorizationToken)
	}
	if plain, _ := cipher.Decrypt(store.repo.AuthorizationToken); plain != "ghp_x" {
		t.Fatal("stored token does not decrypt to the original")
	}

	// Revoking authorization clears the stored credential.
	rec, body = doBody(t, h, http.MethodPut, "/api/v1/repositories/1", `{"authorized":false}`)
	if rec.Code != http.StatusOK || store.repo.Authorized || store.repo.AuthorizationToken != "" {
		t.Fatalf("revoke failed: %d %v token=%q", rec.Code, body, store.repo.AuthorizationToken)
	}
}

func TestDashboardMetricsReflectPersistedFindings(t *testing.T) {
	store := &stubStore{
		repo: &domain.Repository{ID: 1, Name: "b"},
		findings: []*domain.Finding{
			{Severity: "critical", Status: "open"},
			{Severity: "high", Status: "open"},
			{Severity: "info", Status: "open"},
			{Severity: "critical", Status: "remediated"},
			{Severity: "medium", Status: "false_positive"},
		},
		groups: []*domain.FindingGroup{{RiskScore: 80}, {RiskScore: 20}},
	}
	rec, body := do(t, handlerWithStore(nil, nil, store), http.MethodGet, "/api/v1/dashboard/metrics")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	d := body["data"].(map[string]any)
	want := map[string]float64{
		"total_findings": 5, "open_findings": 3, "remediated_findings": 1, "ignored_findings": 1,
		"findings_critical": 1, "findings_high": 1, "findings_medium": 0, "findings_info": 1, "unique_findings": 2,
	}
	for k, v := range want {
		if d[k] != v {
			t.Errorf("%s = %v, want %v", k, d[k], v)
		}
	}
}

// evilProvider returns a change to a path outside the finding scope.
type evilProvider struct{ path string }

func (e evilProvider) Name() string  { return "evil" }
func (e evilProvider) Model() string { return "x" }
func (e evilProvider) Propose(context.Context, remediation.Request) (*remediation.Response, error) {
	return &remediation.Response{Title: "pwn", Files: []remediation.File{{Path: e.path, Content: "owned"}}}, nil
}

func remediationFixture(t *testing.T, authorized bool, provider remediation.Provider) (*stubStore, http.Handler) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(root+"/config.py", []byte("DEBUG = True\nSTRIPE_KEY = \"sk_live_abc123\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	line, end := 2, 2
	store := &stubStore{
		repo:    &domain.Repository{ID: 1, URL: root, Authorized: authorized, DefaultBranch: "main"},
		finding: &domain.Finding{ID: 9, RepositoryID: 1, ScanExecutionID: 4, Scanner: "gitleaks", Category: "secret", Severity: "critical", RuleName: "stripe", ExternalID: "gitleaks_stripe_config.py_2", FilePath: "config.py", StartLine: &line, EndLine: &end, Status: "open"},
	}
	// Every workspace is a disposable copy, like a real clone.
	ws := func(context.Context, *domain.Repository) (string, func(), error) {
		dir := t.TempDir()
		if err := exec.Command("cp", "-r", root+"/.", dir).Run(); err != nil {
			return "", nil, err
		}
		return dir, func() {}, nil
	}
	return store, handlerWithOptions(store, Options{Provider: provider, Workspace: ws, Validation: fakeValidationDeps(t, "passed")})
}

type fakeGitHub struct {
	mu      sync.Mutex
	created []remediation.PullRequestInput
	open    *remediation.PullRequest
}

func (g *fakeGitHub) FindOpenPullRequest(context.Context, string, string, string, string) (*remediation.PullRequest, error) {
	return g.open, nil
}

func (g *fakeGitHub) CreatePullRequest(_ context.Context, token string, in remediation.PullRequestInput) (*remediation.PullRequest, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if strings.Contains(in.Body, token) || strings.Contains(in.Title, token) {
		return nil, errors.New("token leaked into PR content")
	}
	g.created = append(g.created, in)
	return &remediation.PullRequest{Number: 42, URL: "https://github.com/acme/app/pull/42"}, nil
}

var pushed []string

// fakeScan reports a secret finding for any line containing a known token.
func fakeScan(_ context.Context, _ string, root string) ([]scanner.Finding, error) {
	raw, err := os.ReadFile(root + "/config.py")
	if err != nil {
		return nil, err
	}
	var out []scanner.Finding
	for i, l := range strings.Split(string(raw), "\n") {
		switch {
		case strings.Contains(l, "sk_live"):
			out = append(out, scanner.Finding{ExternalID: "gitleaks_stripe_config.py_" + strconv.Itoa(i+1), Category: "secret", RuleID: "stripe", RuleName: "stripe", FilePath: "config.py", StartLine: i + 1, Severity: "critical"})
		case strings.Contains(l, "AKIA"):
			out = append(out, scanner.Finding{ExternalID: "gitleaks_aws_config.py_" + strconv.Itoa(i+1), Category: "secret", RuleID: "aws", RuleName: "aws", FilePath: "config.py", StartLine: i + 1, Severity: "critical"})
		}
	}
	return out, nil
}

func fakeValidationDeps(t *testing.T, testsStatus string) *service.ValidationDeps {
	t.Helper()
	gh := &fakeGitHub{}
	return &service.ValidationDeps{
		Scan: fakeScan,
		Tests: func(context.Context, string) remediation.TestResult {
			return remediation.TestResult{Status: testsStatus, Output: "ok"}
		},
		GitHub: gh,
		Publish: func(_ context.Context, repo *domain.Repository, token, root, branch, _ string, files []string) error {
			if branch == repo.DefaultBranch || branch == "main" || branch == "master" {
				return errors.New("pushed to default branch")
			}
			if raw, _ := os.ReadFile(root + "/config.py"); strings.Contains(string(raw), "sk_live") {
				return errors.New("published tree still contains the secret")
			}
			pushed = append(pushed, branch)
			return nil
		},
		Token: func(*domain.Repository) (string, error) { return "ghp_push_token", nil },
	}
}

func approveFixture(t *testing.T, h http.Handler) {
	t.Helper()
	rec, body := doBody(t, h, http.MethodPost, "/api/v1/findings/9/remediation-proposals", `{}`)
	if rec.Code != http.StatusCreated || body["data"].(map[string]any)["status"] != "proposed" {
		t.Fatalf("generate: %d %v", rec.Code, body)
	}
	if rec, _ = doBody(t, h, http.MethodPost, "/api/v1/remediation-proposals/1/approve", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d", rec.Code)
	}
}

func TestValidateProposalPassesAndCreatesPullRequest(t *testing.T) {
	store, h := remediationFixture(t, true, remediation.Mock{})
	approveFixture(t, h)

	// A PR before validation is refused.
	if rec, _ := doBody(t, h, http.MethodPost, "/api/v1/remediation-proposals/1/pull-request", `{"authorized":true}`); rec.Code != http.StatusConflict {
		t.Fatalf("PR without validation should be 409, got %d", rec.Code)
	}

	rec, body := doBody(t, h, http.MethodPost, "/api/v1/remediation-proposals/1/validate", `{"decided_by":"alice"}`)
	v := body["data"].(map[string]any)
	if rec.Code != http.StatusOK || v["status"] != "passed" || v["patch_applied"] != true || v["target_resolved"] != true || v["new_findings_count"] != float64(0) || v["tests_status"] != "passed" {
		t.Fatalf("validation: %d %v", rec.Code, v)
	}
	if store.proposals[1].Status != "validated" || store.proposals[1].SourceCommit == "" {
		t.Fatalf("proposal should be validated with a recorded source revision: %+v", store.proposals[1])
	}
	// Original repository untouched by validation.
	raw, _ := os.ReadFile(store.repo.URL + "/config.py")
	if !strings.Contains(string(raw), "sk_live_abc123") {
		t.Fatal("validation modified the source repository")
	}

	// Explicit authorization is mandatory.
	if rec, _ = doBody(t, h, http.MethodPost, "/api/v1/remediation-proposals/1/pull-request", `{}`); rec.Code != http.StatusForbidden {
		t.Fatalf("PR without explicit authorization should be 403, got %d", rec.Code)
	}
	store.repo.URL = "https://github.com/acme/app" // provider identity for the PR; workspace is still the fixture copy
	rec, body = doBody(t, h, http.MethodPost, "/api/v1/remediation-proposals/1/pull-request", `{"authorized":true,"decided_by":"alice"}`)
	d := body["data"].(map[string]any)
	if rec.Code != http.StatusCreated || d["status"] != "pr_created" || d["pr_url"] != "https://github.com/acme/app/pull/42" || d["pr_branch"] != "codefactory/fix-9-1" {
		t.Fatalf("PR creation: %d %v", rec.Code, d)
	}
	// Duplicate prevention: second request is idempotent, no new PR.
	rec, body = doBody(t, h, http.MethodPost, "/api/v1/remediation-proposals/1/pull-request", `{"authorized":true}`)
	if rec.Code != http.StatusCreated || body["data"].(map[string]any)["pr_number"] != float64(42) || len(pushed) != 1 {
		t.Fatalf("duplicate PR created: %d %v pushes=%v", rec.Code, body, pushed)
	}
	types := strings.Join(store.auditTypes(), ",")
	if !strings.Contains(types, "remediation_validated") || !strings.Contains(types, "remediation_pr_created") {
		t.Fatalf("missing audit events: %s", types)
	}
}

func TestValidateProposalRejectsStaleAndRegressions(t *testing.T) {
	store, h := remediationFixture(t, true, remediation.Mock{})
	approveFixture(t, h)
	// Repository moved on since generation -> stale.
	_ = os.WriteFile(store.repo.URL+"/config.py", []byte("DEBUG = False\nSTRIPE_KEY = \"sk_live_abc123\"\n"), 0o644)
	rec, body := doBody(t, h, http.MethodPost, "/api/v1/remediation-proposals/1/validate", `{}`)
	if rec.Code != http.StatusOK || body["data"].(map[string]any)["status"] != "stale" || store.proposals[1].Status != "validation_failed" {
		t.Fatalf("expected stale validation, got %d %v", rec.Code, body)
	}

	// Failing isolated tests block validation.
	store2, h2 := remediationFixture(t, true, remediation.Mock{})
	deps := fakeValidationDeps(t, "failed")
	h2 = handlerWithOptions(store2, Options{Provider: remediation.Mock{}, Validation: deps, Workspace: func(context.Context, *domain.Repository) (string, func(), error) {
		dir := t.TempDir()
		_ = exec.Command("cp", "-r", store2.repo.URL+"/.", dir).Run()
		return dir, func() {}, nil
	}})
	approveFixture(t, h2)
	rec, body = doBody(t, h2, http.MethodPost, "/api/v1/remediation-proposals/1/validate", `{}`)
	v := body["data"].(map[string]any)
	if v["status"] != "failed" || v["target_resolved"] != true || !strings.Contains(v["error_message"].(string), "tests failed") {
		t.Fatalf("expected test failure to fail validation: %v", v)
	}
	if rec, _ = doBody(t, h2, http.MethodPost, "/api/v1/remediation-proposals/1/pull-request", `{"authorized":true}`); rec.Code != http.StatusConflict {
		t.Fatalf("failed validation must block PRs, got %d", rec.Code)
	}
}

type regressingProvider struct{}

func (regressingProvider) Name() string  { return "regress" }
func (regressingProvider) Model() string { return "x" }
func (regressingProvider) Propose(_ context.Context, req remediation.Request) (*remediation.Response, error) {
	c := strings.Replace(req.Files[0].Content, `STRIPE_KEY = "<REDACTED_SECRET>"`, `STRIPE_KEY = os.environ["STRIPE_KEY"]`+"\nAWS_KEY = \"AKIAIOSFODNN7EXAMPLE\"", 1)
	return &remediation.Response{Title: "swap", Files: []remediation.File{{Path: "config.py", Content: c}}}, nil
}

func TestValidateProposalDetectsNewFindings(t *testing.T) {
	_, h := remediationFixture(t, true, regressingProvider{})
	approveFixture(t, h)
	_, body := doBody(t, h, http.MethodPost, "/api/v1/remediation-proposals/1/validate", `{}`)
	v := body["data"].(map[string]any)
	if v["status"] != "failed" || v["target_resolved"] != true || v["new_findings_count"] != float64(1) {
		t.Fatalf("expected new finding to fail validation: %v", v)
	}
}

func TestGenerateProposalRequiresAuthorization(t *testing.T) {
	_, h := remediationFixture(t, false, remediation.Mock{})
	rec, body := doBody(t, h, http.MethodPost, "/api/v1/findings/9/remediation-proposals", `{}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d %v", rec.Code, body)
	}
}

func TestGenerateProposalRedactsSecretAndLifecycle(t *testing.T) {
	store, h := remediationFixture(t, true, remediation.Mock{})
	rec, body := doBody(t, h, http.MethodPost, "/api/v1/findings/9/remediation-proposals", `{"decided_by":"alice"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d %v", rec.Code, body)
	}
	d := body["data"].(map[string]any)
	if d["status"] != "proposed" || d["redacted"] != true {
		t.Fatalf("unexpected proposal: %v", d)
	}
	diff := d["diff"].(string)
	if strings.Contains(diff, "sk_live_abc123") || strings.Contains(rec.Body.String(), "sk_live_abc123") {
		t.Fatal("secret value leaked into proposal")
	}
	if !strings.Contains(diff, `+STRIPE_KEY = os.environ["STRIPE_KEY"]`) || !strings.Contains(diff, "--- a/config.py") {
		t.Fatalf("unexpected diff:\n%s", diff)
	}
	for _, a := range store.audits {
		if a.ErrorMessage != nil && strings.Contains(*a.ErrorMessage, "sk_live") {
			t.Fatal("secret leaked into audit log")
		}
	}

	// Lifecycle: approve -> cannot approve again -> reject allowed from approved.
	rec, body = doBody(t, h, http.MethodPost, "/api/v1/remediation-proposals/1/approve", `{"decided_by":"bob"}`)
	if rec.Code != http.StatusOK || body["data"].(map[string]any)["status"] != "approved" {
		t.Fatalf("approve failed: %d %v", rec.Code, body)
	}
	if rec, _ = doBody(t, h, http.MethodPost, "/api/v1/remediation-proposals/1/approve", `{}`); rec.Code != http.StatusConflict {
		t.Fatalf("double approve should conflict, got %d", rec.Code)
	}
	rec, body = doBody(t, h, http.MethodPost, "/api/v1/remediation-proposals/1/reject", `{"reason":"not now"}`)
	if rec.Code != http.StatusOK || body["data"].(map[string]any)["status"] != "rejected" {
		t.Fatalf("reject failed: %d %v", rec.Code, body)
	}
	if rec, _ = doBody(t, h, http.MethodPost, "/api/v1/remediation-proposals/1/approve", `{}`); rec.Code != http.StatusConflict {
		t.Fatal("rejected proposal must not be approvable")
	}
	// Approval never touched the repository.
	raw, _ := os.ReadFile(store.repo.URL + "/config.py")
	if !strings.Contains(string(raw), "sk_live_abc123") {
		t.Fatal("original repository was modified")
	}
	types := strings.Join(store.auditTypes(), ",")
	for _, want := range []string{"remediation_proposed", "remediation_approved", "remediation_rejected"} {
		if !strings.Contains(types, want) {
			t.Fatalf("missing audit %s in %s", want, types)
		}
	}
}

func TestGenerateProposalRejectsUnsafePaths(t *testing.T) {
	for _, bad := range []string{"../../etc/passwd", "/etc/passwd", ".git/config", "other.py"} {
		store, h := remediationFixture(t, true, evilProvider{path: bad})
		rec, body := doBody(t, h, http.MethodPost, "/api/v1/findings/9/remediation-proposals", `{}`)
		d := body["data"].(map[string]any)
		if rec.Code != http.StatusCreated || d["status"] != "failed" || d["diff"] != "" {
			t.Fatalf("%s: expected failed proposal without diff, got %d %v", bad, rec.Code, d)
		}
		if _, err := os.Stat(store.repo.URL + "/" + bad); err == nil && bad == "other.py" {
			t.Fatal("unsafe file written")
		}
	}
}

func TestGenerateProposalUnsupportedAndNotOpen(t *testing.T) {
	store, h := remediationFixture(t, true, remediation.Mock{})
	store.finding.Category = "code-quality"
	rec, body := doBody(t, h, http.MethodPost, "/api/v1/findings/9/remediation-proposals", `{}`)
	if rec.Code != http.StatusCreated || body["data"].(map[string]any)["status"] != "unsupported" {
		t.Fatalf("expected unsupported proposal, got %d %v", rec.Code, body)
	}
	store.finding.Status = "remediated"
	if rec, _ = doBody(t, h, http.MethodPost, "/api/v1/findings/9/remediation-proposals", `{}`); rec.Code != http.StatusConflict {
		t.Fatalf("non-open finding should be rejected, got %d", rec.Code)
	}
	_, h = remediationFixture(t, true, nil)
	if rec, _ = doBody(t, h, http.MethodPost, "/api/v1/findings/9/remediation-proposals", `{}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing provider should be 503, got %d", rec.Code)
	}
}
