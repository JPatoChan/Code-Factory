package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/platform"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/repository"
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
	return New(slog.New(slog.NewTextHandler(io.Discard, nil)), req, opt, time.Second, store, apiKey)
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
