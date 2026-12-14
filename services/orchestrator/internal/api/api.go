// Package api implements the orchestrator HTTP API.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/platform"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/repository"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/service"
)

// Response envelope: successes use {"data": ...}, failures use {"error": {...}}.
type envelope struct {
	Data  any        `json:"data,omitempty"`
	Error *errorBody `json:"error,omitempty"`
}

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v envelope) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, envelope{Error: &errorBody{Code: code, Message: msg}})
}

type Server struct {
	log      *slog.Logger
	required []platform.Checker // gate readiness
	optional []platform.Checker // reported only
	timeout  time.Duration
	store    repository.Store
	repos    *service.RepositoriesService
	scans    *service.ScanService
	apiKey   string // never logged or exposed
}

func New(log *slog.Logger, required, optional []platform.Checker, timeout time.Duration, store repository.Store, apiKey string) http.Handler {
	s := &Server{
		log:      log,
		required: required,
		optional: optional,
		timeout:  timeout,
		store:    store,
		repos:    service.NewRepositoriesService(log, store),
		scans:    service.NewScanService(log, store),
		apiKey:   apiKey,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /api/v1/status", s.status)
	mux.HandleFunc("GET /api/v1/dashboard/metrics", s.dashboardMetrics)

	// Repository endpoints
	mux.HandleFunc("POST /api/v1/repositories", s.registerRepository)
	mux.HandleFunc("GET /api/v1/repositories", s.listRepositories)
	mux.HandleFunc("GET /api/v1/repositories/{id}", s.getRepository)
	mux.HandleFunc("PUT /api/v1/repositories/{id}", s.updateRepository)
	mux.HandleFunc("DELETE /api/v1/repositories/{id}", s.deleteRepository)

	// Scan endpoints
	mux.HandleFunc("POST /api/v1/repositories/{id}/scans", s.initiateScan)
	mux.HandleFunc("GET /api/v1/repositories/{id}/scans", s.listScans)
	mux.HandleFunc("GET /api/v1/scans/{id}", s.getScan)
	mux.HandleFunc("POST /api/v1/scans/{id}/execute", s.executeScan)
	mux.HandleFunc("GET /api/v1/scans/{id}/findings", s.getScanFindings)

	// Finding endpoints
	mux.HandleFunc("GET /api/v1/repositories/{id}/findings", s.getRepositoryFindings)

	// Audit endpoints (read-only)
	mux.HandleFunc("GET /api/v1/audit-events", s.listAuditEvents)

	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	})
	return s.middleware(s.authenticate(mux))
}

// authenticate guards all /api/ routes with a constant-time API key check.
// Health probes (/healthz, /readyz) remain open. When no API key is
// configured, protected routes fail securely by denying every request.
func (s *Server) authenticate(next http.Handler) http.Handler {
	configuredHash := sha256.Sum256([]byte(s.apiKey))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		if s.apiKey == "" {
			writeError(w, http.StatusServiceUnavailable, "auth_not_configured", "API authentication is not configured")
			return
		}
		providedHash := sha256.Sum256([]byte(r.Header.Get("X-API-Key")))
		if subtle.ConstantTimeCompare(configuredHash[:], providedHash[:]) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing API key")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type depStatus struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "up" or "down"
	Error  string `json:"error,omitempty"`
}

func (s *Server) probe(ctx context.Context, checks []platform.Checker) ([]depStatus, bool) {
	out := make([]depStatus, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, s.timeout)
			defer cancel()
			out[i] = depStatus{Name: c.Name(), Status: "up"}
			if err := c.Check(cctx); err != nil {
				// Detail is logged, not returned, to avoid leaking infrastructure info.
				s.log.Warn("dependency check failed", "dependency", c.Name(), "error", err)
				out[i].Status, out[i].Error = "down", "unreachable"
			}
		}()
	}
	wg.Wait()
	ok := true
	for _, d := range out {
		ok = ok && d.Status == "up"
	}
	return out, ok
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, envelope{Data: map[string]string{"status": "ok", "service": "orchestrator"}})
}

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	deps, ok := s.probe(r.Context(), s.required)
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, envelope{
			Data:  map[string]any{"status": "not_ready", "dependencies": deps},
			Error: &errorBody{Code: "not_ready", Message: "one or more dependencies are unavailable"},
		})
		return
	}
	writeJSON(w, http.StatusOK, envelope{Data: map[string]any{"status": "ready", "dependencies": deps}})
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	all := append(append([]platform.Checker{}, s.required...), s.optional...)
	deps, ok := s.probe(r.Context(), all)
	overall := "operational"
	if !ok {
		overall = "degraded"
	}
	writeJSON(w, http.StatusOK, envelope{Data: map[string]any{
		"status":       overall,
		"service":      "orchestrator",
		"checked_at":   time.Now().UTC().Format(time.RFC3339),
		"dependencies": deps,
	}})
}

func (s *Server) dashboardMetrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Get counts from database
	repos, err := s.store.ListRepositories(ctx, nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	var criticalCount, highCount, mediumCount, lowCount int
	for _, repo := range repos {
		findings, err := s.store.ListFindings(ctx, repo.ID)
		if err != nil {
			continue
		}
		for _, f := range findings {
			switch f.Severity {
			case "critical":
				criticalCount++
			case "high":
				highCount++
			case "medium":
				mediumCount++
			case "low":
				lowCount++
			}
		}
	}

	writeJSON(w, http.StatusOK, envelope{Data: map[string]any{
		"repositories":          len(repos),
		"total_findings":        criticalCount + highCount + mediumCount + lowCount,
		"findings_critical":     criticalCount,
		"findings_high":         highCount,
		"findings_medium":       mediumCount,
		"findings_low":          lowCount,
		"demo_data_indicator":   "true",
		"demo_data_description": "[DEMO] Database populated with synthetic security data for demonstration purposes",
	}})
}

type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (r *statusRecorder) WriteHeader(c int) { r.code = c; r.ResponseWriter.WriteHeader(c) }

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		defer func() {
			if p := recover(); p != nil {
				s.log.Error("panic recovered", "panic", p, "path", r.URL.Path)
				writeError(rec, http.StatusInternalServerError, "internal_error", "internal server error")
			}
			s.log.Info("request", "method", r.Method, "path", r.URL.Path,
				"status", rec.code, "duration_ms", time.Since(start).Milliseconds())
		}()
		next.ServeHTTP(rec, r)
	})
}

// Repository handlers
type repositoryRequest struct {
	URL           string  `json:"url"`
	Authorized    bool    `json:"authorized"`
	AuthToken     *string `json:"auth_token,omitempty"`
	DefaultBranch *string `json:"default_branch,omitempty"`
}

type repositoryResponse struct {
	ID         int64  `json:"id"`
	URL        string `json:"url"`
	Owner      string `json:"owner"`
	Name       string `json:"name"`
	Authorized bool   `json:"authorized"`
	Status     string `json:"status"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

func toRepositoryResponse(r *domain.Repository) repositoryResponse {
	return repositoryResponse{
		ID:         r.ID,
		URL:        r.URL,
		Owner:      r.Owner,
		Name:       r.Name,
		Authorized: r.Authorized,
		Status:     r.Status,
		CreatedAt:  r.CreatedAt.Format(time.RFC3339),
		UpdatedAt:  r.UpdatedAt.Format(time.RFC3339),
	}
}

func (s *Server) registerRepository(w http.ResponseWriter, r *http.Request) {
	var req repositoryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "failed to parse request")
		return
	}

	repo, err := s.repos.Register(r.Context(), service.RegisterInput{
		URL:           req.URL,
		Authorized:    req.Authorized,
		AuthToken:     req.AuthToken,
		DefaultBranch: req.DefaultBranch,
	})

	if err != nil {
		writeError(w, http.StatusBadRequest, "registration_failed", err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, envelope{Data: toRepositoryResponse(repo)})
}

func (s *Server) listRepositories(w http.ResponseWriter, r *http.Request) {
	repos, err := s.repos.ListRepositories(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_failed", "failed to list repositories")
		return
	}

	var responses []repositoryResponse
	for _, repo := range repos {
		responses = append(responses, toRepositoryResponse(repo))
	}

	writeJSON(w, http.StatusOK, envelope{Data: responses})
}

func (s *Server) getRepository(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid repository ID")
		return
	}

	repo, err := s.repos.GetRepository(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "repository not found")
		return
	}

	writeJSON(w, http.StatusOK, envelope{Data: toRepositoryResponse(repo)})
}

type updateRepositoryRequest struct {
	DefaultBranch *string `json:"default_branch,omitempty"`
	Status        *string `json:"status,omitempty"`
}

func (s *Server) updateRepository(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid repository ID")
		return
	}

	var req updateRepositoryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "failed to parse request")
		return
	}

	if err := s.repos.UpdateConfiguration(r.Context(), id, req.DefaultBranch, req.Status); err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed", "failed to update repository")
		return
	}

	repo, _ := s.repos.GetRepository(r.Context(), id)
	writeJSON(w, http.StatusOK, envelope{Data: toRepositoryResponse(repo)})
}

func (s *Server) deleteRepository(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid repository ID")
		return
	}

	if err := s.repos.Remove(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", "failed to delete repository")
		return
	}

	writeJSON(w, http.StatusOK, envelope{Data: map[string]string{"status": "deleted"}})
}

// Scan request types
type initiateScanRequest struct {
	ScanType    string   `json:"scan_type"`    // full, incremental, targeted
	TriggeredBy string   `json:"triggered_by"` // manual, scheduled, webhook
	Scanners    []string `json:"scanners,omitempty"`
}

type scanResponse struct {
	ID            int64      `json:"id"`
	RepositoryID  int64      `json:"repository_id"`
	ScanType      string     `json:"scan_type"`
	TriggeredBy   string     `json:"triggered_by"`
	Status        string     `json:"status"`
	Scanners      []string   `json:"scanners,omitempty"`
	FindingsCount int        `json:"findings_count"`
	StartedAt     *time.Time `json:"started_at,omitempty"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"`
	ErrorMessage  *string    `json:"error_message,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

type findingResponse struct {
	ID                int64     `json:"id"`
	ScanExecutionID   int64     `json:"scan_execution_id"`
	RepositoryID      int64     `json:"repository_id"`
	ExternalID        string    `json:"external_id"`
	Scanner           string    `json:"scanner"`
	Severity          string    `json:"severity"`
	Category          string    `json:"category"`
	RuleID            *string   `json:"rule_id,omitempty"`
	RuleName          string    `json:"rule_name"`
	FilePath          string    `json:"file_path"`
	StartLine         *int      `json:"start_line,omitempty"`
	EndLine           *int      `json:"end_line,omitempty"`
	Description       *string   `json:"description,omitempty"`
	RemediationAdvice *string   `json:"remediation_advice,omitempty"`
	Status            string    `json:"status"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

func toScanResponse(scan *domain.ScanExecution) scanResponse {
	return scanResponse{
		ID:            scan.ID,
		RepositoryID:  scan.RepositoryID,
		ScanType:      scan.ScanType,
		TriggeredBy:   scan.TriggeredBy,
		Status:        scan.Status,
		Scanners:      scan.Scanners,
		FindingsCount: scan.FindingsCount,
		StartedAt:     scan.StartedAt,
		CompletedAt:   scan.CompletedAt,
		ErrorMessage:  scan.ErrorMessage,
		CreatedAt:     scan.CreatedAt,
		UpdatedAt:     scan.UpdatedAt,
	}
}

func toFindingResponse(f *domain.Finding) findingResponse {
	return findingResponse{
		ID:                f.ID,
		ScanExecutionID:   f.ScanExecutionID,
		RepositoryID:      f.RepositoryID,
		ExternalID:        f.ExternalID,
		Scanner:           f.Scanner,
		Severity:          f.Severity,
		Category:          f.Category,
		RuleID:            f.RuleID,
		RuleName:          f.RuleName,
		FilePath:          f.FilePath,
		StartLine:         f.StartLine,
		EndLine:           f.EndLine,
		Description:       f.Description,
		RemediationAdvice: f.RemediationAdvice,
		Status:            f.Status,
		CreatedAt:         f.CreatedAt,
		UpdatedAt:         f.UpdatedAt,
	}
}

func (s *Server) initiateScan(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	repoID, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid repository ID")
		return
	}

	var req initiateScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "failed to parse request")
		return
	}

	scan, err := s.scans.InitiateScan(r.Context(), repoID, req.ScanType, req.TriggeredBy, req.Scanners)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrRepositoryNotAuthorized):
			writeError(w, http.StatusForbidden, "repository_not_authorized", "repository is not authorized for scanning")
		case errors.Is(err, service.ErrUnsupportedScanner):
			writeError(w, http.StatusBadRequest, "invalid_scanner", err.Error())
		default:
			writeError(w, http.StatusBadRequest, "scan_failed", err.Error())
		}
		return
	}

	writeJSON(w, http.StatusAccepted, envelope{Data: toScanResponse(scan)})
}

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	repoID, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid repository ID")
		return
	}

	scans, err := s.store.ListScanExecutions(r.Context(), repoID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_failed", "failed to list scans")
		return
	}

	var responses []scanResponse
	for _, scan := range scans {
		responses = append(responses, toScanResponse(scan))
	}

	writeJSON(w, http.StatusOK, envelope{Data: responses})
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	scanID, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid scan ID")
		return
	}

	scan, err := s.store.GetScanExecution(r.Context(), scanID)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "scan not found")
		return
	}

	writeJSON(w, http.StatusOK, envelope{Data: toScanResponse(scan)})
}

func (s *Server) getScanFindings(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	scanID, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid scan ID")
		return
	}

	findings, err := s.store.ListFindingsByScan(r.Context(), scanID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_failed", "failed to list findings")
		return
	}

	var responses []findingResponse
	for _, f := range findings {
		responses = append(responses, toFindingResponse(f))
	}

	writeJSON(w, http.StatusOK, envelope{Data: responses})
}

func (s *Server) getRepositoryFindings(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	repoID, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid repository ID")
		return
	}

	findings, err := s.store.ListFindings(r.Context(), repoID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_failed", "failed to list findings")
		return
	}

	var responses []findingResponse
	for _, f := range findings {
		responses = append(responses, toFindingResponse(f))
	}

	writeJSON(w, http.StatusOK, envelope{Data: responses})
}

func (s *Server) executeScan(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	scanID, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid scan ID")
		return
	}

	// Authorization and the atomic queued->running transition happen
	// synchronously, before any cloning or scanning starts.
	scan, err := s.scans.PrepareExecution(r.Context(), scanID)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrRepositoryNotAuthorized):
			writeError(w, http.StatusForbidden, "repository_not_authorized", "repository is not authorized for scanning")
		case errors.Is(err, service.ErrScanNotQueued):
			writeError(w, http.StatusConflict, "scan_not_queued", "scan is not in a queued state")
		default:
			writeError(w, http.StatusNotFound, "not_found", "scan not found")
		}
		return
	}

	// Execute the scan asynchronously
	go func() {
		if err := s.scans.ExecuteScan(context.Background(), scan); err != nil {
			s.log.ErrorContext(context.Background(), "scan execution failed", "scan_id", scanID, "error", err)
		}
	}()

	writeJSON(w, http.StatusOK, envelope{Data: map[string]string{"status": "executing"}})
}

type auditEventResponse struct {
	ID              int64          `json:"id"`
	CreatedAt       time.Time      `json:"created_at"`
	EventType       string         `json:"event_type"`
	Severity        string         `json:"severity"`
	Actor           *string        `json:"actor,omitempty"`
	RepositoryID    *int64         `json:"repository_id,omitempty"`
	ScanExecutionID *int64         `json:"scan_execution_id,omitempty"`
	Details         map[string]any `json:"details,omitempty"`
	Outcome         *string        `json:"outcome,omitempty"`
	ErrorMessage    *string        `json:"error_message,omitempty"`
}

func (s *Server) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filters := map[string]interface{}{}

	// Bounded pagination: default 50, maximum 200.
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit must be between 1 and 200")
			return
		}
		limit = n
	}
	filters["limit"] = limit

	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "invalid_offset", "offset must be a non-negative integer")
			return
		}
		filters["offset"] = n
	}

	if v := q.Get("event_type"); v != "" {
		filters["event_type"] = v
	}
	if v := q.Get("severity"); v != "" {
		filters["severity"] = v
	}
	if v := q.Get("repository_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_id", "invalid repository ID")
			return
		}
		filters["repository_id"] = id
	}

	events, err := s.store.ListAuditEvents(r.Context(), filters)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_failed", "failed to list audit events")
		return
	}

	responses := make([]auditEventResponse, 0, len(events))
	for _, e := range events {
		responses = append(responses, auditEventResponse{
			ID:              e.ID,
			CreatedAt:       e.CreatedAt,
			EventType:       e.EventType,
			Severity:        e.Severity,
			Actor:           e.Actor,
			RepositoryID:    e.RepositoryID,
			ScanExecutionID: e.ScanExecutionID,
			Details:         e.Details,
			Outcome:         e.Outcome,
			ErrorMessage:    e.ErrorMessage,
		})
	}

	writeJSON(w, http.StatusOK, envelope{Data: responses})
}
