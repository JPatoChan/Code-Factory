package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/platform"
)

type fake struct {
	name string
	err  error
}

func (f fake) Name() string                { return f.name }
func (f fake) Check(context.Context) error { return f.err }

func do(t *testing.T, h http.Handler, method, path string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	return rec, body
}

func handler(req, opt []platform.Checker) http.Handler {
	return New(slog.New(slog.NewTextHandler(io.Discard, nil)), req, opt, time.Second)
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
