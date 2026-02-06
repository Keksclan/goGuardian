package http

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDefaultErrorHandler(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)

	defaultErrorHandler(w, r, nil)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("Status = %d, want %d", w.Code, http.StatusUnauthorized)
	}

	contentType := w.Header().Get("Content-Type")
	if contentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", contentType)
	}

	body := w.Body.String()
	if body != `{"error":"unauthorized"}` {
		t.Errorf("Body = %q", body)
	}
}

func TestWithSkipPaths(t *testing.T) {
	cfg := defaultConfig()
	WithSkipPaths("/health", "/public")(&cfg)

	if len(cfg.skipPaths) != 2 {
		t.Errorf("skipPaths len = %d, want 2", len(cfg.skipPaths))
	}
	if cfg.skipPaths[0] != "/health" {
		t.Errorf("skipPaths[0] = %q, want /health", cfg.skipPaths[0])
	}
}

func TestWithErrorHandler(t *testing.T) {
	cfg := defaultConfig()
	customHandler := func(w http.ResponseWriter, r *http.Request, err error) {
		w.WriteHeader(http.StatusForbidden)
	}
	WithErrorHandler(customHandler)(&cfg)

	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	cfg.errorHandler(w, r, nil)

	if w.Code != http.StatusForbidden {
		t.Errorf("Status = %d, want %d", w.Code, http.StatusForbidden)
	}
}
