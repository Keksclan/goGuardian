package goguardian

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOpaqueTokenIntegration(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{
			"active": true,
			"sub":    "user123",
			"scope":  "read write",
			"roles":  []string{"admin", "user"},
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer ts.Close()

	cfg := DefaultConfig()
	cfg.Mode = ModeOpaqueOnly
	cfg.Opaque.IntrospectionURL = ts.URL
	cfg.Opaque.ClientID = "test"
	cfg.Opaque.ClientSecret = "test"
	cfg.Cache.Enabled = false // Disable cache for this test

	g, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create guardian: %v", err)
	}

	id, err := g.Validate(context.Background(), "some-opaque-token")
	if err != nil {
		t.Fatalf("validation failed: %v", err)
	}

	if id.Subject != "user123" {
		t.Errorf("expected sub user123, got %s", id.Subject)
	}

	if !id.HasScope("read") || !id.HasScope("write") {
		t.Errorf("expected scopes read write, got %v", id.Scopes)
	}

	roles, ok := id.Claims["roles"].([]any)
	if !ok || len(roles) != 2 {
		t.Errorf("expected 2 roles, got %v", id.Claims["roles"])
	}
}
