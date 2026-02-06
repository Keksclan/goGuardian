package opaque

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIntrospectCustomClaims(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{
			"active":     true,
			"sub":        "user123",
			"custom_foo": "bar",
			"nested": map[string]any{
				"key": "value",
			},
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer ts.Close()

	cfg := Config{
		IntrospectionURL: ts.URL,
		Timeout:          time.Second,
	}
	introspector := NewIntrospector(cfg, ts.Client())

	result, err := introspector.Introspect(context.Background(), "some-token")
	if err != nil {
		t.Fatalf("failed to introspect: %v", err)
	}

	if !result.Active {
		t.Error("expected active token")
	}

	if result.Subject != "user123" {
		t.Errorf("expected sub user123, got %s", result.Subject)
	}

	foo, ok := result.Claims["custom_foo"].(string)
	if !ok || foo != "bar" {
		t.Errorf("expected custom_foo bar, got %v", result.Claims["custom_foo"])
	}

	nested, ok := result.Claims["nested"].(map[string]any)
	if !ok || nested["key"] != "value" {
		t.Errorf("expected nested key value, got %v", result.Claims["nested"])
	}
}

func TestAudienceUnmarshaling(t *testing.T) {
	tests := []struct {
		name     string
		json     string
		expected []string
	}{
		{
			name:     "string audience",
			json:     `{"active": true, "aud": "my-app"}`,
			expected: []string{"my-app"},
		},
		{
			name:     "array audience",
			json:     `{"active": true, "aud": ["app1", "app2"]}`,
			expected: []string{"app1", "app2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var resp Response
			if err := json.Unmarshal([]byte(tt.json), &resp); err != nil {
				t.Fatalf("failed to unmarshal: %v", err)
			}
			if len(resp.Aud) != len(tt.expected) {
				t.Fatalf("expected audience length %d, got %d", len(tt.expected), len(resp.Aud))
			}
			for i, v := range resp.Aud {
				if v != tt.expected[i] {
					t.Errorf("expected aud[%d] %s, got %s", i, tt.expected[i], v)
				}
			}
		})
	}
}
