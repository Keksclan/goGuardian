package ctx

import (
	"context"
	"testing"
)

func TestWithIdentity(t *testing.T) {
	ctx := context.Background()
	id := Identity{
		Subject:  "user123",
		Issuer:   "https://issuer.example.com",
		Audience: []string{"api"},
		Scopes:   []string{"read", "write"},
	}

	ctx = WithIdentity(ctx, id)

	retrieved, ok := GetIdentity(ctx)
	if !ok {
		t.Fatal("expected identity to be found in context")
	}

	if retrieved.Subject != id.Subject {
		t.Errorf("Subject = %q, want %q", retrieved.Subject, id.Subject)
	}
	if retrieved.Issuer != id.Issuer {
		t.Errorf("Issuer = %q, want %q", retrieved.Issuer, id.Issuer)
	}
}

func TestGetIdentity_NotFound(t *testing.T) {
	ctx := context.Background()

	_, ok := GetIdentity(ctx)
	if ok {
		t.Error("expected identity to not be found in empty context")
	}
}

func TestMustGetIdentity_Panic(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Error("expected MustGetIdentity to panic")
		}
	}()

	ctx := context.Background()
	MustGetIdentity(ctx)
}

func TestIdentity_HasScope(t *testing.T) {
	id := Identity{
		Scopes: []string{"read", "write", "admin"},
	}

	tests := []struct {
		scope    string
		expected bool
	}{
		{"read", true},
		{"write", true},
		{"admin", true},
		{"delete", false},
		{"", false},
	}

	for _, tt := range tests {
		result := id.HasScope(tt.scope)
		if result != tt.expected {
			t.Errorf("HasScope(%q) = %v, want %v", tt.scope, result, tt.expected)
		}
	}
}

func TestIdentity_HasAllScopes(t *testing.T) {
	id := Identity{
		Scopes: []string{"read", "write", "admin"},
	}

	tests := []struct {
		scopes   []string
		expected bool
	}{
		{[]string{"read"}, true},
		{[]string{"read", "write"}, true},
		{[]string{"read", "write", "admin"}, true},
		{[]string{"read", "delete"}, false},
		{[]string{"delete"}, false},
		{[]string{}, true},
	}

	for _, tt := range tests {
		result := id.HasAllScopes(tt.scopes...)
		if result != tt.expected {
			t.Errorf("HasAllScopes(%v) = %v, want %v", tt.scopes, result, tt.expected)
		}
	}
}

func TestIdentity_HasAnyScope(t *testing.T) {
	id := Identity{
		Scopes: []string{"read", "write"},
	}

	tests := []struct {
		scopes   []string
		expected bool
	}{
		{[]string{"read"}, true},
		{[]string{"delete", "read"}, true},
		{[]string{"delete", "admin"}, false},
		{[]string{}, false},
	}

	for _, tt := range tests {
		result := id.HasAnyScope(tt.scopes...)
		if result != tt.expected {
			t.Errorf("HasAnyScope(%v) = %v, want %v", tt.scopes, result, tt.expected)
		}
	}
}
