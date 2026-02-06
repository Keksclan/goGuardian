package token

import (
	"net/http"
	"testing"
)

func TestDetectType(t *testing.T) {
	tests := []struct {
		name     string
		token    string
		expected TokenType
	}{
		{
			name:     "empty token",
			token:    "",
			expected: TokenTypeUnknown,
		},
		{
			name:     "valid JWT",
			token:    "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature",
			expected: TokenTypeJWT,
		},
		{
			name:     "opaque token",
			token:    "some-random-opaque-token",
			expected: TokenTypeOpaque,
		},
		{
			name:     "two dots only",
			token:    "a.b",
			expected: TokenTypeOpaque,
		},
		{
			name:     "empty segments",
			token:    "..",
			expected: TokenTypeOpaque,
		},
		{
			name:     "four segments",
			token:    "a.b.c.d",
			expected: TokenTypeOpaque,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := DetectType(tt.token)
			if result != tt.expected {
				t.Errorf("DetectType(%q) = %v, want %v", tt.token, result, tt.expected)
			}
		})
	}
}

func TestIsJWT(t *testing.T) {
	if !IsJWT("header.payload.signature") {
		t.Error("expected JWT to be detected")
	}
	if IsJWT("not-a-jwt") {
		t.Error("expected non-JWT to be detected")
	}
}

func TestIsOpaque(t *testing.T) {
	if !IsOpaque("opaque-token") {
		t.Error("expected opaque to be detected")
	}
	if IsOpaque("header.payload.signature") {
		t.Error("expected JWT to not be opaque")
	}
}

func TestExtractFromHTTPRequest(t *testing.T) {
	tests := []struct {
		name        string
		authHeader  string
		expectedTok string
		expectedOK  bool
	}{
		{
			name:        "valid bearer token",
			authHeader:  "Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig",
			expectedTok: "eyJhbGciOiJSUzI1NiJ9.payload.sig",
			expectedOK:  true,
		},
		{
			name:        "lowercase bearer",
			authHeader:  "bearer token123",
			expectedTok: "token123",
			expectedOK:  true,
		},
		{
			name:        "no bearer prefix",
			authHeader:  "Basic dXNlcjpwYXNz",
			expectedTok: "",
			expectedOK:  false,
		},
		{
			name:        "empty header",
			authHeader:  "",
			expectedTok: "",
			expectedOK:  false,
		},
		{
			name:        "bearer only",
			authHeader:  "Bearer ",
			expectedTok: "",
			expectedOK:  false,
		},
		{
			name:        "bearer with spaces",
			authHeader:  "Bearer   token123  ",
			expectedTok: "token123",
			expectedOK:  true,
		},
		{
			name:        "token at max length",
			authHeader:  "Bearer " + string(make([]byte, MaxTokenLength)),
			expectedTok: string(make([]byte, MaxTokenLength)),
			expectedOK:  true,
		},
		{
			name:        "token exceeds max length - security DoS protection",
			authHeader:  "Bearer " + string(make([]byte, MaxTokenLength+1)),
			expectedTok: "",
			expectedOK:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "/", nil)
			if tt.authHeader != "" {
				req.Header.Set("Authorization", tt.authHeader)
			}

			tok, ok := ExtractFromHTTPRequest(req)
			if ok != tt.expectedOK {
				t.Errorf("ExtractFromHTTPRequest() ok = %v, want %v", ok, tt.expectedOK)
			}
			if tok != tt.expectedTok {
				t.Errorf("ExtractFromHTTPRequest() token = %q, want %q", tok, tt.expectedTok)
			}
		})
	}
}

func BenchmarkDetectType(b *testing.B) {
	token := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature"
	for i := 0; i < b.N; i++ {
		DetectType(token)
	}
}

func BenchmarkExtractFromHTTPRequest(b *testing.B) {
	req, _ := http.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ExtractFromHTTPRequest(req)
	}
}
