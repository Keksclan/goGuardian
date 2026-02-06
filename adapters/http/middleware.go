package http

import (
	"net/http"
	"strings"

	goguardian "github.com/keksclan/goGuardian"
	"github.com/keksclan/goGuardian/internal/token"
)

// Middleware creates an HTTP middleware for authentication.
func Middleware(guardian *goguardian.Guardian, opts ...Option) func(http.Handler) http.Handler {
	cfg := defaultConfig()
	for _, opt := range opts {
		opt(&cfg)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Check skip paths
			for _, skip := range cfg.skipPaths {
				if strings.HasPrefix(r.URL.Path, skip) {
					next.ServeHTTP(w, r)
					return
				}
			}

			// Extract token
			tokenStr, ok := token.ExtractFromHTTPRequest(r)
			if !ok {
				cfg.errorHandler(w, r, goguardian.ErrNoToken)
				return
			}

			// Validate token
			identity, err := guardian.Validate(r.Context(), tokenStr)
			if err != nil {
				cfg.errorHandler(w, r, err)
				return
			}

			// Set identity in context
			ctx := goguardian.ContextWithIdentity(r.Context(), identity)
			r = r.WithContext(ctx)

			// Call success hook if set
			if cfg.successHook != nil {
				cfg.successHook(r)
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireScopes creates middleware that requires specific scopes.
func RequireScopes(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			identity, ok := goguardian.FromContext(r.Context())
			if !ok {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}

			if !identity.HasAllScopes(scopes...) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireAnyScope creates middleware that requires any of the specified scopes.
func RequireAnyScope(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			identity, ok := goguardian.FromContext(r.Context())
			if !ok {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}

			if !identity.HasAnyScope(scopes...) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
