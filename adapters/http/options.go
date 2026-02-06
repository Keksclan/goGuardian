// Package http provides net/http middleware for goGuardian.
package http

import (
	"net/http"
)

// Option configures the HTTP middleware.
type Option func(*config)

type config struct {
	errorHandler func(w http.ResponseWriter, r *http.Request, err error)
	skipPaths    []string
	successHook  func(r *http.Request)
}

func defaultConfig() config {
	return config{
		errorHandler: defaultErrorHandler,
	}
}

func defaultErrorHandler(w http.ResponseWriter, r *http.Request, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
}

// WithErrorHandler sets a custom error handler.
func WithErrorHandler(handler func(w http.ResponseWriter, r *http.Request, err error)) Option {
	return func(cfg *config) {
		cfg.errorHandler = handler
	}
}

// WithSkipPaths sets paths to skip authentication.
func WithSkipPaths(paths ...string) Option {
	return func(cfg *config) {
		cfg.skipPaths = paths
	}
}

// WithSuccessHook sets a hook called on successful authentication.
func WithSuccessHook(hook func(r *http.Request)) Option {
	return func(cfg *config) {
		cfg.successHook = hook
	}
}
