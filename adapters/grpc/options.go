// Package grpc provides gRPC interceptors for goGuardian.
package grpc

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Option configures the gRPC interceptor.
type Option func(*config)

type config struct {
	errorHandler func(ctx context.Context, err error) error
	skipMethods  []string
	successHook  func(ctx context.Context)
}

func defaultConfig() config {
	return config{
		errorHandler: defaultErrorHandler,
	}
}

func defaultErrorHandler(_ context.Context, err error) error {
	return status.Error(codes.Unauthenticated, "unauthorized")
}

// WithErrorHandler sets a custom error handler.
func WithErrorHandler(handler func(ctx context.Context, err error) error) Option {
	return func(cfg *config) {
		cfg.errorHandler = handler
	}
}

// WithSkipMethods sets methods to skip authentication.
func WithSkipMethods(methods ...string) Option {
	return func(cfg *config) {
		cfg.skipMethods = methods
	}
}

// WithSuccessHook sets a hook called on successful authentication.
func WithSuccessHook(hook func(ctx context.Context)) Option {
	return func(cfg *config) {
		cfg.successHook = hook
	}
}

// methodSkipped checks if a method should skip authentication.
func (cfg *config) methodSkipped(method string) bool {
	for _, skip := range cfg.skipMethods {
		if skip == method {
			return true
		}
	}
	return false
}

// Ensure the interceptor types are compatible
var (
	_ grpc.UnaryServerInterceptor  = UnaryServerInterceptor(nil)
	_ grpc.StreamServerInterceptor = StreamServerInterceptor(nil)
)
