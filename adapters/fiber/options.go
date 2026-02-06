// Package fiber provides Fiber middleware for goGuardian.
package fiber

import (
	"github.com/gofiber/fiber/v2"
)

// Option configures the Fiber middleware.
type Option func(*config)

type config struct {
	errorHandler func(c *fiber.Ctx, err error) error
	tokenLookup  string
	skipPaths    []string
	successHook  func(c *fiber.Ctx)
}

func defaultConfig() config {
	return config{
		errorHandler: defaultErrorHandler,
		tokenLookup:  "header:Authorization",
	}
}

func defaultErrorHandler(c *fiber.Ctx, err error) error {
	return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
		"error": "unauthorized",
	})
}

// WithErrorHandler sets a custom error handler.
func WithErrorHandler(handler func(c *fiber.Ctx, err error) error) Option {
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
func WithSuccessHook(hook func(c *fiber.Ctx)) Option {
	return func(cfg *config) {
		cfg.successHook = hook
	}
}

// WithTokenLookup configures where to look for the token.
// Format: "header:Authorization" or "query:token" or "cookie:token"
func WithTokenLookup(lookup string) Option {
	return func(cfg *config) {
		cfg.tokenLookup = lookup
	}
}
