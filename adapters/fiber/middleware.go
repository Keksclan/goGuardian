package fiber

import (
	"fmt"
	"strings"

	"github.com/gofiber/fiber/v2"

	goguardian "github.com/keksclan/goGuardian"
	"github.com/keksclan/goGuardian/internal/token"
	"github.com/keksclan/goGuardian/pkg/log"
)

// Middleware creates a Fiber middleware for authentication.
func Middleware(guardian *goguardian.Guardian, opts ...Option) fiber.Handler {
	cfg := defaultConfig()
	for _, opt := range opts {
		opt(&cfg)
	}

	return func(c *fiber.Ctx) error {
		logger := guardian.Logger()
		devMode := guardian.Config().DevMode

		// DevMode: Log incoming request
		if devMode {
			logger.Debug("[DevMode] Incoming request",
				log.String("method", c.Method()),
				log.String("path", c.Path()),
				log.String("authorization_header", maskToken(c.Get("Authorization"))),
			)
		}

		// Check skip paths
		path := c.Path()
		for _, skip := range cfg.skipPaths {
			if strings.HasPrefix(path, skip) {
				if devMode {
					logger.Debug("[DevMode] Path skipped", log.String("path", path), log.String("skip_prefix", skip))
				}
				return c.Next()
			}
		}

		// Extract token
		tokenStr, ok := token.ExtractFromFiber(c)
		if !ok {
			if devMode {
				logger.Debug("[DevMode] Token extraction failed",
					log.String("error", "no token found in Authorization header or cookie"),
					log.String("authorization_header", c.Get("Authorization")),
				)
			}
			return cfg.errorHandler(c, goguardian.ErrNoToken)
		}

		if devMode {
			logger.Debug("[DevMode] Token extracted",
				log.String("token_preview", maskToken(tokenStr)),
				log.Int("token_length", len(tokenStr)),
				log.String("token_type", detectTokenType(tokenStr)),
			)
		}

		// Validate token
		identity, err := guardian.Validate(c.UserContext(), tokenStr)
		if err != nil {
			if devMode {
				logger.Debug("[DevMode] Token validation FAILED",
					log.String("error", err.Error()),
					log.String("token_preview", maskToken(tokenStr)),
				)
			}
			return cfg.errorHandler(c, err)
		}

		if devMode {
			logger.Debug("[DevMode] Token validation SUCCESS",
				log.String("subject", identity.Subject),
				log.String("issuer", identity.Issuer),
				log.Any("audience", identity.Audience),
				log.Any("scopes", identity.Scopes),
				log.Int64("expires_at", identity.ExpiresAt),
			)
		}

		// Set identity in context
		ctx := goguardian.ContextWithIdentity(c.UserContext(), identity)
		c.SetUserContext(ctx)

		// Call success hook if set
		if cfg.successHook != nil {
			cfg.successHook(c)
		}

		return c.Next()
	}
}

// maskToken returns a masked version of the token for logging (first 20 chars + ...)
func maskToken(token string) string {
	if token == "" {
		return "(empty)"
	}
	// Remove "Bearer " prefix if present
	if strings.HasPrefix(token, "Bearer ") {
		token = token[7:]
	}
	if len(token) <= 20 {
		return token + "..."
	}
	return token[:20] + "..."
}

// detectTokenType tries to detect if it's a JWT or opaque token
func detectTokenType(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) == 3 {
		return fmt.Sprintf("JWT (3 parts, header=%d chars, payload=%d chars, signature=%d chars)",
			len(parts[0]), len(parts[1]), len(parts[2]))
	}
	return fmt.Sprintf("Opaque (%d parts)", len(parts))
}

// RequireScopes creates middleware that requires specific scopes.
func RequireScopes(scopes ...string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		identity, ok := goguardian.FromContext(c.UserContext())
		if !ok {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error": "unauthorized",
			})
		}

		if !identity.HasAllScopes(scopes...) {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error": "forbidden",
			})
		}

		return c.Next()
	}
}

// RequireAnyScope creates middleware that requires any of the specified scopes.
func RequireAnyScope(scopes ...string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		identity, ok := goguardian.FromContext(c.UserContext())
		if !ok {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error": "unauthorized",
			})
		}

		if !identity.HasAnyScope(scopes...) {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error": "forbidden",
			})
		}

		return c.Next()
	}
}
