// Example: Fiber with JWT or opaque token (auto-detect)
package main

import (
	"context"
	"log"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/gofiber/fiber/v2"

	"github.com/keksclan/goGuardian"
	fiberadapter "github.com/keksclan/goGuardian/adapters/fiber"
	"github.com/keksclan/goGuardian/internal/jwt"
	guardianlog "github.com/keksclan/goGuardian/pkg/log"
)

func main() {
	// Create a slog logger for goGuardian
	slogger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelDebug,
	}))

	// Configure goGuardian for JWT-or-opaque mode (auto-detect)
	// JWT tokens are detected by having exactly 3 dot-separated segments
	cfg := goguardian.DefaultConfig()
	cfg.Mode = goguardian.ModeJWTOrOpaque
	cfg.Logger = guardianlog.NewSlog(slogger)

	// Enable DevMode for detailed request/response logging
	cfg.DevMode = true

	// JWT configuration
	cfg.JWT.JWKSURL = "https://idp.example.com/.well-known/jwks.json"
	cfg.JWT.Issuer = "https://idp.example.com/"
	cfg.JWT.Audiences = []string{"your-api"}
	cfg.JWT.AllowedAlgs = []string{"RS256", "RS384", "RS512"}
	cfg.JWT.ClockSkew = time.Minute

	// Opaque token introspection configuration
	cfg.Opaque.IntrospectionURL = "https://idp.example.com/oauth2/introspect"
	cfg.Opaque.ClientID = "your-client-id"
	cfg.Opaque.ClientSecret = "your-client-secret"
	cfg.Opaque.AuthMethod = "client_secret_basic"

	// Cache settings (applies to both JWT keys and opaque tokens)
	cfg.Cache.Enabled = true
	cfg.Cache.MaxSize = 10000
	cfg.Cache.TTL = 5 * time.Minute

	// Timeouts
	cfg.Timeouts.JWKSFetch = 10 * time.Second
	cfg.Timeouts.Introspection = 5 * time.Second

	// Create guardian instance
	guardian, err := goguardian.New(cfg)
	if err != nil {
		log.Fatalf("failed to create guardian: %v", err)
	}

	// Test JWKS fetch and log result
	httpClient := &http.Client{Timeout: 10 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	jwks, jwksErr := jwt.FetchJWKS(ctx, httpClient, cfg.JWT.JWKSURL)
	if jwksErr != nil {
		slogger.Error("JWKS fetch failed", "url", cfg.JWT.JWKSURL, "error", jwksErr)
	} else {
		slogger.Info("JWKS fetch successful", "url", cfg.JWT.JWKSURL, "keys_count", len(jwks.Keys))
	}

	// Create Fiber app
	app := fiber.New()

	// Public routes
	app.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "healthy"})
	})

	// Protected routes (accepts both JWT and opaque tokens)
	api := app.Group("/api", fiberadapter.Middleware(guardian))

	api.Get("/profile", func(c *fiber.Ctx) error {
		identity, ok := goguardian.FromContext(c.UserContext())
		if !ok {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error": "no identity found",
			})
		}

		return c.JSON(fiber.Map{
			"subject":    identity.Subject,
			"issuer":     identity.Issuer,
			"audience":   identity.Audience,
			"scopes":     identity.Scopes,
			"claims":     identity.Claims,
			"expires_at": identity.ExpiresAt,
		})
	})

	api.Get("/data", func(c *fiber.Ctx) error {
		// Check for specific scope
		identity, _ := goguardian.FromContext(c.UserContext())
		if !identity.HasScope("read:data") {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error": "insufficient scope",
			})
		}

		return c.JSON(fiber.Map{
			"data": "This endpoint accepts both JWT and opaque tokens",
		})
	})

	// Start server
	log.Println("Starting Fiber server (jwt-or-opaque) on :3000")
	if err := app.Listen(":3000"); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
