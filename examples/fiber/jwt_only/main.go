// Example: Fiber with JWT-only authentication
package main

import (
	"context"
	"log"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/keksclan/goGuardian/internal/jwt"
	"github.com/gofiber/fiber/v2"

	"github.com/keksclan/goGuardian"
	fiberadapter "github.com/keksclan/goGuardian/adapters/fiber"
	guardianlog "github.com/keksclan/goGuardian/pkg/log"
)

func main() {
	// Create a slog logger for goGuardian
	slogger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelDebug,
	}))

	// Configure goGuardian for JWT-only mode
	cfg := goguardian.DefaultConfig()
	cfg.Mode = goguardian.ModeJWTOnly
	cfg.Logger = guardianlog.NewSlog(slogger)

	// Enable DevMode for detailed request/response logging
	// This shows all validation steps: token extraction, JWT parsing,
	// signature verification, issuer/audience checks, expiration, etc.
	cfg.DevMode = true

	cfg.JWT.JWKSURL = "https:<domain>/jwks"
	cfg.JWT.Issuer = "<issuer>"
	cfg.JWT.Audiences = []string{"permission-server", "register-server"}
	cfg.JWT.AllowedAlgs = []string{"RS256", "RS384", "RS512"}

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

	// Public routes (no authentication)
	app.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "healthy"})
	})

	// Protected routes group
	api := app.Group("/api", fiberadapter.Middleware(guardian))

	api.Get("/profile", func(c *fiber.Ctx) error {
		// Get identity from context
		identity, ok := goguardian.FromContext(c.UserContext())
		if !ok {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error": "no identity found",
			})
		}

		return c.JSON(fiber.Map{
			"subject":  identity.Subject,
			"issuer":   identity.Issuer,
			"audience": identity.Audience,
			"scopes":   identity.Scopes,
			"claims":   identity.Claims,
		})
	})

	api.Get("/protected", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"message": "This is a protected endpoint",
		})
	})

	// Start server
	log.Println("Starting Fiber server (JWT-only) on :3000")
	if err := app.Listen(":3000"); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
