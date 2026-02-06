// Example: Fiber with opaque token introspection only
package main

import (
	"log"
	"log/slog"
	"os"
	"time"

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

	// Configure goGuardian for opaque-only mode
	cfg := goguardian.DefaultConfig()
	cfg.Mode = goguardian.ModeOpaqueOnly
	cfg.Logger = guardianlog.NewSlog(slogger)

	// Enable DevMode for detailed request/response logging
	cfg.DevMode = true
	cfg.Opaque.IntrospectionURL = "https://idp.example.com/oauth2/introspect"
	cfg.Opaque.ClientID = "your-client-id"
	cfg.Opaque.ClientSecret = "your-client-secret"
	cfg.Opaque.AuthMethod = "client_secret_basic" // or "client_secret_post"

	// Cache settings for opaque tokens
	cfg.Cache.Enabled = true
	cfg.Cache.MaxSize = 10000
	cfg.Cache.TTL = 5 * time.Minute

	// Timeout for introspection requests
	cfg.Timeouts.Introspection = 5 * time.Second

	// Create guardian instance
	guardian, err := goguardian.New(cfg)
	if err != nil {
		log.Fatalf("failed to create guardian: %v", err)
	}

	// Create Fiber app
	app := fiber.New()

	// Public routes
	app.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "healthy"})
	})

	// Protected routes with opaque token validation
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
			"scopes":     identity.Scopes,
			"expires_at": identity.ExpiresAt,
		})
	})

	api.Get("/data", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"data": "This endpoint uses opaque token validation",
		})
	})

	// Start server
	log.Println("Starting Fiber server (opaque-only) on :3000")
	if err := app.Listen(":3000"); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
