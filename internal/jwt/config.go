// Package jwt provides JWT validation with JWKS support.
package jwt

import (
	"time"

	"github.com/keksclan/goGuardian/pkg/log"
)

// Config holds JWT validation configuration.
type Config struct {
	JWKSURL          string
	Issuer           string
	Audiences        []string
	AllowedAlgs      []string
	ClockSkew        time.Duration
	RequiredClaims   []string
	JWKSRefreshTTL   time.Duration
	JWKSFetchTimeout time.Duration
	Logger           log.Logger // Optional logger for DevMode
	DevMode          bool       // Enable detailed logging
	RequireExpiresAt bool       // Reject tokens without exp claim (security: default true)
}

// DefaultConfig returns sensible JWT defaults.
func DefaultConfig() Config {
	return Config{
		AllowedAlgs:      []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"},
		ClockSkew:        time.Minute,
		JWKSRefreshTTL:   15 * time.Minute,
		JWKSFetchTimeout: 10 * time.Second,
		RequireExpiresAt: true, // Security: reject tokens without expiration
	}
}
