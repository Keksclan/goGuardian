// Package config provides configuration loading and validation.
package config

import "time"

// Schema is the configuration schema for goGuardian.
type Schema struct {
	Mode     string        `yaml:"mode" env:"GOGUARDIAN_MODE"`
	Kind     string        `yaml:"kind" env:"GOGUARDIAN_KIND"`
	JWT      JWTSchema     `yaml:"jwt"`
	Opaque   OpaqueSchema  `yaml:"opaque"`
	Cache    CacheSchema   `yaml:"cache"`
	Timeouts TimeoutSchema `yaml:"timeouts"`
	Metrics  MetricsSchema `yaml:"metrics"`
}

// JWTSchema holds JWT configuration.
type JWTSchema struct {
	JWKSURL          string        `yaml:"jwks_url" env:"GOGUARDIAN_JWT_JWKS_URL"`
	Issuer           string        `yaml:"issuer" env:"GOGUARDIAN_JWT_ISSUER"`
	Audiences        []string      `yaml:"audiences" env:"GOGUARDIAN_JWT_AUDIENCES"`
	AllowedAlgs      []string      `yaml:"allowed_algs" env:"GOGUARDIAN_JWT_ALLOWED_ALGS"`
	ClockSkew        time.Duration `yaml:"clock_skew" env:"GOGUARDIAN_JWT_CLOCK_SKEW"`
	RequiredClaims   []string      `yaml:"required_claims" env:"GOGUARDIAN_JWT_REQUIRED_CLAIMS"`
	RefreshTTL       time.Duration `yaml:"refresh_ttl" env:"GOGUARDIAN_JWT_REFRESH_TTL"`
	RequireExpiresAt *bool         `yaml:"require_expires_at" env:"GOGUARDIAN_JWT_REQUIRE_EXPIRES_AT"` // Security: default true
}

// OpaqueSchema holds opaque token configuration.
type OpaqueSchema struct {
	IntrospectionURL string        `yaml:"introspection_url" env:"GOGUARDIAN_OPAQUE_INTROSPECTION_URL"`
	ClientID         string        `yaml:"client_id" env:"GOGUARDIAN_OPAQUE_CLIENT_ID"`
	ClientSecret     string        `yaml:"client_secret" env:"GOGUARDIAN_OPAQUE_CLIENT_SECRET"`
	AuthMethod       string        `yaml:"auth_method" env:"GOGUARDIAN_OPAQUE_AUTH_METHOD"`
	FallbackTTL      time.Duration `yaml:"fallback_ttl" env:"GOGUARDIAN_OPAQUE_FALLBACK_TTL"`
}

// CacheSchema holds cache configuration.
type CacheSchema struct {
	Enabled bool          `yaml:"enabled" env:"GOGUARDIAN_CACHE_ENABLED"`
	MaxSize int           `yaml:"max_size" env:"GOGUARDIAN_CACHE_MAX_SIZE"`
	TTL     time.Duration `yaml:"ttl" env:"GOGUARDIAN_CACHE_TTL"`
}

// TimeoutSchema holds timeout configuration.
type TimeoutSchema struct {
	JWKSFetch     time.Duration `yaml:"jwks_fetch" env:"GOGUARDIAN_TIMEOUT_JWKS_FETCH"`
	Introspection time.Duration `yaml:"introspection" env:"GOGUARDIAN_TIMEOUT_INTROSPECTION"`
}

// MetricsSchema holds metrics configuration.
type MetricsSchema struct {
	Enabled   bool   `yaml:"enabled" env:"GOGUARDIAN_METRICS_ENABLED"`
	Namespace string `yaml:"namespace" env:"GOGUARDIAN_METRICS_NAMESPACE"`
	Subsystem string `yaml:"subsystem" env:"GOGUARDIAN_METRICS_SUBSYSTEM"`
}

// DefaultSchema returns a schema with sensible defaults.
func DefaultSchema() Schema {
	return Schema{
		Mode: "jwt_only",
		Kind: "user_or_client",
		JWT: JWTSchema{
			AllowedAlgs: []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"},
			ClockSkew:   time.Minute,
			RefreshTTL:  15 * time.Minute,
		},
		Opaque: OpaqueSchema{
			AuthMethod:  "client_secret_basic",
			FallbackTTL: 5 * time.Minute,
		},
		Cache: CacheSchema{
			Enabled: true,
			MaxSize: 10000,
			TTL:     5 * time.Minute,
		},
		Timeouts: TimeoutSchema{
			JWKSFetch:     10 * time.Second,
			Introspection: 5 * time.Second,
		},
		Metrics: MetricsSchema{
			Enabled:   true,
			Namespace: "goguardian",
			Subsystem: "auth",
		},
	}
}
