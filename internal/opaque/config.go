// Package opaque provides opaque token introspection support.
package opaque

import "time"

// AuthMethod represents the client authentication method.
type AuthMethod string

const (
	AuthMethodBasic AuthMethod = "client_secret_basic"
	AuthMethodPost  AuthMethod = "client_secret_post"
)

// Config holds opaque token introspection configuration.
type Config struct {
	IntrospectionURL string
	ClientID         string
	ClientSecret     string
	AuthMethod       AuthMethod
	Timeout          time.Duration
	FallbackTTL      time.Duration
}

// DefaultConfig returns sensible defaults.
func DefaultConfig() Config {
	return Config{
		AuthMethod:  AuthMethodBasic,
		Timeout:     5 * time.Second,
		FallbackTTL: 5 * time.Minute,
	}
}
