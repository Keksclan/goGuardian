package jwt

import (
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Claims extends jwt.RegisteredClaims with custom fields.
type Claims struct {
	jwt.RegisteredClaims
	Scope  string         `json:"scope,omitempty"`
	Scopes []string       `json:"scopes,omitempty"`
	Extra  map[string]any `json:"-"`
}

// GetScopes returns the scopes as a slice.
func (c *Claims) GetScopes() []string {
	if len(c.Scopes) > 0 {
		return c.Scopes
	}
	if c.Scope != "" {
		return strings.Fields(c.Scope)
	}
	return nil
}

// HasScope checks if the claims have a specific scope.
func (c *Claims) HasScope(scope string) bool {
	for _, s := range c.GetScopes() {
		if s == scope {
			return true
		}
	}
	return false
}

// IsExpired checks if the token is expired with optional clock skew.
func (c *Claims) IsExpired(clockSkew time.Duration) bool {
	if c.ExpiresAt == nil {
		return false
	}
	return time.Now().Add(-clockSkew).After(c.ExpiresAt.Time)
}

// IsNotYetValid checks if the token is not yet valid with optional clock skew.
func (c *Claims) IsNotYetValid(clockSkew time.Duration) bool {
	if c.NotBefore == nil {
		return false
	}
	return time.Now().Add(clockSkew).Before(c.NotBefore.Time)
}

// ValidateIssuer validates the issuer claim.
func (c *Claims) ValidateIssuer(expected string) bool {
	return c.Issuer == expected
}

// ValidateAudience validates the audience claim against expected audiences.
func (c *Claims) ValidateAudience(expected []string) bool {
	if len(expected) == 0 {
		return true
	}
	for _, aud := range c.Audience {
		for _, exp := range expected {
			if aud == exp {
				return true
			}
		}
	}
	return false
}
