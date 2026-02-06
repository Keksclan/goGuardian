package goguardian

import (
	"context"
	"net/http"

	"github.com/gofiber/fiber/v2"
)

// TokenMode defines which token types are accepted.
type TokenMode string

const (
	ModeJWTOnly     TokenMode = "jwt_only"
	ModeOpaqueOnly  TokenMode = "opaque_only"
	ModeJWTOrOpaque TokenMode = "jwt_or_opaque"
)

// TokenKind defines what kind of token is expected.
type TokenKind string

const (
	KindUserToken    TokenKind = "user_token"
	KindClientToken  TokenKind = "client_token"
	KindUserOrClient TokenKind = "user_or_client"
)

// Identity represents the authenticated entity.
type Identity struct {
	Subject   string
	Issuer    string
	Audience  []string
	Scopes    []string
	Claims    map[string]any
	TokenKind TokenKind
	ExpiresAt int64
}

// HasScope checks if the identity has a specific scope.
func (id Identity) HasScope(scope string) bool {
	for _, s := range id.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// HasAnyScope checks if the identity has any of the given scopes.
func (id Identity) HasAnyScope(scopes ...string) bool {
	for _, scope := range scopes {
		if id.HasScope(scope) {
			return true
		}
	}
	return false
}

// HasAllScopes checks if the identity has all of the given scopes.
func (id Identity) HasAllScopes(scopes ...string) bool {
	for _, scope := range scopes {
		if !id.HasScope(scope) {
			return false
		}
	}
	return true
}

// Claim returns a claim value by key.
func (id Identity) Claim(key string) (any, bool) {
	v, ok := id.Claims[key]
	return v, ok
}

// TokenValidator validates a token and returns an Identity.
type TokenValidator interface {
	Validate(ctx context.Context, token string) (Identity, error)
}

// TokenExtractor extracts tokens from various request types.
type TokenExtractor interface {
	ExtractFromHTTPRequest(r *http.Request) (string, bool)
	ExtractFromFiber(c *fiber.Ctx) (string, bool)
	ExtractFromGRPC(ctx context.Context) (string, bool)
}

// Introspector performs RFC 7662 token introspection.
type Introspector interface {
	Introspect(ctx context.Context, token string) (OpaqueResult, error)
}

// OpaqueResult holds the result of an introspection request.
type OpaqueResult struct {
	Active    bool
	Subject   string
	Issuer    string
	Audience  []string
	Scope     string
	ExpiresAt int64
	ClientID  string
	TokenType string
	Extra     map[string]any
}

// JWKSProvider provides keys for JWT validation.
type JWKSProvider interface {
	Key(ctx context.Context, kid string) (any, error)
}

// CompositeValidator combines multiple validators.
type CompositeValidator struct {
	validators []TokenValidator
}

// NewCompositeValidator creates a new CompositeValidator.
func NewCompositeValidator(validators ...TokenValidator) *CompositeValidator {
	return &CompositeValidator{validators: validators}
}

// Validate tries each validator in order until one succeeds.
func (cv *CompositeValidator) Validate(ctx context.Context, token string) (Identity, error) {
	var lastErr error
	for _, v := range cv.validators {
		id, err := v.Validate(ctx, token)
		if err == nil {
			return id, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return Identity{}, lastErr
	}
	return Identity{}, ErrInvalidToken
}

// AddValidator adds a validator to the composite.
func (cv *CompositeValidator) AddValidator(v TokenValidator) {
	cv.validators = append(cv.validators, v)
}
