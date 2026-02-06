// Package goguardian provides typed errors for authentication failures.
package goguardian

import (
	"errors"
	"fmt"
)

// Sentinel errors for token validation failures.
var (
	ErrNoToken           = errors.New("goguardian: no token provided")
	ErrInvalidToken      = errors.New("goguardian: invalid token")
	ErrTokenExpired      = errors.New("goguardian: token expired")
	ErrTokenNotYetValid  = errors.New("goguardian: token not yet valid")
	ErrInvalidIssuer     = errors.New("goguardian: invalid issuer")
	ErrInvalidAudience   = errors.New("goguardian: invalid audience")
	ErrInvalidAlgorithm  = errors.New("goguardian: invalid algorithm")
	ErrMissingClaim      = errors.New("goguardian: required claim missing")
	ErrIntrospectionFail = errors.New("goguardian: introspection failed")
	ErrTokenInactive     = errors.New("goguardian: token inactive")
	ErrJWKSFetch         = errors.New("goguardian: failed to fetch JWKS")
	ErrKeyNotFound       = errors.New("goguardian: key not found")
	ErrConfigInvalid     = errors.New("goguardian: invalid configuration")
)

// ValidationError wraps an underlying error with additional context.
type ValidationError struct {
	Cause   error
	Context string
}

func (e *ValidationError) Error() string {
	if e.Context != "" {
		return fmt.Sprintf("goguardian: %s: %v", e.Context, e.Cause)
	}
	return e.Cause.Error()
}

func (e *ValidationError) Unwrap() error {
	return e.Cause
}

// WrapError creates a ValidationError with context.
func WrapError(cause error, context string) error {
	return &ValidationError{Cause: cause, Context: context}
}

// IsValidationError checks if err is a ValidationError.
func IsValidationError(err error) bool {
	var ve *ValidationError
	return errors.As(err, &ve)
}
