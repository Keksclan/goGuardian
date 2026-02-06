// Package ctx provides context utilities for identity propagation.
package ctx

// Key is a context key type for goGuardian.
type Key string

const (
	// IdentityKey is the context key for the authenticated identity.
	IdentityKey Key = "goguardian_identity"
)
