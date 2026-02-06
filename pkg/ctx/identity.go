package ctx

import "context"

// Identity represents an authenticated entity.
type Identity struct {
	Subject   string
	Issuer    string
	Audience  []string
	Scopes    []string
	Claims    map[string]any
	ExpiresAt int64
}

// WithIdentity adds an identity to the context.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, IdentityKey, id)
}

// GetIdentity retrieves the identity from the context.
func GetIdentity(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(IdentityKey).(Identity)
	return id, ok
}

// MustGetIdentity retrieves the identity or panics.
func MustGetIdentity(ctx context.Context) Identity {
	id, ok := GetIdentity(ctx)
	if !ok {
		panic("goguardian: identity not found in context")
	}
	return id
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

// HasAllScopes checks if the identity has all given scopes.
func (id Identity) HasAllScopes(scopes ...string) bool {
	for _, scope := range scopes {
		if !id.HasScope(scope) {
			return false
		}
	}
	return true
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
