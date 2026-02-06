package claims

import (
	"errors"
	"sync"
)

// Discriminator is a function that determines if claims match a specific token type.
type Discriminator func(rawClaims map[string]any) bool

// ClaimsFactory creates a new instance of typed claims from raw claims.
type ClaimsFactory func(rawClaims map[string]any) (any, error)

// RegisteredType holds information about a registered claims type.
type RegisteredType struct {
	Name          string
	TokenType     TokenType
	Factory       ClaimsFactory
	Discriminator Discriminator
	Priority      int // Higher priority is checked first
}

// Registry manages multiple claims types and provides automatic type detection.
type Registry struct {
	mu    sync.RWMutex
	types []RegisteredType
}

// NewRegistry creates a new claims registry.
func NewRegistry() *Registry {
	return &Registry{
		types: make([]RegisteredType, 0),
	}
}

// Register adds a new claims type to the registry.
// The discriminator function determines when this type should be used.
// Priority determines the order of checking (higher = checked first).
func (r *Registry) Register(name string, tokenType TokenType, factory ClaimsFactory, discriminator Discriminator, priority int) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Insert in priority order (highest first)
	inserted := false
	for i, t := range r.types {
		if priority > t.Priority {
			r.types = append(r.types[:i], append([]RegisteredType{{
				Name:          name,
				TokenType:     tokenType,
				Factory:       factory,
				Discriminator: discriminator,
				Priority:      priority,
			}}, r.types[i:]...)...)
			inserted = true
			break
		}
	}

	if !inserted {
		r.types = append(r.types, RegisteredType{
			Name:          name,
			TokenType:     tokenType,
			Factory:       factory,
			Discriminator: discriminator,
			Priority:      priority,
		})
	}
}

// RegistryResult holds the result of loading claims through the registry.
type RegistryResult struct {
	// Claims is the typed claims struct
	Claims any
	// TypeName is the name of the matched registered type
	TypeName string
	// TokenType is the detected token type
	TokenType TokenType
	// Raw contains the original raw claims
	Raw map[string]any
}

// Load finds the matching claims type and loads the claims.
func (r *Registry) Load(rawClaims map[string]any) (*RegistryResult, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if rawClaims == nil {
		return nil, errors.New("claims: raw claims is nil")
	}

	// Find matching type by discriminator
	for _, t := range r.types {
		if t.Discriminator != nil && t.Discriminator(rawClaims) {
			claims, err := t.Factory(rawClaims)
			if err != nil {
				return nil, err
			}
			return &RegistryResult{
				Claims:    claims,
				TypeName:  t.Name,
				TokenType: t.TokenType,
				Raw:       rawClaims,
			}, nil
		}
	}

	// If no discriminator matches, use the first type with nil discriminator (default)
	for _, t := range r.types {
		if t.Discriminator == nil {
			claims, err := t.Factory(rawClaims)
			if err != nil {
				return nil, err
			}
			return &RegistryResult{
				Claims:    claims,
				TypeName:  t.Name,
				TokenType: t.TokenType,
				Raw:       rawClaims,
			}, nil
		}
	}

	return nil, errors.New("claims: no matching type found")
}

// LoadAs loads claims as a specific registered type by name.
func (r *Registry) LoadAs(name string, rawClaims map[string]any) (*RegistryResult, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	for _, t := range r.types {
		if t.Name == name {
			claims, err := t.Factory(rawClaims)
			if err != nil {
				return nil, err
			}
			return &RegistryResult{
				Claims:    claims,
				TypeName:  t.Name,
				TokenType: t.TokenType,
				Raw:       rawClaims,
			}, nil
		}
	}

	return nil, errors.New("claims: type not found: " + name)
}

// GetRegisteredTypes returns all registered type names.
func (r *Registry) GetRegisteredTypes() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	names := make([]string, len(r.types))
	for i, t := range r.types {
		names[i] = t.Name
	}
	return names
}

// Helper functions for creating common discriminators

// HasClaim returns a discriminator that checks if a claim exists.
func HasClaim(claim string) Discriminator {
	return func(rawClaims map[string]any) bool {
		_, ok := rawClaims[claim]
		return ok
	}
}

// HasClaimValue returns a discriminator that checks if a claim has a specific value.
func HasClaimValue(claim string, value any) Discriminator {
	return func(rawClaims map[string]any) bool {
		v, ok := rawClaims[claim]
		if !ok {
			return false
		}
		return v == value
	}
}

// HasAllClaims returns a discriminator that checks if all specified claims exist.
func HasAllClaims(claims ...string) Discriminator {
	return func(rawClaims map[string]any) bool {
		for _, claim := range claims {
			if _, ok := rawClaims[claim]; !ok {
				return false
			}
		}
		return true
	}
}

// HasAnyClaim returns a discriminator that checks if any of the specified claims exist.
func HasAnyClaim(claims ...string) Discriminator {
	return func(rawClaims map[string]any) bool {
		for _, claim := range claims {
			if _, ok := rawClaims[claim]; ok {
				return true
			}
		}
		return false
	}
}

// Not returns a discriminator that negates another discriminator.
func Not(d Discriminator) Discriminator {
	return func(rawClaims map[string]any) bool {
		return !d(rawClaims)
	}
}

// And returns a discriminator that requires all discriminators to match.
func And(discriminators ...Discriminator) Discriminator {
	return func(rawClaims map[string]any) bool {
		for _, d := range discriminators {
			if !d(rawClaims) {
				return false
			}
		}
		return true
	}
}

// Or returns a discriminator that requires any discriminator to match.
func Or(discriminators ...Discriminator) Discriminator {
	return func(rawClaims map[string]any) bool {
		for _, d := range discriminators {
			if d(rawClaims) {
				return true
			}
		}
		return false
	}
}
