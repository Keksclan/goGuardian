// Package claims provides a flexible claims management system for JWT tokens.
// It supports loading standard claims as well as custom claim structs,
// with optional token type discrimination based on specific claims.
package claims

import (
	"encoding/json"
	"errors"
	"time"
)

// BaseClaims contains all standard JWT claims (RFC 7519).
type BaseClaims struct {
	// Subject (sub) - the principal that is the subject of the JWT
	Subject string `json:"sub,omitempty"`

	// Issuer (iss) - identifies the principal that issued the JWT
	Issuer string `json:"iss,omitempty"`

	// Audience (aud) - identifies the recipients the JWT is intended for
	Audience Audience `json:"aud,omitempty"`

	// ExpiresAt (exp) - expiration time after which the JWT must not be accepted
	ExpiresAt *Time `json:"exp,omitempty"`

	// NotBefore (nbf) - time before which the JWT must not be accepted
	NotBefore *Time `json:"nbf,omitempty"`

	// IssuedAt (iat) - time at which the JWT was issued
	IssuedAt *Time `json:"iat,omitempty"`

	// JWTID (jti) - unique identifier for the JWT
	JWTID string `json:"jti,omitempty"`

	// Extra holds any additional claims not covered by the standard fields
	Extra map[string]any `json:"-"`
}

// Time wraps time.Time for JSON handling of Unix timestamps
type Time struct {
	time.Time
}

// UnmarshalJSON handles both numeric timestamps and string formats
func (t *Time) UnmarshalJSON(data []byte) error {
	var num float64
	if err := json.Unmarshal(data, &num); err == nil {
		t.Time = time.Unix(int64(num), 0)
		return nil
	}

	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		parsed, err := time.Parse(time.RFC3339, str)
		if err != nil {
			return err
		}
		t.Time = parsed
		return nil
	}

	return errors.New("invalid time format")
}

// MarshalJSON converts time to Unix timestamp
func (t Time) MarshalJSON() ([]byte, error) {
	return json.Marshal(t.Unix())
}

// Audience handles both string and []string audience claims
type Audience []string

// UnmarshalJSON handles both single string and array of strings
func (a *Audience) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = []string{single}
		return nil
	}

	var multi []string
	if err := json.Unmarshal(data, &multi); err != nil {
		return err
	}
	*a = multi
	return nil
}

// Contains checks if the audience contains a specific value
func (a Audience) Contains(aud string) bool {
	for _, v := range a {
		if v == aud {
			return true
		}
	}
	return false
}

// GetSubject returns the subject claim
func (b *BaseClaims) GetSubject() string {
	return b.Subject
}

// GetIssuer returns the issuer claim
func (b *BaseClaims) GetIssuer() string {
	return b.Issuer
}

// GetAudience returns the audience claim
func (b *BaseClaims) GetAudience() []string {
	return b.Audience
}

// GetExpiresAt returns the expiration time
func (b *BaseClaims) GetExpiresAt() *time.Time {
	if b.ExpiresAt == nil {
		return nil
	}
	return &b.ExpiresAt.Time
}

// GetNotBefore returns the not-before time
func (b *BaseClaims) GetNotBefore() *time.Time {
	if b.NotBefore == nil {
		return nil
	}
	return &b.NotBefore.Time
}

// GetIssuedAt returns the issued-at time
func (b *BaseClaims) GetIssuedAt() *time.Time {
	if b.IssuedAt == nil {
		return nil
	}
	return &b.IssuedAt.Time
}

// GetJWTID returns the JWT ID
func (b *BaseClaims) GetJWTID() string {
	return b.JWTID
}

// IsExpired checks if the token is expired (with optional clock skew)
func (b *BaseClaims) IsExpired(clockSkew time.Duration) bool {
	if b.ExpiresAt == nil {
		return false
	}
	return time.Now().After(b.ExpiresAt.Add(clockSkew))
}

// IsNotYetValid checks if the token is not yet valid (with optional clock skew)
func (b *BaseClaims) IsNotYetValid(clockSkew time.Duration) bool {
	if b.NotBefore == nil {
		return false
	}
	return time.Now().Before(b.NotBefore.Add(-clockSkew))
}

// GetExtra returns an extra claim by key
func (b *BaseClaims) GetExtra(key string) (any, bool) {
	if b.Extra == nil {
		return nil, false
	}
	v, ok := b.Extra[key]
	return v, ok
}

// GetExtraString returns an extra claim as string
func (b *BaseClaims) GetExtraString(key string) (string, bool) {
	v, ok := b.GetExtra(key)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// GetExtraStringSlice returns an extra claim as string slice
func (b *BaseClaims) GetExtraStringSlice(key string) ([]string, bool) {
	v, ok := b.GetExtra(key)
	if !ok {
		return nil, false
	}

	switch val := v.(type) {
	case []string:
		return val, true
	case []any:
		result := make([]string, 0, len(val))
		for _, item := range val {
			if s, ok := item.(string); ok {
				result = append(result, s)
			}
		}
		return result, true
	}
	return nil, false
}
