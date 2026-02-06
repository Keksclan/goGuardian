package claims

import (
	"encoding/json"
	"strings"
)

// UserClaims represents claims typically found in user tokens (authorization code flow, implicit flow).
type UserClaims struct {
	BaseClaims

	// User-specific claims
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"email_verified,omitempty"`
	Name          string `json:"name,omitempty"`
	GivenName     string `json:"given_name,omitempty"`
	FamilyName    string `json:"family_name,omitempty"`
	PreferredName string `json:"preferred_username,omitempty"`
	Nickname      string `json:"nickname,omitempty"`
	Picture       string `json:"picture,omitempty"`
	Locale        string `json:"locale,omitempty"`
	Zoneinfo      string `json:"zoneinfo,omitempty"`

	// Authorization claims
	Scope  string   `json:"scope,omitempty"`
	Scopes []string `json:"-"` // Parsed from scope

	// Session info
	AuthTime     *Time  `json:"auth_time,omitempty"`
	Nonce        string `json:"nonce,omitempty"`
	AtHash       string `json:"at_hash,omitempty"`
	CHash        string `json:"c_hash,omitempty"`
	SessionID    string `json:"sid,omitempty"`
	SessionState string `json:"session_state,omitempty"`

	// Custom claims (Azure AD, Keycloak, etc.)
	TenantID string   `json:"tid,omitempty"`       // Azure AD tenant ID
	ObjectID string   `json:"oid,omitempty"`       // Azure AD object ID
	Roles    []string `json:"roles,omitempty"`     // Role claims
	Groups   []string `json:"groups,omitempty"`    // Group memberships
	Acr      string   `json:"acr,omitempty"`       // Authentication Context Class Reference
	Amr      []string `json:"amr,omitempty"`       // Authentication Methods References
	Azp      string   `json:"azp,omitempty"`       // Authorized party (client_id)
	ClientID string   `json:"client_id,omitempty"` // Client ID (alternative)
}

// GetScopes returns the scopes as a string slice.
func (u *UserClaims) GetScopes() []string {
	if len(u.Scopes) > 0 {
		return u.Scopes
	}
	if u.Scope != "" {
		return strings.Fields(u.Scope)
	}
	return nil
}

// HasScope checks if the user has a specific scope.
func (u *UserClaims) HasScope(scope string) bool {
	for _, s := range u.GetScopes() {
		if s == scope {
			return true
		}
	}
	return false
}

// HasRole checks if the user has a specific role.
func (u *UserClaims) HasRole(role string) bool {
	for _, r := range u.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// HasGroup checks if the user belongs to a specific group.
func (u *UserClaims) HasGroup(group string) bool {
	for _, g := range u.Groups {
		if g == group {
			return true
		}
	}
	return false
}

// GetDisplayName returns the best available display name.
func (u *UserClaims) GetDisplayName() string {
	if u.Name != "" {
		return u.Name
	}
	if u.PreferredName != "" {
		return u.PreferredName
	}
	if u.GivenName != "" || u.FamilyName != "" {
		return strings.TrimSpace(u.GivenName + " " + u.FamilyName)
	}
	if u.Nickname != "" {
		return u.Nickname
	}
	if u.Email != "" {
		return u.Email
	}
	return u.Subject
}

// ClientClaims represents claims typically found in client tokens (client credentials flow).
type ClientClaims struct {
	BaseClaims

	// Client-specific claims
	ClientID string `json:"client_id,omitempty"`
	Azp      string `json:"azp,omitempty"` // Authorized party (alternative client_id)

	// Authorization claims
	Scope  string   `json:"scope,omitempty"`
	Scopes []string `json:"-"` // Parsed from scope

	// Service account info (Keycloak)
	ServiceAccount bool `json:"service_account,omitempty"`

	// Custom claims
	TenantID string   `json:"tid,omitempty"`    // Azure AD tenant ID
	Roles    []string `json:"roles,omitempty"`  // Role claims
	Groups   []string `json:"groups,omitempty"` // Group memberships
}

// GetClientID returns the client ID from various claim names.
func (c *ClientClaims) GetClientID() string {
	if c.ClientID != "" {
		return c.ClientID
	}
	if c.Azp != "" {
		return c.Azp
	}
	return c.Subject
}

// GetScopes returns the scopes as a string slice.
func (c *ClientClaims) GetScopes() []string {
	if len(c.Scopes) > 0 {
		return c.Scopes
	}
	if c.Scope != "" {
		return strings.Fields(c.Scope)
	}
	return nil
}

// HasScope checks if the client has a specific scope.
func (c *ClientClaims) HasScope(scope string) bool {
	for _, s := range c.GetScopes() {
		if s == scope {
			return true
		}
	}
	return false
}

// HasRole checks if the client has a specific role.
func (c *ClientClaims) HasRole(role string) bool {
	for _, r := range c.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// Factory functions for use with Registry

// NewUserClaimsFactory creates a factory for UserClaims.
func NewUserClaimsFactory() ClaimsFactory {
	return func(rawClaims map[string]any) (any, error) {
		data, err := json.Marshal(rawClaims)
		if err != nil {
			return nil, err
		}

		var claims UserClaims
		if err := json.Unmarshal(data, &claims); err != nil {
			return nil, err
		}

		// Parse scopes from scope string
		if claims.Scope != "" {
			claims.Scopes = strings.Fields(claims.Scope)
		}

		// Set Extra for non-standard claims
		claims.Extra = filterExtraClaims(rawClaims, getUserClaimsFields())

		return &claims, nil
	}
}

// NewClientClaimsFactory creates a factory for ClientClaims.
func NewClientClaimsFactory() ClaimsFactory {
	return func(rawClaims map[string]any) (any, error) {
		data, err := json.Marshal(rawClaims)
		if err != nil {
			return nil, err
		}

		var claims ClientClaims
		if err := json.Unmarshal(data, &claims); err != nil {
			return nil, err
		}

		// Parse scopes from scope string
		if claims.Scope != "" {
			claims.Scopes = strings.Fields(claims.Scope)
		}

		// Set Extra for non-standard claims
		claims.Extra = filterExtraClaims(rawClaims, getClientClaimsFields())

		return &claims, nil
	}
}

// NewBaseClaimsFactory creates a factory for BaseClaims.
func NewBaseClaimsFactory() ClaimsFactory {
	return func(rawClaims map[string]any) (any, error) {
		data, err := json.Marshal(rawClaims)
		if err != nil {
			return nil, err
		}

		var claims BaseClaims
		if err := json.Unmarshal(data, &claims); err != nil {
			return nil, err
		}

		claims.Extra = filterExtraClaims(rawClaims, getBaseClaimsFields())

		return &claims, nil
	}
}

// filterExtraClaims returns claims that are not in the standard fields.
func filterExtraClaims(rawClaims map[string]any, standardFields map[string]bool) map[string]any {
	extra := make(map[string]any)
	for k, v := range rawClaims {
		if !standardFields[k] {
			extra[k] = v
		}
	}
	if len(extra) == 0 {
		return nil
	}
	return extra
}

// getBaseClaimsFields returns the JSON field names for BaseClaims.
func getBaseClaimsFields() map[string]bool {
	return map[string]bool{
		"sub": true,
		"iss": true,
		"aud": true,
		"exp": true,
		"nbf": true,
		"iat": true,
		"jti": true,
	}
}

// getUserClaimsFields returns the JSON field names for UserClaims.
func getUserClaimsFields() map[string]bool {
	fields := getBaseClaimsFields()
	userFields := []string{
		"email", "email_verified", "name", "given_name", "family_name",
		"preferred_username", "nickname", "picture", "locale", "zoneinfo",
		"scope", "auth_time", "nonce", "at_hash", "c_hash", "sid", "session_state",
		"tid", "oid", "roles", "groups", "acr", "amr", "azp", "client_id",
	}
	for _, f := range userFields {
		fields[f] = true
	}
	return fields
}

// getClientClaimsFields returns the JSON field names for ClientClaims.
func getClientClaimsFields() map[string]bool {
	fields := getBaseClaimsFields()
	clientFields := []string{
		"client_id", "azp", "scope", "service_account",
		"tid", "roles", "groups",
	}
	for _, f := range clientFields {
		fields[f] = true
	}
	return fields
}

// Common discriminators for user/client tokens

// IsUserToken returns a discriminator that identifies user tokens.
// User tokens typically have email, name, or sub claim that looks like a user identifier.
func IsUserToken() Discriminator {
	return Or(
		HasAnyClaim("email", "name", "given_name", "family_name", "preferred_username"),
		And(
			HasClaim("sub"),
			Not(HasClaimValue("sub", "")),
			// Sub doesn't look like a client ID (not ending with common client suffixes)
		),
	)
}

// IsClientToken returns a discriminator that identifies client tokens.
// Client tokens typically have client_id claim and no user-specific claims.
func IsClientToken() Discriminator {
	return And(
		Or(HasClaim("client_id"), HasClaim("azp")),
		Not(HasAnyClaim("email", "name", "given_name", "family_name")),
	)
}

// DefaultRegistry creates a pre-configured registry with User and Client claims.
func DefaultRegistry() *Registry {
	r := NewRegistry()

	// Register client claims with higher priority (more specific)
	r.Register("client", TokenTypeClient, NewClientClaimsFactory(), IsClientToken(), 100)

	// Register user claims
	r.Register("user", TokenTypeUser, NewUserClaimsFactory(), IsUserToken(), 50)

	// Register base claims as fallback (no discriminator)
	r.Register("base", TokenTypeUnknown, NewBaseClaimsFactory(), nil, 0)

	return r
}
