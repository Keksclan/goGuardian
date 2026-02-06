package opaque

import (
	"encoding/json"
)

// Response represents an RFC 7662 introspection response.
type Response struct {
	Active    bool           `json:"active"`
	Scope     string         `json:"scope,omitempty"`
	ClientID  string         `json:"client_id,omitempty"`
	Username  string         `json:"username,omitempty"`
	TokenType string         `json:"token_type,omitempty"`
	Exp       int64          `json:"exp,omitempty"`
	Iat       int64          `json:"iat,omitempty"`
	Nbf       int64          `json:"nbf,omitempty"`
	Sub       string         `json:"sub,omitempty"`
	Aud       Audience       `json:"aud,omitempty"`
	Iss       string         `json:"iss,omitempty"`
	Jti       string         `json:"jti,omitempty"`
	RawClaims map[string]any `json:"-"`
}

// Audience can be a string or array of strings.
type Audience []string

// UnmarshalJSON implements json.Unmarshaler for Audience.
func (a *Audience) UnmarshalJSON(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*a = []string{s}
		return nil
	}
	var s []string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	*a = s
	return nil
}

// Result is the processed introspection result.
type Result struct {
	Active    bool
	Subject   string
	Issuer    string
	Audience  []string
	Scope     string
	ExpiresAt int64
	ClientID  string
	TokenType string
	Claims    map[string]any
}

// UnmarshalJSON implements json.Unmarshaler for Response.
func (r *Response) UnmarshalJSON(data []byte) error {
	type Alias Response
	var aux Alias
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	*r = Response(aux)

	return json.Unmarshal(data, &r.RawClaims)
}

// ToResult converts Response to Result.
func (r *Response) ToResult() Result {
	return Result{
		Active:    r.Active,
		Subject:   r.Sub,
		Issuer:    r.Iss,
		Audience:  r.Aud,
		Scope:     r.Scope,
		ExpiresAt: r.Exp,
		ClientID:  r.ClientID,
		TokenType: r.TokenType,
		Claims:    r.RawClaims,
	}
}
