// Package token provides token detection and extraction utilities.
package token

import "strings"

// TokenType represents the detected type of token.
type TokenType int

const (
	TokenTypeUnknown TokenType = iota
	TokenTypeJWT
	TokenTypeOpaque
)

// DetectType detects whether a token is JWT (3 dot-separated segments) or opaque.
func DetectType(token string) TokenType {
	if token == "" {
		return TokenTypeUnknown
	}

	// JWT format: header.payload.signature (exactly 3 parts)
	parts := strings.Split(token, ".")
	if len(parts) == 3 && parts[0] != "" && parts[1] != "" && parts[2] != "" {
		return TokenTypeJWT
	}

	return TokenTypeOpaque
}

// IsJWT returns true if the token appears to be a JWT.
func IsJWT(token string) bool {
	return DetectType(token) == TokenTypeJWT
}

// IsOpaque returns true if the token appears to be opaque.
func IsOpaque(token string) bool {
	return DetectType(token) == TokenTypeOpaque
}
