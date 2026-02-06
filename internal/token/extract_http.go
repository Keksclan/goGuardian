package token

import (
	"net/http"
	"strings"
)

const (
	authHeader   = "Authorization"
	bearerPrefix = "Bearer "

	// MaxTokenLength is the maximum allowed token length (16KB).
	// This prevents denial-of-service attacks from maliciously large tokens.
	MaxTokenLength = 16 << 10 // 16KB
)

// ExtractFromHTTPRequest extracts a Bearer token from the Authorization header.
func ExtractFromHTTPRequest(r *http.Request) (string, bool) {
	auth := r.Header.Get(authHeader)
	return extractBearer(auth)
}

// ExtractFromHTTPHeader extracts a Bearer token from an authorization header value.
func ExtractFromHTTPHeader(auth string) (string, bool) {
	return extractBearer(auth)
}

func extractBearer(auth string) (string, bool) {
	if auth == "" {
		return "", false
	}

	// Case-insensitive Bearer prefix check
	if len(auth) > len(bearerPrefix) && strings.EqualFold(auth[:len(bearerPrefix)], bearerPrefix) {
		token := strings.TrimSpace(auth[len(bearerPrefix):])
		if token != "" {
			// Security: reject overly large tokens to prevent DoS
			if len(token) > MaxTokenLength {
				return "", false
			}
			return token, true
		}
	}

	return "", false
}
