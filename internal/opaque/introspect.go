package opaque

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// maxIntrospectionResponseSize is the maximum allowed introspection response size (64KB).
// This prevents denial-of-service attacks from maliciously large responses.
const maxIntrospectionResponseSize = 64 << 10 // 64KB

// Introspector performs RFC 7662 token introspection.
type Introspector struct {
	config Config
	client *http.Client
}

// NewIntrospector creates a new Introspector.
func NewIntrospector(cfg Config, client *http.Client) *Introspector {
	if client == nil {
		client = http.DefaultClient
	}
	return &Introspector{
		config: cfg,
		client: client,
	}
}

// Introspect performs token introspection per RFC 7662.
func (i *Introspector) Introspect(ctx context.Context, token string) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, i.config.Timeout)
	defer cancel()

	// Build form data
	form := url.Values{}
	form.Set("token", token)

	// Add client credentials for POST method
	if i.config.AuthMethod == AuthMethodPost {
		form.Set("client_id", i.config.ClientID)
		form.Set("client_secret", i.config.ClientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.config.IntrospectionURL, strings.NewReader(form.Encode()))
	if err != nil {
		return Result{}, err
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	// Add basic auth for Basic method
	if i.config.AuthMethod == AuthMethodBasic {
		auth := base64.StdEncoding.EncodeToString([]byte(i.config.ClientID + ":" + i.config.ClientSecret))
		req.Header.Set("Authorization", "Basic "+auth)
	}

	resp, err := i.client.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Result{}, errors.New("introspection failed: non-200 status")
	}

	// Limit response size to prevent DoS attacks from maliciously large responses
	limitedReader := io.LimitReader(resp.Body, maxIntrospectionResponseSize)

	var response Response
	if err := json.NewDecoder(limitedReader).Decode(&response); err != nil {
		return Result{}, err
	}

	return response.ToResult(), nil
}
