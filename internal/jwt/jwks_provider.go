package jwt

import (
	"context"
	"crypto/elliptic"
	"errors"
	"net/http"
	"sync"
	"time"
)

// Provider manages JWKS fetching and caching.
type Provider struct {
	mu         sync.RWMutex
	jwksURL    string
	client     *http.Client
	keys       map[string]any
	fetchedAt  time.Time
	refreshTTL time.Duration
	timeout    time.Duration
}

// NewProvider creates a new JWKS provider.
func NewProvider(jwksURL string, client *http.Client, refreshTTL, timeout time.Duration) *Provider {
	if client == nil {
		client = http.DefaultClient
	}
	return &Provider{
		jwksURL:    jwksURL,
		client:     client,
		keys:       make(map[string]any),
		refreshTTL: refreshTTL,
		timeout:    timeout,
	}
}

// Key retrieves a public key by kid.
func (p *Provider) Key(ctx context.Context, kid string) (any, error) {
	p.mu.RLock()
	key, ok := p.keys[kid]
	needsRefresh := time.Since(p.fetchedAt) > p.refreshTTL
	p.mu.RUnlock()

	if ok && !needsRefresh {
		return key, nil
	}

	// Need to refresh keys
	if err := p.refresh(ctx); err != nil {
		// If we have a cached key, return it even if refresh failed
		if ok {
			return key, nil
		}
		return nil, err
	}

	p.mu.RLock()
	key, ok = p.keys[kid]
	p.mu.RUnlock()

	if !ok {
		return nil, errors.New("key not found: " + kid)
	}

	return key, nil
}

func (p *Provider) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	jwks, err := FetchJWKS(ctx, p.client, p.jwksURL)
	if err != nil {
		return err
	}

	keys := make(map[string]any, len(jwks.Keys))
	for _, jwk := range jwks.Keys {
		pubKey, err := jwk.ToPublicKey()
		if err != nil {
			continue // Skip invalid keys
		}
		keys[jwk.Kid] = pubKey
	}

	p.mu.Lock()
	p.keys = keys
	p.fetchedAt = time.Now()
	p.mu.Unlock()

	return nil
}

// Preload fetches the JWKS immediately.
func (p *Provider) Preload(ctx context.Context) error {
	return p.refresh(ctx)
}

// getCurve returns the elliptic curve for the given name.
func getCurve(name string) (elliptic.Curve, error) {
	switch name {
	case "P-256":
		return elliptic.P256(), nil
	case "P-384":
		return elliptic.P384(), nil
	case "P-521":
		return elliptic.P521(), nil
	default:
		return nil, errors.New("unsupported curve: " + name)
	}
}
