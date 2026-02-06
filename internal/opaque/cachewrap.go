package opaque

import (
	"context"
	"time"

	"github.com/keksclan/goGuardian/internal/cache/lru"
	"github.com/keksclan/goGuardian/internal/crypto"
)

// CachedIntrospector wraps an Introspector with caching.
type CachedIntrospector struct {
	inner       *Introspector
	cache       *lru.Cache[string, Result]
	fallbackTTL time.Duration
}

// NewCachedIntrospector creates a cached introspector.
func NewCachedIntrospector(inner *Introspector, cacheSize int, fallbackTTL time.Duration) *CachedIntrospector {
	return &CachedIntrospector{
		inner:       inner,
		cache:       lru.New[string, Result](cacheSize),
		fallbackTTL: fallbackTTL,
	}
}

// Introspect performs cached token introspection.
// The cache key is sha256(token) to never store plaintext tokens.
func (c *CachedIntrospector) Introspect(ctx context.Context, token string) (Result, error) {
	key := crypto.SHA256Hash(token)

	// Check cache
	if result, ok := c.cache.Get(key); ok {
		return result, nil
	}

	// Introspect
	result, err := c.inner.Introspect(ctx, token)
	if err != nil {
		return Result{}, err
	}

	// Calculate TTL from exp or use fallback
	ttl := c.fallbackTTL
	if result.ExpiresAt > 0 {
		remaining := time.Until(time.Unix(result.ExpiresAt, 0))
		if remaining > 0 && remaining < ttl {
			ttl = remaining
		}
	}

	// Cache the result
	c.cache.Set(key, result, ttl)

	return result, nil
}

// CacheLen returns the number of cached entries.
func (c *CachedIntrospector) CacheLen() int {
	return c.cache.Len()
}

// ClearCache clears the cache.
func (c *CachedIntrospector) ClearCache() {
	c.cache.Clear()
}
