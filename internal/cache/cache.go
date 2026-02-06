// Package cache provides caching utilities.
package cache

import (
	"time"
)

// Entry represents a cached item.
type Entry[V any] struct {
	Value     V
	ExpiresAt time.Time
}

// IsExpired checks if the entry has expired.
func (e Entry[V]) IsExpired() bool {
	return time.Now().After(e.ExpiresAt)
}

// Cache is a generic cache interface.
type Cache[K comparable, V any] interface {
	Get(key K) (V, bool)
	Set(key K, value V, ttl time.Duration)
	Delete(key K)
	Len() int
	Clear()
}
