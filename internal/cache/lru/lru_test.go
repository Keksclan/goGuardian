package lru

import (
	"sync"
	"testing"
	"time"
)

func TestCache_SetAndGet(t *testing.T) {
	cache := New[string, int](10)

	cache.Set("key1", 100, time.Hour)
	cache.Set("key2", 200, time.Hour)

	v1, ok1 := cache.Get("key1")
	if !ok1 || v1 != 100 {
		t.Errorf("Get(key1) = %v, %v; want 100, true", v1, ok1)
	}

	v2, ok2 := cache.Get("key2")
	if !ok2 || v2 != 200 {
		t.Errorf("Get(key2) = %v, %v; want 200, true", v2, ok2)
	}

	_, ok3 := cache.Get("key3")
	if ok3 {
		t.Error("Get(key3) should return false for missing key")
	}
}

func TestCache_TTLExpiration(t *testing.T) {
	cache := New[string, int](10)

	cache.Set("key1", 100, 50*time.Millisecond)

	v, ok := cache.Get("key1")
	if !ok || v != 100 {
		t.Errorf("Get(key1) = %v, %v; want 100, true", v, ok)
	}

	time.Sleep(60 * time.Millisecond)

	_, ok = cache.Get("key1")
	if ok {
		t.Error("Get(key1) should return false after TTL expiration")
	}
}

func TestCache_LRUEviction(t *testing.T) {
	cache := New[string, int](3)

	cache.Set("key1", 1, time.Hour)
	cache.Set("key2", 2, time.Hour)
	cache.Set("key3", 3, time.Hour)

	// Access key1 to make it recently used
	cache.Get("key1")

	// Add new key, should evict key2 (least recently used)
	cache.Set("key4", 4, time.Hour)

	_, ok := cache.Get("key2")
	if ok {
		t.Error("key2 should have been evicted")
	}

	// key1, key3, key4 should still be present
	for _, key := range []string{"key1", "key3", "key4"} {
		if _, ok := cache.Get(key); !ok {
			t.Errorf("%s should be present", key)
		}
	}
}

func TestCache_Update(t *testing.T) {
	cache := New[string, int](10)

	cache.Set("key1", 100, time.Hour)
	cache.Set("key1", 200, time.Hour)

	v, ok := cache.Get("key1")
	if !ok || v != 200 {
		t.Errorf("Get(key1) = %v, %v; want 200, true", v, ok)
	}

	if cache.Len() != 1 {
		t.Errorf("Len() = %d; want 1", cache.Len())
	}
}

func TestCache_Delete(t *testing.T) {
	cache := New[string, int](10)

	cache.Set("key1", 100, time.Hour)
	cache.Delete("key1")

	_, ok := cache.Get("key1")
	if ok {
		t.Error("key1 should be deleted")
	}
}

func TestCache_Clear(t *testing.T) {
	cache := New[string, int](10)

	cache.Set("key1", 1, time.Hour)
	cache.Set("key2", 2, time.Hour)
	cache.Clear()

	if cache.Len() != 0 {
		t.Errorf("Len() = %d after Clear; want 0", cache.Len())
	}
}

func TestCache_Concurrent(t *testing.T) {
	cache := New[int, int](100)
	var wg sync.WaitGroup

	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				cache.Set(n*100+j, j, time.Hour)
				cache.Get(n*100 + j)
			}
		}(i)
	}

	wg.Wait()
}

func BenchmarkCache_Set(b *testing.B) {
	cache := New[int, int](10000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cache.Set(i%10000, i, time.Hour)
	}
}

func BenchmarkCache_Get(b *testing.B) {
	cache := New[int, int](10000)
	for i := 0; i < 10000; i++ {
		cache.Set(i, i, time.Hour)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cache.Get(i % 10000)
	}
}
