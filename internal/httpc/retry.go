package httpc

import (
	"net/http"
	"time"
)

// RetryConfig controls retry behavior.
type RetryConfig struct {
	MaxRetries  int
	Backoff     func(attempt int) time.Duration
	ShouldRetry func(err error, resp *http.Response) bool
}

// DefaultRetryConfig returns sensible retry defaults.
func DefaultRetryConfig() RetryConfig {
	return RetryConfig{
		MaxRetries: 2,
		Backoff:    ExponentialBackoff(100*time.Millisecond, 2, time.Second),
		ShouldRetry: func(err error, resp *http.Response) bool {
			if err != nil {
				return true // Retry on connection errors
			}
			if resp != nil {
				// Retry on server errors and rate limiting
				return resp.StatusCode >= 500 || resp.StatusCode == 429
			}
			return false
		},
	}
}

// NoRetry returns a config that disables retries.
func NoRetry() RetryConfig {
	return RetryConfig{
		MaxRetries:  0,
		Backoff:     func(_ int) time.Duration { return 0 },
		ShouldRetry: func(_ error, _ *http.Response) bool { return false },
	}
}

// ExponentialBackoff returns a backoff function with exponential delay.
func ExponentialBackoff(initial time.Duration, factor float64, max time.Duration) func(int) time.Duration {
	return func(attempt int) time.Duration {
		if attempt <= 0 {
			return 0
		}
		delay := initial
		for i := 1; i < attempt; i++ {
			delay = time.Duration(float64(delay) * factor)
			if delay > max {
				return max
			}
		}
		return delay
	}
}

// ConstantBackoff returns a backoff function with constant delay.
func ConstantBackoff(delay time.Duration) func(int) time.Duration {
	return func(_ int) time.Duration {
		return delay
	}
}
