// Package metrics provides Prometheus metrics for goGuardian.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
)

// Collector holds all goGuardian metrics.
type Collector struct {
	RequestsTotal    *prometheus.CounterVec
	SuccessTotal     *prometheus.CounterVec
	FailTotal        *prometheus.CounterVec
	ValidateLatency  *prometheus.HistogramVec
	CacheEntries     prometheus.Gauge
	CacheHitsTotal   prometheus.Counter
	CacheMissesTotal prometheus.Counter
}

// Config holds metrics configuration.
type Config struct {
	Namespace string
	Subsystem string
}

// DefaultConfig returns default metrics config.
func DefaultConfig() Config {
	return Config{
		Namespace: "goguardian",
		Subsystem: "auth",
	}
}

// New creates a new Collector with the given config.
func New(cfg Config) *Collector {
	c := &Collector{
		RequestsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: cfg.Namespace,
				Subsystem: cfg.Subsystem,
				Name:      "requests_total",
				Help:      "Total number of authentication requests",
			},
			[]string{"mode", "result"},
		),
		SuccessTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: cfg.Namespace,
				Subsystem: cfg.Subsystem,
				Name:      "success_total",
				Help:      "Total number of successful authentications",
			},
			[]string{"mode"},
		),
		FailTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: cfg.Namespace,
				Subsystem: cfg.Subsystem,
				Name:      "fail_total",
				Help:      "Total number of failed authentications",
			},
			[]string{"mode", "reason"},
		),
		ValidateLatency: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Namespace: cfg.Namespace,
				Subsystem: cfg.Subsystem,
				Name:      "validate_latency_seconds",
				Help:      "Latency of token validation in seconds",
				Buckets:   prometheus.DefBuckets,
			},
			[]string{"mode", "cached"},
		),
		CacheEntries: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Namespace: cfg.Namespace,
				Subsystem: cfg.Subsystem,
				Name:      "cache_entries",
				Help:      "Current number of entries in the cache",
			},
		),
		CacheHitsTotal: prometheus.NewCounter(
			prometheus.CounterOpts{
				Namespace: cfg.Namespace,
				Subsystem: cfg.Subsystem,
				Name:      "cache_hits_total",
				Help:      "Total number of cache hits",
			},
		),
		CacheMissesTotal: prometheus.NewCounter(
			prometheus.CounterOpts{
				Namespace: cfg.Namespace,
				Subsystem: cfg.Subsystem,
				Name:      "cache_misses_total",
				Help:      "Total number of cache misses",
			},
		),
	}

	return c
}

// Describe implements prometheus.Collector.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	c.RequestsTotal.Describe(ch)
	c.SuccessTotal.Describe(ch)
	c.FailTotal.Describe(ch)
	c.ValidateLatency.Describe(ch)
	c.CacheEntries.Describe(ch)
	c.CacheHitsTotal.Describe(ch)
	c.CacheMissesTotal.Describe(ch)
}

// Collect implements prometheus.Collector.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	c.RequestsTotal.Collect(ch)
	c.SuccessTotal.Collect(ch)
	c.FailTotal.Collect(ch)
	c.ValidateLatency.Collect(ch)
	c.CacheEntries.Collect(ch)
	c.CacheHitsTotal.Collect(ch)
	c.CacheMissesTotal.Collect(ch)
}

// Register registers all metrics with the default registry.
func (c *Collector) Register() error {
	return prometheus.Register(c)
}

// MustRegister registers all metrics or panics.
func (c *Collector) MustRegister() {
	prometheus.MustRegister(c)
}

// RecordSuccess records a successful authentication.
func (c *Collector) RecordSuccess(mode string) {
	c.RequestsTotal.WithLabelValues(mode, "success").Inc()
	c.SuccessTotal.WithLabelValues(mode).Inc()
}

// RecordFailure records a failed authentication.
func (c *Collector) RecordFailure(mode, reason string) {
	c.RequestsTotal.WithLabelValues(mode, "failure").Inc()
	c.FailTotal.WithLabelValues(mode, reason).Inc()
}

// RecordLatency records validation latency.
func (c *Collector) RecordLatency(mode string, cached bool, seconds float64) {
	cachedStr := "false"
	if cached {
		cachedStr = "true"
	}
	c.ValidateLatency.WithLabelValues(mode, cachedStr).Observe(seconds)
}

// RecordCacheHit records a cache hit.
func (c *Collector) RecordCacheHit() {
	c.CacheHitsTotal.Inc()
}

// RecordCacheMiss records a cache miss.
func (c *Collector) RecordCacheMiss() {
	c.CacheMissesTotal.Inc()
}

// SetCacheEntries sets the current cache size.
func (c *Collector) SetCacheEntries(count float64) {
	c.CacheEntries.Set(count)
}
