// Package goguardian provides a minimal, ultra-fine-grained authentication library
// for Go supporting JWT and opaque token validation with adapters for Fiber, net/http, and gRPC.
package goguardian

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/keksclan/goGuardian/internal/jwt"
	"github.com/keksclan/goGuardian/internal/opaque"
	"github.com/keksclan/goGuardian/pkg/log"
)

// Config is the main configuration structure for goGuardian.
type Config struct {
	Mode     TokenMode
	Kind     TokenKind
	JWT      JWTConfig
	Opaque   OpaqueConfig
	Cache    CacheConfig
	Timeouts TimeoutConfig
	Metrics  MetricsConfig
	Logger   log.Logger
	DevMode  bool // DevMode enables detailed debug logging for every validation step
}

// JWTConfig holds JWT-specific configuration.
type JWTConfig struct {
	JWKSURL          string
	Issuer           string
	Audiences        []string
	AllowedAlgs      []string
	ClockSkew        time.Duration
	RequiredClaims   []string
	JWKSRefreshTTL   time.Duration
	RequireExpiresAt *bool // Reject tokens without exp claim (default: true)
}

// OpaqueConfig holds opaque token introspection configuration.
type OpaqueConfig struct {
	IntrospectionURL string
	ClientID         string
	ClientSecret     string
	AuthMethod       string // "client_secret_basic" or "client_secret_post"
	FallbackTTL      time.Duration
}

// CacheConfig holds cache configuration.
type CacheConfig struct {
	Enabled bool
	MaxSize int
	TTL     time.Duration
}

// TimeoutConfig holds timeout configuration.
type TimeoutConfig struct {
	JWKSFetch     time.Duration
	Introspection time.Duration
}

// MetricsConfig holds metrics configuration.
type MetricsConfig struct {
	Enabled   bool
	Namespace string
	Subsystem string
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() Config {
	return Config{
		Mode: ModeJWTOnly,
		Kind: KindUserOrClient,
		JWT: JWTConfig{
			AllowedAlgs:    []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"},
			ClockSkew:      time.Minute,
			JWKSRefreshTTL: 15 * time.Minute,
		},
		Opaque: OpaqueConfig{
			AuthMethod:  "client_secret_basic",
			FallbackTTL: 5 * time.Minute,
		},
		Cache: CacheConfig{
			Enabled: true,
			MaxSize: 10000,
			TTL:     5 * time.Minute,
		},
		Timeouts: TimeoutConfig{
			JWKSFetch:     10 * time.Second,
			Introspection: 5 * time.Second,
		},
		Metrics: MetricsConfig{
			Enabled:   true,
			Namespace: "goguardian",
			Subsystem: "auth",
		},
		Logger: log.Noop(),
	}
}

// Validate checks the configuration for errors.
func (c *Config) Validate() error {
	var errs []error

	switch c.Mode {
	case ModeJWTOnly, ModeJWTOrOpaque:
		if c.JWT.JWKSURL == "" {
			errs = append(errs, errors.New("JWT.JWKSURL is required"))
		} else if !isSecureURL(c.JWT.JWKSURL) {
			// Security warning: JWKS URL should use HTTPS in production
			// We don't block HTTP to allow local development, but log a warning
			if c.Logger != nil {
				c.Logger.Warn("SECURITY WARNING: JWT.JWKSURL uses HTTP instead of HTTPS")
			}
		}
		if c.JWT.Issuer == "" {
			errs = append(errs, errors.New("JWT.Issuer is required"))
		}
		if len(c.JWT.Audiences) == 0 {
			errs = append(errs, errors.New("JWT.Audiences is required"))
		}
	}

	switch c.Mode {
	case ModeOpaqueOnly, ModeJWTOrOpaque:
		if c.Opaque.IntrospectionURL == "" {
			errs = append(errs, errors.New("Opaque.IntrospectionURL is required"))
		} else if !isSecureURL(c.Opaque.IntrospectionURL) {
			// Security warning: Introspection URL should use HTTPS in production
			if c.Logger != nil {
				c.Logger.Warn("SECURITY WARNING: Opaque.IntrospectionURL uses HTTP instead of HTTPS")
			}
		}
		if c.Opaque.ClientID == "" {
			errs = append(errs, errors.New("Opaque.ClientID is required"))
		}
		if c.Opaque.ClientSecret == "" {
			errs = append(errs, errors.New("Opaque.ClientSecret is required"))
		}
	}

	if len(errs) > 0 {
		return WrapError(errors.Join(errs...), "configuration validation failed")
	}
	return nil
}

// isSecureURL checks if a URL uses HTTPS.
func isSecureURL(url string) bool {
	return strings.HasPrefix(url, "https://")
}

// Option is a function that modifies the Guardian.
type Option func(*Guardian)

// WithLogger sets a custom logger.
func WithLogger(l log.Logger) Option {
	return func(g *Guardian) {
		g.logger = l
	}
}

// WithValidator adds a custom validator.
func WithValidator(v TokenValidator) Option {
	return func(g *Guardian) {
		g.validators = append(g.validators, v)
	}
}

// WithExtractor sets a custom token extractor.
func WithExtractor(e TokenExtractor) Option {
	return func(g *Guardian) {
		g.extractor = e
	}
}

// Guardian is the main authentication manager.
type Guardian struct {
	config     Config
	validators []TokenValidator
	extractor  TokenExtractor
	logger     log.Logger
}

// New creates a new Guardian instance.
func New(cfg Config, opts ...Option) (*Guardian, error) {
	if cfg.Logger == nil {
		cfg.Logger = log.Noop()
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	g := &Guardian{
		config: cfg,
		logger: cfg.Logger,
	}

	for _, opt := range opts {
		opt(g)
	}

	// Automatically create JWT validator if mode requires it
	if cfg.Mode == ModeJWTOnly || cfg.Mode == ModeJWTOrOpaque {
		httpClient := &http.Client{Timeout: cfg.Timeouts.JWKSFetch}
		provider := jwt.NewProvider(cfg.JWT.JWKSURL, httpClient, cfg.JWT.JWKSRefreshTTL, cfg.Timeouts.JWKSFetch)

		// Default RequireExpiresAt to true for security
		requireExp := true
		if cfg.JWT.RequireExpiresAt != nil {
			requireExp = *cfg.JWT.RequireExpiresAt
		}

		jwtCfg := jwt.Config{
			JWKSURL:          cfg.JWT.JWKSURL,
			Issuer:           cfg.JWT.Issuer,
			Audiences:        cfg.JWT.Audiences,
			AllowedAlgs:      cfg.JWT.AllowedAlgs,
			ClockSkew:        cfg.JWT.ClockSkew,
			RequiredClaims:   cfg.JWT.RequiredClaims,
			JWKSRefreshTTL:   cfg.JWT.JWKSRefreshTTL,
			JWKSFetchTimeout: cfg.Timeouts.JWKSFetch,
			Logger:           cfg.Logger,
			DevMode:          cfg.DevMode,
			RequireExpiresAt: requireExp,
		}

		jwtValidator := jwt.NewValidator(provider, jwtCfg)
		g.validators = append(g.validators, &jwtValidatorWrapper{v: jwtValidator})
	}

	// Automatically create Opaque validator if mode requires it
	if cfg.Mode == ModeOpaqueOnly || cfg.Mode == ModeJWTOrOpaque {
		opaqueCfg := opaque.Config{
			IntrospectionURL: cfg.Opaque.IntrospectionURL,
			ClientID:         cfg.Opaque.ClientID,
			ClientSecret:     cfg.Opaque.ClientSecret,
			AuthMethod:       opaque.AuthMethod(cfg.Opaque.AuthMethod),
			Timeout:          cfg.Timeouts.Introspection,
			FallbackTTL:      cfg.Opaque.FallbackTTL,
		}

		httpClient := &http.Client{Timeout: cfg.Timeouts.Introspection}
		introspector := opaque.NewIntrospector(opaqueCfg, httpClient)

		var v opaqueIntrospector = introspector
		if cfg.Cache.Enabled {
			v = opaque.NewCachedIntrospector(introspector, cfg.Cache.MaxSize, cfg.Cache.TTL)
		}

		g.validators = append(g.validators, &opaqueValidatorWrapper{v: v})
	}

	return g, nil
}

type opaqueIntrospector interface {
	Introspect(ctx context.Context, token string) (opaque.Result, error)
}

// opaqueValidatorWrapper wraps opaque introspection to implement TokenValidator interface
type opaqueValidatorWrapper struct {
	v opaqueIntrospector
}

func (w *opaqueValidatorWrapper) Validate(ctx context.Context, token string) (Identity, error) {
	result, err := w.v.Introspect(ctx, token)
	if err != nil {
		return Identity{}, err
	}

	if !result.Active {
		return Identity{}, ErrInvalidToken
	}

	var scopes []string
	if result.Scope != "" {
		scopes = strings.Split(result.Scope, " ")
	}

	return Identity{
		Subject:   result.Subject,
		Issuer:    result.Issuer,
		Audience:  result.Audience,
		Scopes:    scopes,
		ExpiresAt: result.ExpiresAt,
		Claims:    result.Claims,
		TokenKind: KindUserOrClient,
	}, nil
}

// jwtValidatorWrapper wraps jwt.Validator to implement TokenValidator interface
type jwtValidatorWrapper struct {
	v *jwt.Validator
}

func (w *jwtValidatorWrapper) Validate(ctx context.Context, token string) (Identity, error) {
	result, err := w.v.Validate(ctx, token)
	if err != nil {
		return Identity{}, err
	}

	return Identity{
		Subject:   result.Subject,
		Issuer:    result.Issuer,
		Audience:  result.Audience,
		Scopes:    result.Scopes,
		ExpiresAt: result.ExpiresAt,
		Claims:    result.Claims,
		TokenKind: KindUserOrClient,
	}, nil
}

// Validate validates a token and returns an Identity.
func (g *Guardian) Validate(ctx context.Context, token string) (Identity, error) {
	if token == "" {
		return Identity{}, ErrNoToken
	}

	for _, v := range g.validators {
		id, err := v.Validate(ctx, token)
		if err == nil {
			return id, nil
		}
	}

	return Identity{}, ErrInvalidToken
}

// Config returns the current configuration.
func (g *Guardian) Config() Config {
	return g.config
}

// Logger returns the logger.
func (g *Guardian) Logger() log.Logger {
	return g.logger
}

// Extractor returns the token extractor.
func (g *Guardian) Extractor() TokenExtractor {
	return g.extractor
}

// contextKey is a type for context keys.
type contextKey string

const identityKey contextKey = "goguardian_identity"

// ContextWithIdentity adds an Identity to the context.
func ContextWithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey, id)
}

// FromContext retrieves the Identity from the context.
func FromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey).(Identity)
	return id, ok
}

// MustFromContext retrieves the Identity from the context or panics.
func MustFromContext(ctx context.Context) Identity {
	id, ok := FromContext(ctx)
	if !ok {
		panic("goguardian: identity not found in context")
	}
	return id
}
