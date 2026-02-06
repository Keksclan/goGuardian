# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- **SECURITY**: Tokens without `exp` claim are now rejected by default (`RequireExpiresAt: true`)
- **SECURITY**: Added response body size limits to prevent DoS attacks:
  - JWKS fetch: max 1MB
  - Token introspection: max 64KB
- **SECURITY**: Added token length limit (16KB max) to prevent DoS attacks from maliciously large tokens
- **SECURITY**: Added minimum RSA key size validation (2048 bits) to reject weak keys
- **SECURITY**: Added HTTPS URL validation warnings for JWKS and introspection endpoints

### Added
- New `RequireExpiresAt` configuration option for JWT validation (default: `true`)
- Added support for custom claims in opaque tokens
- Initial public release

### Fixed
- Fixed opaque token validation not being automatically registered in `New()`
- Fixed `aud` claim unmarshaling in opaque tokens when it is a single string instead of an array

## [1.0.0] - 2026-02-06

### Added
- **JWT Validation**
  - JWKS-based validation with automatic key fetching and caching
  - Support for RS256, RS384, RS512, ES256, ES384, ES512 algorithms
  - Configurable clock skew tolerance
  - Required claims validation
  - JWKS key rotation support with configurable refresh TTL

- **Opaque Token Support**
  - RFC 7662 token introspection
  - Support for `client_secret_basic` and `client_secret_post` authentication methods
  - Configurable fallback TTL for tokens without expiration
  - Response caching with LRU eviction

- **Token Modes**
  - `jwt_only` - Only validate JWT tokens
  - `opaque_only` - Only validate opaque tokens via introspection
  - `jwt_or_opaque` - Auto-detect token type and validate accordingly

- **Framework Adapters**
  - **Fiber**: Middleware with skip paths, custom error handlers, and scope requirements
  - **net/http**: Standard library middleware with same features
  - **gRPC**: Unary and streaming interceptors with method skipping

- **Caching**
  - LRU cache with configurable max size
  - TTL-based expiration
  - SHA-256 hashed keys for security

- **Claims Management System** (`pkg/claims`)
  - Generic `Loader[T]` for type-safe claims loading
  - Pre-defined `UserClaims` and `ClientClaims` types
  - `BaseClaims` with standard JWT claim accessors
  - Registry for automatic token type detection
  - Discriminator-based claims routing

- **Observability**
  - Prometheus metrics for authentication requests, latency, and cache
  - Structured logging with slog adapter
  - DevMode for detailed debug logging

- **Configuration**
  - Programmatic configuration via Go structs
  - YAML file configuration with environment variable substitution
  - Environment variable overrides

- **Security Features**
  - Tokens are never logged
  - Cache keys are SHA-256 hashed
  - Context deadline support for all I/O operations
  - No panics - all errors are returned

### Security
- Initial security review completed
- No known vulnerabilities

---

## Version History

| Version | Date | Description |
|---------|------|-------------|
| 1.0.0 | 2026-02-06 | Initial public release |

## Migration Guides

### Upgrading to 1.0.0

This is the initial public release. No migration required.

---

## Release Notes Format

Each release includes:
- **Added**: New features
- **Changed**: Changes in existing functionality
- **Deprecated**: Features that will be removed in future versions
- **Removed**: Features removed in this release
- **Fixed**: Bug fixes
- **Security**: Security-related changes
