# goGuardian

[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8?style=flat&logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/dash-soft/goGuardian)](https://goreportcard.com/report/github.com/dash-soft/goGuardian)
[![GoDoc](https://godoc.org/github.com/dash-soft/goGuardian?status.svg)](https://godoc.org/github.com/dash-soft/goGuardian)

A minimal, ultra-fine-grained authentication library for Go supporting JWT and opaque token validation with adapters for Fiber, net/http, and gRPC.

## Table of Contents

- [Features](#features)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [Framework Integrations](#fiber-integration)
- [Metrics](#metrics)
- [Logging](#logging)
- [DevMode](#devmode---detailed-debug-logging)
- [Claims Management](#claims-management-system)
- [Examples](examples/)
- [Security](#security-notes)
- [Contributing](CONTRIBUTING.md)
- [License](#license)

## Features

- **JWT Validation**: JWKS-based validation with key caching and rotation support
- **Opaque Token Support**: RFC 7662 token introspection with caching
- **Multiple Token Modes**: JWT-only, opaque-only, or auto-detect
- **Framework Adapters**: Fiber, net/http, and gRPC (unary + streaming)
- **Performance Focused**: LRU caching, connection pooling, minimal allocations
- **Observability**: Prometheus metrics and structured logging
- **Extensible**: Interface-based design for custom validators

## Installation

```bash
go get github.com/dash-soft/goGuardian
```

## Quick Start

### Basic Setup

```go
package main

import (
    "github.com/dash-soft/goGuardian"
)

func main() {
    cfg := goguardian.DefaultConfig()
    cfg.Mode = goguardian.ModeJWTOnly
    cfg.JWT.JWKSURL = "https://idp.example.com/.well-known/jwks.json"
    cfg.JWT.Issuer = "https://idp.example.com/"
    cfg.JWT.Audiences = []string{"your-api"}

    guardian, err := goguardian.New(cfg)
    if err != nil {
        panic(err)
    }

    // Use guardian with your preferred framework
    _ = guardian
}
```

### Fiber Integration

```go
package main

import (
    "github.com/gofiber/fiber/v2"
    "github.com/dash-soft/goGuardian"
    fiberadapter "github.com/dash-soft/goGuardian/adapters/fiber"
)

func main() {
    cfg := goguardian.DefaultConfig()
    cfg.JWT.JWKSURL = "https://idp.example.com/.well-known/jwks.json"
    cfg.JWT.Issuer = "https://idp.example.com/"
    cfg.JWT.Audiences = []string{"your-api"}

    guardian, _ := goguardian.New(cfg)

    app := fiber.New()
    
    // Apply authentication middleware
    app.Use(fiberadapter.Middleware(guardian,
        fiberadapter.WithSkipPaths("/health", "/public"),
    ))

    // Protected route
    app.Get("/api/protected", func(c *fiber.Ctx) error {
        identity, _ := goguardian.FromContext(c.UserContext())
        return c.JSON(fiber.Map{
            "subject": identity.Subject,
            "scopes":  identity.Scopes,
        })
    })

    // Route requiring specific scopes
    app.Get("/api/admin", 
        fiberadapter.RequireScopes("admin:read"),
        func(c *fiber.Ctx) error {
            return c.JSON(fiber.Map{"message": "admin access granted"})
        },
    )

    app.Listen(":3000")
}
```

### net/http Integration

```go
package main

import (
    "encoding/json"
    "net/http"

    "github.com/dash-soft/goGuardian"
    httpadapter "github.com/dash-soft/goGuardian/adapters/http"
)

func main() {
    cfg := goguardian.DefaultConfig()
    cfg.JWT.JWKSURL = "https://idp.example.com/.well-known/jwks.json"
    cfg.JWT.Issuer = "https://idp.example.com/"
    cfg.JWT.Audiences = []string{"your-api"}

    guardian, _ := goguardian.New(cfg)

    mux := http.NewServeMux()

    // Protected handler
    protectedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        identity, _ := goguardian.FromContext(r.Context())
        json.NewEncoder(w).Encode(map[string]any{
            "subject": identity.Subject,
            "scopes":  identity.Scopes,
        })
    })

    // Apply middleware
    mux.Handle("/api/protected", httpadapter.Middleware(guardian,
        httpadapter.WithSkipPaths("/health"),
    )(protectedHandler))

    // With scope requirement
    adminHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Write([]byte(`{"message":"admin access"}`))
    })
    mux.Handle("/api/admin", 
        httpadapter.Middleware(guardian)(
            httpadapter.RequireScopes("admin:read")(adminHandler),
        ),
    )

    http.ListenAndServe(":8080", mux)
}
```

### gRPC Integration

```go
package main

import (
    "context"
    "net"

    "google.golang.org/grpc"
    "github.com/dash-soft/goGuardian"
    grpcadapter "github.com/dash-soft/goGuardian/adapters/grpc"
)

func main() {
    cfg := goguardian.DefaultConfig()
    cfg.JWT.JWKSURL = "https://idp.example.com/.well-known/jwks.json"
    cfg.JWT.Issuer = "https://idp.example.com/"
    cfg.JWT.Audiences = []string{"your-api"}

    guardian, _ := goguardian.New(cfg)

    server := grpc.NewServer(
        grpc.UnaryInterceptor(grpcadapter.UnaryServerInterceptor(guardian,
            grpcadapter.WithSkipMethods("/grpc.health.v1.Health/Check"),
        )),
        grpc.StreamInterceptor(grpcadapter.StreamServerInterceptor(guardian)),
    )

    // Register your services
    // pb.RegisterYourServiceServer(server, &yourService{})

    lis, _ := net.Listen("tcp", ":50051")
    server.Serve(lis)
}

// Access identity in your service
func (s *yourService) YourMethod(ctx context.Context, req *YourRequest) (*YourResponse, error) {
    identity, ok := goguardian.FromContext(ctx)
    if !ok {
        return nil, errors.New("identity not found")
    }
    
    // Use identity.Subject, identity.Scopes, etc.
    return &YourResponse{}, nil
}
```

## Configuration

### Config Struct

```go
cfg := goguardian.Config{
    Mode: goguardian.ModeJWTOnly, // ModeJWTOnly, ModeOpaqueOnly, ModeJWTOrOpaque
    Kind: goguardian.KindUserOrClient,
    JWT: goguardian.JWTConfig{
        JWKSURL:        "https://idp.example.com/.well-known/jwks.json",
        Issuer:         "https://idp.example.com/",
        Audiences:      []string{"your-api"},
        AllowedAlgs:    []string{"RS256", "ES256"},
        ClockSkew:      time.Minute,
        RequiredClaims: []string{"sub", "exp"},
        JWKSRefreshTTL: 15 * time.Minute,
    },
    Opaque: goguardian.OpaqueConfig{
        IntrospectionURL: "https://idp.example.com/oauth/introspect",
        ClientID:         "your-client-id",
        ClientSecret:     "your-client-secret",
        AuthMethod:       "client_secret_basic",
        FallbackTTL:      5 * time.Minute,
    },
    Cache: goguardian.CacheConfig{
        Enabled: true,
        MaxSize: 10000,
        TTL:     5 * time.Minute,
    },
    Timeouts: goguardian.TimeoutConfig{
        JWKSFetch:     10 * time.Second,
        Introspection: 5 * time.Second,
    },
}
```

### YAML Configuration

```yaml
# config.yml
mode: jwt_only
kind: user_or_client

jwt:
  jwks_url: https://idp.example.com/.well-known/jwks.json
  issuer: https://idp.example.com/
  audiences:
    - your-api
  allowed_algs:
    - RS256
    - ES256
  clock_skew: 1m
  refresh_ttl: 15m

opaque:
  introspection_url: https://idp.example.com/oauth/introspect
  client_id: your-client-id
  client_secret: ${OAUTH_CLIENT_SECRET}
  auth_method: client_secret_basic
  fallback_ttl: 5m

cache:
  enabled: true
  max_size: 10000
  ttl: 5m

timeouts:
  jwks_fetch: 10s
  introspection: 5s
```

### Environment Variables

All configuration values can be overridden via environment variables:

```bash
GOGUARDIAN_MODE=jwt_only
GOGUARDIAN_JWT_JWKS_URL=https://idp.example.com/.well-known/jwks.json
GOGUARDIAN_JWT_ISSUER=https://idp.example.com/
GOGUARDIAN_JWT_AUDIENCES=api1,api2
GOGUARDIAN_OPAQUE_CLIENT_SECRET=secret
GOGUARDIAN_CACHE_ENABLED=true
```

## Metrics

goGuardian exposes Prometheus metrics:

```go
import (
    "github.com/dash-soft/goGuardian/pkg/metrics"
    "github.com/prometheus/client_golang/prometheus/promhttp"
)

// Create and register metrics
m := metrics.New(metrics.DefaultConfig())
m.MustRegister()

// Mount metrics endpoint
http.Handle("/metrics", promhttp.Handler())
```

Available metrics:
- `goguardian_auth_requests_total` - Total authentication requests
- `goguardian_auth_success_total` - Successful authentications
- `goguardian_auth_fail_total` - Failed authentications
- `goguardian_auth_validate_latency_seconds` - Validation latency histogram
- `goguardian_auth_cache_entries` - Current cache entries
- `goguardian_auth_cache_hits_total` - Cache hits
- `goguardian_auth_cache_misses_total` - Cache misses

## Logging

```go
import (
    "log/slog"
    "github.com/dash-soft/goGuardian"
    "github.com/dash-soft/goGuardian/pkg/log"
)

// Use slog adapter
cfg := goguardian.DefaultConfig()
cfg.Logger = log.NewSlog(slog.Default())

// Or use noop logger (default)
cfg.Logger = log.Noop()
```

## DevMode - Detailed Debug Logging

DevMode enables comprehensive logging for debugging authentication issues. It shows every validation step, making it easy to identify why a token is rejected.

### Enabling DevMode

```go
import (
    "log/slog"
    "os"
    "github.com/dash-soft/goGuardian"
    guardianlog "github.com/dash-soft/goGuardian/pkg/log"
)

func main() {
    // Create a slog logger
    slogger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
        Level: slog.LevelDebug,
    }))

    cfg := goguardian.DefaultConfig()
    cfg.Logger = guardianlog.NewSlog(slogger)
    cfg.DevMode = true  // Enable detailed logging

    cfg.JWT.JWKSURL = "https://idp.example.com/.well-known/jwks.json"
    cfg.JWT.Issuer = "https://idp.example.com/"
    cfg.JWT.Audiences = []string{"your-api"}

    guardian, _ := goguardian.New(cfg)
    // ...
}
```

### DevMode Output Example

```
[DevMode] Incoming request method=GET path=/api/profile authorization_header=eyJhbG...
[DevMode] Token extracted token_preview=eyJhbG... token_length=814 token_type=JWT (3 parts)
[DevMode][JWT] Starting JWT validation
[DevMode][JWT] Token payload (decoded) claims={sub: user123, iss: https://idp.com, aud: [api], exp: 1707220800}
[DevMode][JWT] Token algorithm alg=RS256 allowed_algs=[RS256, RS384, RS512]
[DevMode][JWT] ✓ Algorithm check passed
[DevMode][JWT] Token header kid=abc123 header={alg: RS256, kid: abc123}
[DevMode][JWT] Fetching public key for kid=abc123
[DevMode][JWT] ✓ Public key found for kid
[DevMode][JWT] ✓ Signature verification passed
[DevMode][JWT] Checking issuer token_issuer=https://idp.com expected_issuer=https://idp.example.com/
[DevMode][JWT] FAILED: Invalid issuer got=https://idp.com expected=https://idp.example.com/
[DevMode] Token validation FAILED error=invalid issuer
```

### What DevMode Logs

| Step | Success | Failure |
|------|---------|---------|
| Token extraction | Token preview, length, type (JWT/Opaque) | Extraction failed reason |
| Algorithm check | ✓ Algorithm check passed | Algorithm not allowed |
| Key lookup | ✓ Public key found | Key not found |
| Signature | ✓ Signature verification passed | Signature verification failed |
| Issuer | ✓ Issuer check passed | Invalid issuer (got vs expected) |
| Audience | ✓ Audience check passed | Invalid audience (got vs expected) |
| Expiration | ✓ Expiration check passed | Token expired (with timestamp) |
| Not-before | ✓ Not-before check passed | Token not yet valid |

---

## Claims Management System

The `pkg/claims` package provides a flexible system for loading and managing JWT claims. It supports:

- Loading standard JWT claims (RFC 7519)
- Custom claims structs with embedded `BaseClaims`
- Automatic token type detection (User vs Client tokens)
- Discriminator-based claims routing

### Basic Usage - Loading BaseClaims

```go
import "github.com/dash-soft/goGuardian/pkg/claims"

// Raw claims from a validated JWT
rawClaims := map[string]any{
    "sub": "user-123",
    "iss": "https://auth.example.com",
    "aud": []any{"api"},
    "exp": 1707220800,
    "email": "user@example.com",
    "custom_field": "value",
}

// Create a loader for BaseClaims
loader := claims.NewLoader[claims.BaseClaims]()

// Load the claims
result, err := loader.Load(rawClaims)
if err != nil {
    log.Fatal(err)
}

// Access standard claims
fmt.Println("Subject:", result.Claims.GetSubject())      // "user-123"
fmt.Println("Issuer:", result.Claims.GetIssuer())        // "https://auth.example.com"
fmt.Println("Audiences:", result.Claims.GetAudience())   // ["api"]

// Check expiration (with 1 minute clock skew)
if result.Claims.IsExpired(time.Minute) {
    fmt.Println("Token is expired!")
}

// Access extra claims (non-standard)
email, ok := result.Claims.GetExtraString("email")
fmt.Println("Email:", email)  // "user@example.com"
```

### Custom Claims Struct

Create your own claims struct by embedding `BaseClaims`:

```go
import "github.com/dash-soft/goGuardian/pkg/claims"

// CustomUserClaims adds application-specific fields
type CustomUserClaims struct {
    claims.BaseClaims  // Embed standard claims

    // OIDC claims
    Email string `json:"email,omitempty"`
    Name  string `json:"name,omitempty"`

    // Application-specific claims
    Department  string   `json:"department,omitempty"`
    Roles       []string `json:"roles,omitempty"`
    Permissions []string `json:"permissions,omitempty"`
}

// Add helper methods
func (c *CustomUserClaims) HasPermission(perm string) bool {
    for _, p := range c.Permissions {
        if p == perm {
            return true
        }
    }
    return false
}

func (c *CustomUserClaims) HasRole(role string) bool {
    for _, r := range c.Roles {
        if r == role {
            return true
        }
    }
    return false
}

// Usage
func handleRequest(rawClaims map[string]any) {
    loader := claims.NewLoader[CustomUserClaims]()
    result, err := loader.Load(rawClaims)
    if err != nil {
        log.Fatal(err)
    }

    user := result.Claims
    fmt.Println("Name:", user.Name)
    fmt.Println("Department:", user.Department)

    if user.HasPermission("admin:write") {
        // Allow admin actions
    }

    if user.HasRole("manager") {
        // Show manager dashboard
    }
}
```

### Token Type Detection with Discriminators

Use discriminators to automatically detect token types:

```go
import "github.com/dash-soft/goGuardian/pkg/claims"

// Create loader with discriminator
loader := claims.NewLoader[claims.BaseClaims]().
    WithDiscriminator("token_type", map[string]claims.TokenType{
        "user":   claims.TokenTypeUser,
        "client": claims.TokenTypeClient,
    }).
    WithDefaultType(claims.TokenTypeUnknown)

// Load claims
result, _ := loader.Load(rawClaims)

// Check token type
switch result.TokenType {
case claims.TokenTypeUser:
    fmt.Println("This is a user token")
case claims.TokenTypeClient:
    fmt.Println("This is a client/service token")
default:
    fmt.Println("Unknown token type")
}
```

### Registry for Multiple Claims Types

The Registry allows automatic type detection and routing to appropriate claims structs:

```go
import "github.com/dash-soft/goGuardian/pkg/claims"

// Use the pre-configured default registry
registry := claims.DefaultRegistry()

// Load claims - automatically detects User vs Client token
result, err := registry.Load(rawClaims)
if err != nil {
    log.Fatal(err)
}

fmt.Println("Detected type:", result.TypeName)      // "user" or "client"
fmt.Println("Token type:", result.TokenType)        // TokenTypeUser or TokenTypeClient

// Type-switch to access specific claims
switch c := result.Claims.(type) {
case *claims.UserClaims:
    fmt.Println("User:", c.GetDisplayName())
    fmt.Println("Email:", c.Email)
    fmt.Println("Has admin role:", c.HasRole("admin"))
case *claims.ClientClaims:
    fmt.Println("Client ID:", c.GetClientID())
    fmt.Println("Has scope:", c.HasScope("read:data"))
case *claims.BaseClaims:
    fmt.Println("Base claims, subject:", c.GetSubject())
}
```

### Custom Registry Configuration

```go
import "github.com/dash-soft/goGuardian/pkg/claims"

// Create custom registry
registry := claims.NewRegistry()

// Register custom claims type with discriminator
registry.Register(
    "service",                              // Name
    claims.TokenType("service"),            // Token type
    NewServiceClaimsFactory(),              // Factory function
    claims.HasClaimValue("type", "service"), // Discriminator
    100,                                    // Priority (higher = checked first)
)

// Register user claims
registry.Register(
    "user",
    claims.TokenTypeUser,
    claims.NewUserClaimsFactory(),
    claims.IsUserToken(),
    50,
)

// Register fallback (no discriminator)
registry.Register(
    "base",
    claims.TokenTypeUnknown,
    claims.NewBaseClaimsFactory(),
    nil,  // No discriminator = fallback
    0,
)
```

### Discriminator Helper Functions

The package provides helper functions for building discriminators:

```go
import "github.com/dash-soft/goGuardian/pkg/claims"

// Check if a claim exists
claims.HasClaim("email")

// Check if a claim has a specific value
claims.HasClaimValue("token_type", "user")

// Check if all specified claims exist
claims.HasAllClaims("email", "name", "sub")

// Check if any of the specified claims exist
claims.HasAnyClaim("email", "preferred_username")

// Combine discriminators with logic operators
claims.And(
    claims.HasClaim("email"),
    claims.Not(claims.HasClaim("client_id")),
)

claims.Or(
    claims.HasClaimValue("type", "user"),
    claims.HasClaim("email"),
)
```

### Pre-defined Claims Types

#### UserClaims

For tokens from authorization code flow, implicit flow, or user-based authentication:

```go
type UserClaims struct {
    BaseClaims                              // Standard JWT claims

    // OIDC Standard Claims
    Email         string `json:"email"`
    EmailVerified bool   `json:"email_verified"`
    Name          string `json:"name"`
    GivenName     string `json:"given_name"`
    FamilyName    string `json:"family_name"`
    PreferredName string `json:"preferred_username"`
    Picture       string `json:"picture"`
    Locale        string `json:"locale"`

    // Authorization
    Scope  string   `json:"scope"`
    Scopes []string // Parsed from scope

    // Session
    AuthTime  *Time  `json:"auth_time"`
    SessionID string `json:"sid"`

    // Provider-specific (Azure AD, Keycloak, etc.)
    TenantID string   `json:"tid"`
    Roles    []string `json:"roles"`
    Groups   []string `json:"groups"`
}

// Available methods:
user.GetDisplayName()   // Returns best available name
user.GetScopes()        // Returns scopes as []string
user.HasScope("read")   // Check for specific scope
user.HasRole("admin")   // Check for specific role
user.HasGroup("devs")   // Check for group membership
```

#### ClientClaims

For tokens from client credentials flow or service-to-service authentication:

```go
type ClientClaims struct {
    BaseClaims

    ClientID string `json:"client_id"`
    Azp      string `json:"azp"`
    Scope    string `json:"scope"`
    Scopes   []string
    Roles    []string `json:"roles"`
}

// Available methods:
client.GetClientID()    // Returns client_id or azp
client.GetScopes()      // Returns scopes as []string
client.HasScope("api")  // Check for specific scope
client.HasRole("svc")   // Check for specific role
```

### BaseClaims API Reference

```go
// Standard claim getters
GetSubject() string              // Returns the "sub" claim
GetIssuer() string               // Returns the "iss" claim
GetAudience() []string           // Returns the "aud" claim
GetExpiresAt() *time.Time        // Returns the "exp" claim
GetNotBefore() *time.Time        // Returns the "nbf" claim
GetIssuedAt() *time.Time         // Returns the "iat" claim
GetJWTID() string                // Returns the "jti" claim

// Validation helpers
IsExpired(clockSkew time.Duration) bool    // Check if token is expired
IsNotYetValid(clockSkew time.Duration) bool // Check if token is not yet valid

// Extra claims access
GetExtra(key string) (any, bool)                  // Get any extra claim
GetExtraString(key string) (string, bool)         // Get extra claim as string
GetExtraStringSlice(key string) ([]string, bool)  // Get extra claim as []string
```

### Complete Example

See `examples/claims/main.go` for a comprehensive example demonstrating:
- Loading BaseClaims with the generic Loader
- Creating and using custom claims structs
- Using the Registry for automatic type detection
- Building custom discriminators

---

## Security Notes

- **Never log tokens**: The library never logs raw tokens
- **Cache security**: Cached tokens are stored by SHA-256 hash, never plaintext
- **Constant-time comparisons**: Used where applicable for secret comparisons
- **No panics**: All errors are returned, not panicked
- **Context deadlines**: All I/O operations respect context deadlines

## License

MIT License - see [LICENSE](LICENSE) file
