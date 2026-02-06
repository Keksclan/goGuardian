# goGuardian Examples

This directory contains example applications demonstrating how to use goGuardian with different frameworks and token modes.

## Directory Structure

```
examples/
├── fiber/
│   ├── jwt_only/           # Fiber with JWT-only authentication
│   ├── opaque_only/        # Fiber with opaque token introspection
│   └── jwt_or_opaque/      # Fiber with auto-detect mode
└── grpc/
    ├── jwt_only/           # gRPC with JWT-only authentication
    ├── opaque_only/        # gRPC with opaque token introspection
    └── jwt_or_opaque/      # gRPC with auto-detect mode
```

## Token Modes

### JWT Only (`jwt_only`)

Uses JWKS-based JWT validation. Tokens are validated locally using cached public keys fetched from your identity provider's JWKS endpoint.

**Configuration required:**
- `JWT.JWKSURL` - JWKS endpoint URL
- `JWT.Issuer` - Expected token issuer
- `JWT.Audiences` - Allowed audiences

### Opaque Only (`opaque_only`)

Uses RFC 7662 token introspection. Tokens are validated by calling your identity provider's introspection endpoint.

**Configuration required:**
- `Opaque.IntrospectionURL` - Introspection endpoint URL
- `Opaque.ClientID` - Client ID for introspection auth
- `Opaque.ClientSecret` - Client secret for introspection auth

### JWT or Opaque (`jwt_or_opaque`)

Auto-detects token type based on format:
- JWT tokens: Exactly 3 dot-separated segments
- Opaque tokens: Everything else

**Configuration required:**
- All JWT configuration
- All Opaque configuration

## Running the Examples

### Prerequisites

1. Update the configuration in each example with your identity provider's details
2. Run `go mod tidy` in the project root to ensure dependencies are available

### Fiber Examples

```bash
# JWT only
cd examples/fiber/jwt_only
go run main.go

# Opaque only
cd examples/fiber/opaque_only
go run main.go

# JWT or opaque
cd examples/fiber/jwt_or_opaque
go run main.go
```

### gRPC Examples

```bash
# JWT only
cd examples/grpc/jwt_only
go run main.go

# Opaque only
cd examples/grpc/opaque_only
go run main.go

# JWT or opaque
cd examples/grpc/jwt_or_opaque
go run main.go
```

## Testing the Examples

### Fiber (HTTP)

```bash
# Health check (no auth required)
curl http://localhost:3000/health

# Protected endpoint (requires valid token)
curl -H "Authorization: Bearer <your-token>" http://localhost:3000/api/profile
```

### gRPC

Use a gRPC client (like `grpcurl`) with the `authorization: Bearer <token>` metadata header.

```bash
# Example with grpcurl
grpcurl -plaintext \
  -H "authorization: Bearer <your-token>" \
  localhost:50051 ExampleService/GetProfile
```

## Customization

### Custom Error Handling (Fiber)

```go
api := app.Group("/api", fiberadapter.Middleware(guardian,
    fiberadapter.WithErrorHandler(func(c *fiber.Ctx, err error) error {
        return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
            "error": err.Error(),
        })
    }),
))
```

### Skip Authentication for Specific Paths (Fiber)

```go
api := app.Group("/api", fiberadapter.Middleware(guardian,
    fiberadapter.WithSkipPaths("/api/public", "/api/health"),
))
```

### Custom gRPC Error Codes

```go
grpcadapter.UnaryServerInterceptor(guardian,
    grpcadapter.WithErrorCode(codes.PermissionDenied),
)
```
