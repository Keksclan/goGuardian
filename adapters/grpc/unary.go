package grpc

import (
	"context"
	"fmt"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	goguardian "github.com/keksclan/goGuardian"
	"github.com/keksclan/goGuardian/internal/token"
	"github.com/keksclan/goGuardian/pkg/log"
)

// UnaryServerInterceptor creates a unary gRPC interceptor for authentication.
func UnaryServerInterceptor(guardian *goguardian.Guardian, opts ...Option) grpc.UnaryServerInterceptor {
	cfg := defaultConfig()
	for _, opt := range opts {
		opt(&cfg)
	}

	return func(
		ctx context.Context,
		req any,
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (any, error) {
		logger := guardian.Logger()
		devMode := guardian.Config().DevMode

		// DevMode: Log incoming request
		if devMode {
			logger.Debug("[DevMode][gRPC] Incoming unary request",
				log.String("method", info.FullMethod),
				log.String("authorization", maskGRPCAuth(ctx)),
			)
		}

		// Check skip methods
		if cfg.methodSkipped(info.FullMethod) {
			if devMode {
				logger.Debug("[DevMode][gRPC] Method skipped", log.String("method", info.FullMethod))
			}
			return handler(ctx, req)
		}

		// Extract token from metadata
		tokenStr, ok := token.ExtractFromGRPC(ctx)
		if !ok {
			if devMode {
				logger.Debug("[DevMode][gRPC] Token extraction failed",
					log.String("error", "no token found in metadata"),
					log.String("method", info.FullMethod),
				)
			}
			return nil, cfg.errorHandler(ctx, goguardian.ErrNoToken)
		}

		if devMode {
			logger.Debug("[DevMode][gRPC] Token extracted",
				log.String("token_preview", maskToken(tokenStr)),
				log.Int("token_length", len(tokenStr)),
				log.String("token_type", detectTokenType(tokenStr)),
			)
		}

		// Validate token
		identity, err := guardian.Validate(ctx, tokenStr)
		if err != nil {
			if devMode {
				logger.Debug("[DevMode][gRPC] Token validation FAILED",
					log.String("error", err.Error()),
					log.String("method", info.FullMethod),
				)
			}
			return nil, cfg.errorHandler(ctx, err)
		}

		if devMode {
			logger.Debug("[DevMode][gRPC] Token validation SUCCESS",
				log.String("subject", identity.Subject),
				log.String("issuer", identity.Issuer),
				log.Any("audience", identity.Audience),
				log.Any("scopes", identity.Scopes),
				log.Int64("expires_at", identity.ExpiresAt),
			)
		}

		// Add identity to context
		ctx = goguardian.ContextWithIdentity(ctx, identity)

		// Call success hook if set
		if cfg.successHook != nil {
			cfg.successHook(ctx)
		}

		return handler(ctx, req)
	}
}

// maskToken returns a masked version of the token for logging
func maskToken(token string) string {
	if token == "" {
		return "(empty)"
	}
	if strings.HasPrefix(token, "Bearer ") {
		token = token[7:]
	}
	if len(token) <= 20 {
		return token + "..."
	}
	return token[:20] + "..."
}

// detectTokenType tries to detect if it's a JWT or opaque token
func detectTokenType(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) == 3 {
		return fmt.Sprintf("JWT (3 parts, header=%d chars, payload=%d chars, signature=%d chars)",
			len(parts[0]), len(parts[1]), len(parts[2]))
	}
	return fmt.Sprintf("Opaque (%d parts)", len(parts))
}

// maskGRPCAuth extracts and masks the authorization from gRPC metadata
func maskGRPCAuth(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "(no metadata)"
	}
	auth := md.Get("authorization")
	if len(auth) == 0 {
		return "(empty)"
	}
	return maskToken(auth[0])
}
