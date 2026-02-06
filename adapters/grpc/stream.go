package grpc

import (
	"context"

	"google.golang.org/grpc"

	goguardian "github.com/keksclan/goGuardian"
	"github.com/keksclan/goGuardian/internal/token"
	"github.com/keksclan/goGuardian/pkg/log"
)

// StreamServerInterceptor creates a streaming gRPC interceptor for authentication.
func StreamServerInterceptor(guardian *goguardian.Guardian, opts ...Option) grpc.StreamServerInterceptor {
	cfg := defaultConfig()
	for _, opt := range opts {
		opt(&cfg)
	}

	return func(
		srv any,
		ss grpc.ServerStream,
		info *grpc.StreamServerInfo,
		handler grpc.StreamHandler,
	) error {
		logger := guardian.Logger()
		devMode := guardian.Config().DevMode

		ctx := ss.Context()

		// DevMode: Log incoming request
		if devMode {
			logger.Debug("[DevMode][gRPC] Incoming stream request",
				log.String("method", info.FullMethod),
				log.String("authorization", maskGRPCAuth(ctx)),
			)
		}

		// Check skip methods
		if cfg.methodSkipped(info.FullMethod) {
			if devMode {
				logger.Debug("[DevMode][gRPC] Method skipped", log.String("method", info.FullMethod))
			}
			return handler(srv, ss)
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
			return cfg.errorHandler(ctx, goguardian.ErrNoToken)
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
			return cfg.errorHandler(ctx, err)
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

		// Wrap the stream with the new context
		wrapped := &wrappedServerStream{
			ServerStream: ss,
			ctx:          ctx,
		}

		return handler(srv, wrapped)
	}
}

// wrappedServerStream wraps a grpc.ServerStream to override the Context.
type wrappedServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

// Context returns the wrapped context.
func (w *wrappedServerStream) Context() context.Context {
	return w.ctx
}
