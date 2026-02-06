// Example: gRPC with JWT or opaque token (auto-detect)
package main

import (
	"context"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keksclan/goGuardian"
	grpcadapter "github.com/keksclan/goGuardian/adapters/grpc"
	"github.com/keksclan/goGuardian/internal/jwt"
	guardianlog "github.com/keksclan/goGuardian/pkg/log"
)

// ExampleService is a sample gRPC service.
type ExampleService struct {
	UnimplementedExampleServiceServer
}

// GetProfile is a unary RPC that returns the authenticated user's profile.
func (s *ExampleService) GetProfile(ctx context.Context, req *GetProfileRequest) (*GetProfileResponse, error) {
	identity, ok := goguardian.FromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no identity found")
	}

	return &GetProfileResponse{
		Subject:   identity.Subject,
		Issuer:    identity.Issuer,
		Audience:  identity.Audience,
		Scopes:    identity.Scopes,
		TokenKind: string(identity.TokenKind),
		ExpiresAt: identity.ExpiresAt,
	}, nil
}

// GetData is a unary RPC that checks for a specific scope.
func (s *ExampleService) GetData(ctx context.Context, req *GetDataRequest) (*GetDataResponse, error) {
	identity, ok := goguardian.FromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no identity found")
	}

	// Check for required scope
	if !identity.HasScope("read:data") {
		return nil, status.Error(codes.PermissionDenied, "insufficient scope")
	}

	return &GetDataResponse{
		Data: "This endpoint accepts both JWT and opaque tokens",
	}, nil
}

// StreamData is a server-streaming RPC.
func (s *ExampleService) StreamData(req *StreamRequest, stream ExampleService_StreamDataServer) error {
	identity, ok := goguardian.FromContext(stream.Context())
	if !ok {
		return status.Error(codes.Unauthenticated, "no identity found")
	}

	for i := 0; i < 5; i++ {
		if err := stream.Send(&StreamResponse{
			Message: "Hello " + identity.Subject,
			Index:   int32(i),
		}); err != nil {
			return err
		}
	}

	return nil
}

func main() {
	// Create a slog logger for goGuardian
	slogger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelDebug,
	}))

	// Configure goGuardian for JWT-or-opaque mode (auto-detect)
	// JWT tokens are detected by having exactly 3 dot-separated segments
	cfg := goguardian.DefaultConfig()
	cfg.Mode = goguardian.ModeJWTOrOpaque
	cfg.Logger = guardianlog.NewSlog(slogger)

	// Enable DevMode for detailed request/response logging
	cfg.DevMode = true

	// JWT configuration
	cfg.JWT.JWKSURL = "https://idp.example.com/.well-known/jwks.json"
	cfg.JWT.Issuer = "https://idp.example.com/"
	cfg.JWT.Audiences = []string{"your-api"}
	cfg.JWT.AllowedAlgs = []string{"RS256", "RS384", "RS512"}
	cfg.JWT.ClockSkew = time.Minute

	// Opaque token introspection configuration
	cfg.Opaque.IntrospectionURL = "https://idp.example.com/oauth2/introspect"
	cfg.Opaque.ClientID = "your-client-id"
	cfg.Opaque.ClientSecret = "your-client-secret"
	cfg.Opaque.AuthMethod = "client_secret_basic"

	// Cache settings (applies to both JWT keys and opaque tokens)
	cfg.Cache.Enabled = true
	cfg.Cache.MaxSize = 10000
	cfg.Cache.TTL = 5 * time.Minute

	// Timeouts
	cfg.Timeouts.JWKSFetch = 10 * time.Second
	cfg.Timeouts.Introspection = 5 * time.Second

	// Create guardian instance
	guardian, err := goguardian.New(cfg)
	if err != nil {
		log.Fatalf("failed to create guardian: %v", err)
	}

	// Test JWKS fetch and log result
	httpClient := &http.Client{Timeout: 10 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	jwks, jwksErr := jwt.FetchJWKS(ctx, httpClient, cfg.JWT.JWKSURL)
	if jwksErr != nil {
		slogger.Error("JWKS fetch failed", "url", cfg.JWT.JWKSURL, "error", jwksErr)
	} else {
		slogger.Info("JWKS fetch successful", "url", cfg.JWT.JWKSURL, "keys_count", len(jwks.Keys))
	}

	// Create gRPC server with interceptors
	server := grpc.NewServer(
		grpc.UnaryInterceptor(grpcadapter.UnaryServerInterceptor(guardian)),
		grpc.StreamInterceptor(grpcadapter.StreamServerInterceptor(guardian)),
	)

	// Register your service
	RegisterExampleServiceServer(server, &ExampleService{})

	// Start listening
	lis, err := net.Listen("tcp", ":50051")
	if err != nil {
		log.Fatalf("failed to listen: %v", err)
	}

	log.Println("Starting gRPC server (jwt-or-opaque) on :50051")
	if err := server.Serve(lis); err != nil {
		log.Fatalf("failed to serve: %v", err)
	}
}

// Placeholder types - in a real application, these would be generated from .proto files
type GetProfileRequest struct{}
type GetProfileResponse struct {
	Subject   string
	Issuer    string
	Audience  []string
	Scopes    []string
	TokenKind string
	ExpiresAt int64
}
type GetDataRequest struct{}
type GetDataResponse struct {
	Data string
}
type StreamRequest struct{}
type StreamResponse struct {
	Message string
	Index   int32
}
type ExampleService_StreamDataServer interface {
	Send(*StreamResponse) error
	Context() context.Context
	grpc.ServerStream
}
type UnimplementedExampleServiceServer struct{}

func RegisterExampleServiceServer(s *grpc.Server, srv *ExampleService) {}
