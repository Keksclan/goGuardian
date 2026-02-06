// Example: gRPC with opaque token introspection only
package main

import (
	"context"
	"log"
	"log/slog"
	"net"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keksclan/goGuardian"
	grpcadapter "github.com/keksclan/goGuardian/adapters/grpc"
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
		Scopes:    identity.Scopes,
		ExpiresAt: identity.ExpiresAt,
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

	// Configure goGuardian for opaque-only mode
	cfg := goguardian.DefaultConfig()
	cfg.Mode = goguardian.ModeOpaqueOnly
	cfg.Logger = guardianlog.NewSlog(slogger)

	// Enable DevMode for detailed request/response logging
	cfg.DevMode = true
	cfg.Opaque.IntrospectionURL = "https://idp.example.com/oauth2/introspect"
	cfg.Opaque.ClientID = "your-client-id"
	cfg.Opaque.ClientSecret = "your-client-secret"
	cfg.Opaque.AuthMethod = "client_secret_basic" // or "client_secret_post"

	// Cache settings for opaque tokens
	cfg.Cache.Enabled = true
	cfg.Cache.MaxSize = 10000
	cfg.Cache.TTL = 5 * time.Minute

	// Timeout for introspection requests
	cfg.Timeouts.Introspection = 5 * time.Second

	// Create guardian instance
	guardian, err := goguardian.New(cfg)
	if err != nil {
		log.Fatalf("failed to create guardian: %v", err)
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

	log.Println("Starting gRPC server (opaque-only) on :50051")
	if err := server.Serve(lis); err != nil {
		log.Fatalf("failed to serve: %v", err)
	}
}

// Placeholder types - in a real application, these would be generated from .proto files
type GetProfileRequest struct{}
type GetProfileResponse struct {
	Subject   string
	Issuer    string
	Scopes    []string
	ExpiresAt int64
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
