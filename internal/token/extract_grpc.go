package token

import (
	"context"

	"google.golang.org/grpc/metadata"
)

// ExtractFromGRPC extracts a Bearer token from gRPC metadata.
func ExtractFromGRPC(ctx context.Context) (string, bool) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", false
	}

	values := md.Get("authorization")
	if len(values) == 0 {
		return "", false
	}

	return extractBearer(values[0])
}
