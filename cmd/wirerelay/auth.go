package main

import (
	"context"
	"crypto/subtle"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// extractToken retrieves the authentication token from gRPC incoming metadata.
// Accepts either "authorization: Bearer <token>" or "x-wirerelay-token: <token>".
func extractToken(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}
	if vals := md.Get("authorization"); len(vals) > 0 {
		raw := strings.TrimSpace(vals[0])
		if len(raw) > 7 && strings.EqualFold(raw[:7], "Bearer ") {
			return strings.TrimSpace(raw[7:])
		}
	}
	if vals := md.Get("x-wirerelay-token"); len(vals) > 0 {
		return strings.TrimSpace(vals[0])
	}
	return ""
}

func authenticatePrincipal(ctx context.Context, adminToken string, store *TokenPolicyStore) (Principal, error) {
	if adminToken == "" {
		return Principal{IsAdmin: true, TokenID: "admin"}, nil
	}
	provided := extractToken(ctx)
	if provided == "" {
		return Principal{}, status.Error(codes.Unauthenticated, "missing authentication token")
	}
	if subtle.ConstantTimeCompare([]byte(provided), []byte(adminToken)) == 1 {
		return Principal{IsAdmin: true, TokenID: "admin"}, nil
	}
	if store != nil {
		if p, ok := store.LookupByRawToken(provided); ok {
			return p, nil
		}
	}
	return Principal{}, status.Error(codes.Unauthenticated, "invalid authentication token")
}

type principalServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *principalServerStream) Context() context.Context {
	return s.ctx
}

func unaryAuthInterceptor(adminToken string, store *TokenPolicyStore) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		p, err := authenticatePrincipal(ctx, adminToken, store)
		if err != nil {
			return nil, err
		}
		return handler(contextWithPrincipal(ctx, p), req)
	}
}

func streamAuthInterceptor(adminToken string, store *TokenPolicyStore) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		p, err := authenticatePrincipal(ss.Context(), adminToken, store)
		if err != nil {
			return err
		}
		return handler(srv, &principalServerStream{
			ServerStream: ss,
			ctx:          contextWithPrincipal(ss.Context(), p),
		})
	}
}
