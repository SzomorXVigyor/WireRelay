package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "SzomorXVigyor/WireRelay/proto/wirerelay/v1"
)

func bearerCtx(ctx context.Context, token string) context.Context {
	return metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+token))
}

func startHoldEchoServer(t *testing.T) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln, ln.Addr().(*net.TCPAddr).Port
}

func TestMultiTokenPoliciesAndLiveRevocation(t *testing.T) {
	_, allowedPort := startHoldEchoServer(t)
	_, blockedPort := startHoldEchoServer(t)

	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen grpc: %v", err)
	}
	defer grpcLn.Close()

	const (
		adminToken  = "admin-orchestrator-secret"
		siteToken   = "site-operator-data-secret"
		portalToken = "portal-customer-a-secret"
	)

	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())
	defer shutdownCancel()

	// Total 4 streams, reserve 2 for site-data/admin so non-reserved portals cap at 2.
	tokens := newTokenPolicyStore(4, 2)
	srv := newRelayServerWithPolicies(shutdownCtx, "wg0", 4, nil, newRelayStats(4), tokens, true)
	srv.transferFn = func(string) transferReport { return transferReport{} }

	gs := grpc.NewServer(
		grpc.UnaryInterceptor(unaryAuthInterceptor(adminToken, tokens)),
		grpc.StreamInterceptor(streamAuthInterceptor(adminToken, tokens)),
	)
	pb.RegisterWireRelayServiceServer(gs, srv)
	go func() { _ = gs.Serve(grpcLn) }()
	defer gs.Stop()

	conn, err := grpc.NewClient(grpcLn.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial grpc: %v", err)
	}
	defer conn.Close()
	client := pb.NewWireRelayServiceClient(conn)

	adminCtx := bearerCtx(context.Background(), adminToken)
	siteCtx := bearerCtx(context.Background(), siteToken)
	portalCtx := bearerCtx(context.Background(), portalToken)

	// Before sync, portal token must be rejected as Unauthenticated (fail-closed on boot).
	if _, err := client.PingTarget(portalCtx, &pb.PingRequest{TargetHost: "127.0.0.1", TargetPort: uint32(allowedPort)}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated before sync, got %v", err)
	}

	// Admin syncs both site-data and portal policies.
	syncResp, err := client.SyncTokenPolicies(adminCtx, &pb.SyncTokenPoliciesRequest{
		Policies: []*pb.TokenPolicy{
			{
				TokenId:              "site-data",
				TokenHash:            hashTokenHex(siteToken),
				AllowedCidrs:         []string{"127.0.0.0/8"},
				DeniedPorts:          []uint32{uint32(blockedPort)},
				MaxConcurrentStreams: 4,
				AllowPing:            true,
				AllowTunnel:          true,
				IsReservedPool:       true,
			},
			{
				TokenId:              "portal-a",
				TokenHash:            hashTokenHex(portalToken),
				AllowedCidrs:         []string{"127.0.0.1/32"},
				DeniedPorts:          []uint32{uint32(blockedPort)},
				MaxConcurrentStreams: 1,
				AllowPing:            true,
				AllowTunnel:          true,
				IsReservedPool:       false,
			},
		},
	})
	if err != nil {
		t.Fatalf("SyncTokenPolicies failed: %v", err)
	}
	if syncResp.GetActivePolicies() != 2 {
		t.Fatalf("expected 2 active policies, got %d", syncResp.GetActivePolicies())
	}

	// Portal token must NOT be able to call admin RPCs.
	for name, call := range map[string]func() error{
		"GetHealth":         func() error { _, err := client.GetHealth(portalCtx, &pb.HealthRequest{}); return err },
		"GetStats":          func() error { _, err := client.GetStats(portalCtx, &pb.StatsRequest{}); return err },
		"Configure":         func() error { _, err := client.Configure(portalCtx, &pb.ConfigureRequest{}); return err },
		"SyncTokenPolicies": func() error { _, err := client.SyncTokenPolicies(portalCtx, &pb.SyncTokenPoliciesRequest{}); return err },
		"UpsertTokenPolicy": func() error { _, err := client.UpsertTokenPolicy(portalCtx, &pb.UpsertTokenPolicyRequest{}); return err },
		"DeleteTokenPolicy": func() error { _, err := client.DeleteTokenPolicy(portalCtx, &pb.DeleteTokenPolicyRequest{TokenId: "site-data"}); return err },
	} {
		if err := call(); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("portal calling %s: want PermissionDenied, got %v", name, err)
		}
	}

	// Portal ping restrictions: allowed IP passes, outside CIDR/hostname/denied port fail.
	pingOK, err := client.PingTarget(portalCtx, &pb.PingRequest{TargetHost: "127.0.0.1", TargetPort: uint32(allowedPort)})
	if err != nil || !pingOK.GetReachable() {
		t.Fatalf("expected allowed ping to succeed, got resp=%v err=%v", pingOK, err)
	}
	if _, err := client.PingTarget(portalCtx, &pb.PingRequest{TargetHost: "127.0.0.2", TargetPort: uint32(allowedPort)}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for IP outside CIDR, got %v", err)
	}
	if _, err := client.PingTarget(portalCtx, &pb.PingRequest{TargetHost: "localhost", TargetPort: uint32(allowedPort)}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for hostname, got %v", err)
	}
	if _, err := client.PingTarget(portalCtx, &pb.PingRequest{TargetHost: "127.0.0.1", TargetPort: uint32(blockedPort)}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for denied port, got %v", err)
	}

	// Open an active TunnelStream with portal token to allowed target.
	pStreamCtx, pStreamCancel := context.WithTimeout(portalCtx, 5*time.Second)
	defer pStreamCancel()
	pStream, err := client.TunnelStream(pStreamCtx)
	if err != nil {
		t.Fatalf("portal TunnelStream: %v", err)
	}
	if err := pStream.Send(&pb.TunnelFrame{
		Frame: &pb.TunnelFrame_Header{
			Header: &pb.TunnelHeader{
				TargetHost: "127.0.0.1",
				TargetPort: uint32(allowedPort),
				Protocol:   pb.TransportProtocol_TRANSPORT_PROTOCOL_TCP,
			},
		},
	}); err != nil {
		t.Fatalf("send header: %v", err)
	}
	if ack, err := pStream.Recv(); err != nil || !ack.GetAck().GetSuccess() {
		t.Fatalf("expected portal ack success, got frame=%v err=%v", ack, err)
	}
	if err := pStream.Send(&pb.TunnelFrame{Frame: &pb.TunnelFrame_Payload{Payload: []byte("hello")}}); err != nil {
		t.Fatalf("send payload: %v", err)
	}
	if echo, err := pStream.Recv(); err != nil || string(echo.GetPayload()) != "hello" {
		t.Fatalf("expected echo 'hello', got frame=%v err=%v", echo, err)
	}

	// Second concurrent portal stream must fail per-token max_concurrent_streams=1.
	pStream2Ctx, pStream2Cancel := context.WithTimeout(portalCtx, 2*time.Second)
	defer pStream2Cancel()
	pStream2, err := client.TunnelStream(pStream2Ctx)
	if err != nil {
		t.Fatalf("open stream 2: %v", err)
	}
	_ = pStream2.Send(&pb.TunnelFrame{
		Frame: &pb.TunnelFrame_Header{
			Header: &pb.TunnelHeader{
				TargetHost: "127.0.0.1",
				TargetPort: uint32(allowedPort),
				Protocol:   pb.TransportProtocol_TRANSPORT_PROTOCOL_TCP,
			},
		},
	})
	if _, err := pStream2.Recv(); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted on 2nd portal stream, got %v", err)
	}

	// Site-data token can still open a stream using reserved headroom.
	sStreamCtx, sStreamCancel := context.WithTimeout(siteCtx, 5*time.Second)
	defer sStreamCancel()
	sStream, err := client.TunnelStream(sStreamCtx)
	if err != nil {
		t.Fatalf("site TunnelStream: %v", err)
	}
	_ = sStream.Send(&pb.TunnelFrame{
		Frame: &pb.TunnelFrame_Header{
			Header: &pb.TunnelHeader{
				TargetHost: "127.0.0.1",
				TargetPort: uint32(allowedPort),
				Protocol:   pb.TransportProtocol_TRANSPORT_PROTOCOL_TCP,
			},
		},
	})
	if ack, err := sStream.Recv(); err != nil || !ack.GetAck().GetSuccess() {
		t.Fatalf("expected site ack success, got frame=%v err=%v", ack, err)
	}

	// Verify per-token stats before revoking.
	statsResp, err := client.GetStats(adminCtx, &pb.StatsRequest{})
	if err != nil {
		t.Fatalf("GetStats: %v", err)
	}
	var foundPortal bool
	for _, ts := range statsResp.GetTokenStats() {
		if ts.GetTokenId() == "portal-a" {
			foundPortal = true
			if ts.GetTxBytes() < 5 || ts.GetRxBytes() < 5 {
				t.Fatalf("expected portal rx/tx >= 5, got rx=%d tx=%d", ts.GetRxBytes(), ts.GetTxBytes())
			}
			if ts.GetDeniedDialsTotal() != 3 {
				t.Fatalf("expected 3 denied dials for portal-a, got %d", ts.GetDeniedDialsTotal())
			}
		}
	}
	if !foundPortal {
		t.Fatalf("expected portal-a in token_stats: %+v", statsResp.GetTokenStats())
	}

	// Live UpsertTokenPolicy removing 127.0.0.1/32 must immediately kill portal-a's stream,
	// while site-data's stream stays completely alive!
	upResp, err := client.UpsertTokenPolicy(adminCtx, &pb.UpsertTokenPolicyRequest{
		Policy: &pb.TokenPolicy{
			TokenId:              "portal-a",
			TokenHash:            hashTokenHex(portalToken),
			AllowedCidrs:         []string{"10.250.0.1/32"},
			MaxConcurrentStreams: 1,
			AllowPing:            true,
			AllowTunnel:          true,
		},
	})
	if err != nil {
		t.Fatalf("UpsertTokenPolicy: %v", err)
	}
	if upResp.GetStreamsTerminated() != 1 {
		t.Fatalf("expected 1 terminated portal stream, got %d", upResp.GetStreamsTerminated())
	}

	// Portal stream should finish immediately without waiting for timeout.
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		for {
			if _, err := pStream.Recv(); err != nil {
				return
			}
		}
	}()
	select {
	case <-doneCh:
	case <-time.After(1 * time.Second):
		t.Fatalf("portal stream was not terminated promptly after UpsertTokenPolicy")
	}

	// Site-data stream must still echo cleanly!
	if err := sStream.Send(&pb.TunnelFrame{Frame: &pb.TunnelFrame_Payload{Payload: []byte("alive")}}); err != nil {
		t.Fatalf("site send after portal revoke: %v", err)
	}
	if echo, err := sStream.Recv(); err != nil || string(echo.GetPayload()) != "alive" {
		t.Fatalf("expected site stream to stay alive, got frame=%v err=%v", echo, err)
	}

	// DeleteTokenPolicy revokes portal-a completely.
	if _, err := client.DeleteTokenPolicy(adminCtx, &pb.DeleteTokenPolicyRequest{TokenId: "portal-a"}); err != nil {
		t.Fatalf("DeleteTokenPolicy: %v", err)
	}
	if _, err := client.PingTarget(portalCtx, &pb.PingRequest{TargetHost: "10.250.0.1", TargetPort: uint32(allowedPort)}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated after DeleteTokenPolicy, got %v", err)
	}

	sStreamCancel()
}
