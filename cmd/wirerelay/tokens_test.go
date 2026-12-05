package main

import (
	"context"
	"io"
	"net"
	"runtime"
	"sync"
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

func TestHeaderStallCannotExhaustGlobalOrAdmin(t *testing.T) {
	_, echoPort := startHoldEchoServer(t)

	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen grpc: %v", err)
	}
	defer grpcLn.Close()

	tokens := newTokenPolicyStore(4, 2)
	srv := newRelayServerWithPolicies(context.Background(), "wg0", 4, nil, newRelayStats(4), tokens, true)
	srv.headerTimeout = 200 * time.Millisecond

	gs := grpc.NewServer(
		grpc.UnaryInterceptor(unaryAuthInterceptor("adm", tokens)),
		grpc.StreamInterceptor(streamAuthInterceptor("adm", tokens)),
	)
	pb.RegisterWireRelayServiceServer(gs, srv)
	go func() { _ = gs.Serve(grpcLn) }()
	defer gs.Stop()

	if _, err := tokens.Upsert(&pb.TokenPolicy{
		TokenId:              "portal",
		TokenHash:            hashTokenHex("portal"),
		AllowedCidrs:         []string{"127.0.0.1/32"},
		AllowTunnel:          true,
		MaxConcurrentStreams: 1,
	}); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	conn, err := grpc.NewClient(grpcLn.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial grpc: %v", err)
	}
	defer conn.Close()
	client := pb.NewWireRelayServiceClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Portal opens 4 streams without ever sending a TunnelHeader.
	// Stream 1 takes portal's lone slot; streams 2..4 must be rejected immediately before taking global slots.
	stalled := make([]pb.WireRelayService_TunnelStreamClient, 4)
	for i := range stalled {
		st, err := client.TunnelStream(bearerCtx(ctx, "portal"))
		if err != nil {
			t.Fatalf("open portal stream %d: %v", i, err)
		}
		stalled[i] = st
	}

	// Admin must still connect and echo cleanly while portal's stalled stream is open.
	adminStream, err := client.TunnelStream(bearerCtx(ctx, "adm"))
	if err != nil {
		t.Fatalf("admin TunnelStream: %v", err)
	}
	if err := adminStream.Send(&pb.TunnelFrame{
		Frame: &pb.TunnelFrame_Header{
			Header: &pb.TunnelHeader{
				TargetHost: "127.0.0.1",
				TargetPort: uint32(echoPort),
				Protocol:   pb.TransportProtocol_TRANSPORT_PROTOCOL_TCP,
			},
		},
	}); err != nil {
		t.Fatalf("admin send header: %v", err)
	}
	ack, err := adminStream.Recv()
	if err != nil || !ack.GetAck().GetSuccess() {
		t.Fatalf("admin locked out by portal header stall: frame=%v err=%v", ack, err)
	}
	_ = adminStream.CloseSend()

	// Collect outcomes of the 4 headerless portal streams: 3 ResourceExhausted + 1 DeadlineExceeded.
	var exhausted, timedOut int
	for _, st := range stalled {
		_, err := st.Recv()
		switch status.Code(err) {
		case codes.ResourceExhausted:
			exhausted++
		case codes.DeadlineExceeded:
			timedOut++
		default:
			t.Fatalf("unexpected error for stalled portal stream: %v", err)
		}
	}
	if exhausted != 3 || timedOut != 1 {
		t.Fatalf("expected 3 ResourceExhausted and 1 DeadlineExceeded, got exhausted=%d timedOut=%d", exhausted, timedOut)
	}

	// After the header timeout frees the slot, a well-behaved portal stream must succeed.
	goodStream, err := client.TunnelStream(bearerCtx(ctx, "portal"))
	if err != nil {
		t.Fatalf("good portal stream: %v", err)
	}
	if err := goodStream.Send(&pb.TunnelFrame{
		Frame: &pb.TunnelFrame_Header{
			Header: &pb.TunnelHeader{
				TargetHost: "127.0.0.1",
				TargetPort: uint32(echoPort),
				Protocol:   pb.TransportProtocol_TRANSPORT_PROTOCOL_TCP,
			},
		},
	}); err != nil {
		t.Fatalf("good portal send header: %v", err)
	}
	if ack, err := goodStream.Recv(); err != nil || !ack.GetAck().GetSuccess() {
		t.Fatalf("expected portal stream to recover after header timeout, got frame=%v err=%v", ack, err)
	}
}

func TestTokenPolicyStoreConcurrentRaces(t *testing.T) {
	store := newTokenPolicyStore(8, 2)
	makePol := func(bps uint64) *pb.TokenPolicy {
		return &pb.TokenPolicy{
			TokenId:              "p",
			TokenHash:            hashTokenHex("raw"),
			AllowedCidrs:         []string{"10.0.0.0/8"},
			AllowTunnel:          true,
			MaxConcurrentStreams: 4,
			MaxBps:               bps,
		}
	}
	if _, err := store.Upsert(makePol(1 << 20)); err != nil {
		t.Fatalf("initial Upsert: %v", err)
	}
	lease, err := store.AcquireTunnel(Principal{TokenID: "p"}, "10.0.0.1", 22, func() {})
	if err != nil {
		t.Fatalf("AcquireTunnel: %v", err)
	}
	defer lease.Release()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_, _ = store.Upsert(makePol(uint64(1<<20 + i)))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_, _, _ = store.Sync([]*pb.TokenPolicy{makePol(uint64(2<<20 + i))})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			p, ok := store.LookupByRawToken("raw")
			if !ok || p.TokenID != "p" {
				t.Errorf("unexpected lookup result: ok=%v p=%+v", ok, p)
				return
			}
			if err := lease.WaitBandwidth(context.Background(), 1); err != nil {
				t.Errorf("WaitBandwidth: %v", err)
				return
			}
		}
	}()
	wg.Wait()
}

func TestTokenRotationTerminatesOpenStreams(t *testing.T) {
	_, echoPort := startHoldEchoServer(t)

	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen grpc: %v", err)
	}
	defer grpcLn.Close()

	tokens := newTokenPolicyStore(8, 2)
	srv := newRelayServerWithPolicies(context.Background(), "wg0", 8, nil, newRelayStats(8), tokens, true)
	gs := grpc.NewServer(
		grpc.UnaryInterceptor(unaryAuthInterceptor("admin", tokens)),
		grpc.StreamInterceptor(streamAuthInterceptor("admin", tokens)),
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

	adminCtx := bearerCtx(context.Background(), "admin")
	policyWith := func(raw string) *pb.TokenPolicy {
		return &pb.TokenPolicy{
			TokenId:              "portal-rot",
			TokenHash:            hashTokenHex(raw),
			AllowedCidrs:         []string{"127.0.0.1/32"},
			AllowPing:            true,
			AllowTunnel:          true,
			MaxConcurrentStreams: 2,
		}
	}

	if _, err := client.UpsertTokenPolicy(adminCtx, &pb.UpsertTokenPolicyRequest{Policy: policyWith("secret-v1")}); err != nil {
		t.Fatalf("initial Upsert: %v", err)
	}

	openEchoStream := func(rawToken string) pb.WireRelayService_TunnelStreamClient {
		t.Helper()
		ctx, cancel := context.WithTimeout(bearerCtx(context.Background(), rawToken), 5*time.Second)
		t.Cleanup(cancel)
		st, err := client.TunnelStream(ctx)
		if err != nil {
			t.Fatalf("TunnelStream: %v", err)
		}
		if err := st.Send(&pb.TunnelFrame{
			Frame: &pb.TunnelFrame_Header{
				Header: &pb.TunnelHeader{
					TargetHost: "127.0.0.1",
					TargetPort: uint32(echoPort),
					Protocol:   pb.TransportProtocol_TRANSPORT_PROTOCOL_TCP,
				},
			},
		}); err != nil {
			t.Fatalf("send header: %v", err)
		}
		if ack, err := st.Recv(); err != nil || !ack.GetAck().GetSuccess() {
			t.Fatalf("expected ack success, got frame=%v err=%v", ack, err)
		}
		return st
	}

	waitClosed := func(st pb.WireRelayService_TunnelStreamClient, label string) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				if _, err := st.Recv(); err != nil {
					return
				}
			}
		}()
		select {
		case <-done:
		case <-time.After(1 * time.Second):
			t.Fatalf("%s was not terminated promptly after token rotation", label)
		}
	}

	// 1. Rotate via UpsertTokenPolicy (same token_id & CIDRs, new token_hash) -> kills stream.
	s1 := openEchoStream("secret-v1")
	upResp, err := client.UpsertTokenPolicy(adminCtx, &pb.UpsertTokenPolicyRequest{Policy: policyWith("secret-v2")})
	if err != nil {
		t.Fatalf("rotate Upsert: %v", err)
	}
	if upResp.GetStreamsTerminated() != 1 {
		t.Fatalf("expected 1 terminated stream on Upsert rotation, got %d", upResp.GetStreamsTerminated())
	}
	waitClosed(s1, "stream v1")

	// Old token must no longer authenticate.
	if _, err := client.PingTarget(bearerCtx(context.Background(), "secret-v1"), &pb.PingRequest{TargetHost: "127.0.0.1", TargetPort: uint32(echoPort)}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for rotated-out token, got %v", err)
	}

	// 2. Rotate via SyncTokenPolicies -> kills stream opened with v2.
	s2 := openEchoStream("secret-v2")
	syncResp, err := client.SyncTokenPolicies(adminCtx, &pb.SyncTokenPoliciesRequest{
		Policies: []*pb.TokenPolicy{policyWith("secret-v3")},
	})
	if err != nil {
		t.Fatalf("rotate Sync: %v", err)
	}
	if syncResp.GetStreamsTerminated() != 1 {
		t.Fatalf("expected 1 terminated stream on Sync rotation, got %d", syncResp.GetStreamsTerminated())
	}
	waitClosed(s2, "stream v2")
}

func TestNormalizedLiteralTargetDial(t *testing.T) {
	_, echoPort := startHoldEchoServer(t)

	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen grpc: %v", err)
	}
	defer grpcLn.Close()

	tokens := newTokenPolicyStore(4, 1)
	srv := newRelayServerWithPolicies(context.Background(), "wg0", 4, nil, newRelayStats(4), tokens, true)
	gs := grpc.NewServer(
		grpc.UnaryInterceptor(unaryAuthInterceptor("admin", tokens)),
		grpc.StreamInterceptor(streamAuthInterceptor("admin", tokens)),
	)
	pb.RegisterWireRelayServiceServer(gs, srv)
	go func() { _ = gs.Serve(grpcLn) }()
	defer gs.Stop()

	if _, err := tokens.Upsert(&pb.TokenPolicy{
		TokenId:              "portal-norm",
		TokenHash:            hashTokenHex("norm-tok"),
		AllowedCidrs:         []string{"127.0.0.1/32"},
		AllowPing:            true,
		AllowTunnel:          true,
		MaxConcurrentStreams: 2,
	}); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	conn, err := grpc.NewClient(grpcLn.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial grpc: %v", err)
	}
	defer conn.Close()
	client := pb.NewWireRelayServiceClient(conn)

	pCtx := bearerCtx(context.Background(), "norm-tok")

	// Whitespace-padded and IPv4-mapped IPv6 forms must be normalized to "127.0.0.1" before dialing.
	for _, host := range []string{"  127.0.0.1  ", "::ffff:127.0.0.1"} {
		resp, err := client.PingTarget(pCtx, &pb.PingRequest{TargetHost: host, TargetPort: uint32(echoPort)})
		if err != nil || !resp.GetReachable() {
			t.Fatalf("PingTarget(%q) failed: resp=%v err=%v", host, resp, err)
		}

		ctx, cancel := context.WithTimeout(pCtx, 3*time.Second)
		st, err := client.TunnelStream(ctx)
		if err != nil {
			cancel()
			t.Fatalf("TunnelStream(%q): %v", host, err)
		}
		if err := st.Send(&pb.TunnelFrame{
			Frame: &pb.TunnelFrame_Header{
				Header: &pb.TunnelHeader{
					TargetHost: host,
					TargetPort: uint32(echoPort),
					Protocol:   pb.TransportProtocol_TRANSPORT_PROTOCOL_TCP,
				},
			},
		}); err != nil {
			cancel()
			t.Fatalf("send header(%q): %v", host, err)
		}
		ack, err := st.Recv()
		cancel()
		if err != nil || !ack.GetAck().GetSuccess() {
			t.Fatalf("TunnelStream(%q) expected ack success, got frame=%v err=%v", host, ack, err)
		}
	}
}

func TestActiveDialControlAlwaysPinsWithConfigManager(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SO_BINDTODEVICE is Linux-only")
	}

	// Test mode (cfgMgr == nil): unbound so loopback unit tests work.
	srvNil := newRelayServerWithPolicies(context.Background(), "wg0", 4, nil, nil, nil, false)
	if srvNil.activeDialControl() != nil {
		t.Fatalf("expected nil dial control when cfgMgr == nil")
	}

	// Daemon mode with unconfigured cfgMgr (boot-time / waiting for Configure): must STILL pin (fail closed).
	unconfiguredMgr := &configManager{defaultIface: "wg0", configured: false}
	srvUnconf := newRelayServerWithPolicies(context.Background(), "wg0", 4, unconfiguredMgr, nil, nil, true)
	if srvUnconf.activeDialControl() == nil {
		t.Fatalf("expected non-nil dial control even when cfgMgr.configured == false")
	}

	// Daemon mode with boot-configured or gRPC-configured cfgMgr: must pin.
	configuredMgr := &configManager{defaultIface: "wg0", activeIface: "wg0", configured: true}
	srvConf := newRelayServerWithPolicies(context.Background(), "wg0", 4, configuredMgr, nil, nil, true)
	if srvConf.activeDialControl() == nil {
		t.Fatalf("expected non-nil dial control when cfgMgr.configured == true")
	}
}

func TestTokenPolicyRPCsRequireAuthToken(t *testing.T) {
	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen grpc: %v", err)
	}
	defer grpcLn.Close()

	srv := newRelayServerWithPolicies(context.Background(), "wg0", 4, nil, nil, nil, false)
	gs := grpc.NewServer()
	pb.RegisterWireRelayServiceServer(gs, srv)
	go func() { _ = gs.Serve(grpcLn) }()
	defer gs.Stop()

	conn, err := grpc.NewClient(grpcLn.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial grpc: %v", err)
	}
	defer conn.Close()
	client := pb.NewWireRelayServiceClient(conn)

	if _, err := client.SyncTokenPolicies(context.Background(), &pb.SyncTokenPoliciesRequest{}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("SyncTokenPolicies without auth: want FailedPrecondition, got %v", err)
	}
	if _, err := client.UpsertTokenPolicy(context.Background(), &pb.UpsertTokenPolicyRequest{}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("UpsertTokenPolicy without auth: want FailedPrecondition, got %v", err)
	}
	if _, err := client.DeleteTokenPolicy(context.Background(), &pb.DeleteTokenPolicyRequest{TokenId: "x"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("DeleteTokenPolicy without auth: want FailedPrecondition, got %v", err)
	}
}
