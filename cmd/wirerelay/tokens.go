package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "SzomorXVigyor/WireRelay/proto/wirerelay/v1"
)

const (
	defaultPortalMaxStreams = 16
)

type principalCtxKey struct{}

// Principal identifies the authenticated caller of a gRPC request.
type Principal struct {
	IsAdmin   bool
	TokenID   string
	TokenHash string
}

func contextWithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

func principalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(Principal)
	return p, ok
}

func hashTokenHex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

type parsedTokenPolicy struct {
	tokenID              string
	tokenHash            string
	allowedPrefixes      []netip.Prefix
	deniedPorts          map[uint16]struct{}
	maxConcurrentStreams uint32
	maxBps               uint64
	allowPing            bool
	allowTunnel          bool
	isReservedPool       bool
}

func parseTokenPolicy(in *pb.TokenPolicy) (*parsedTokenPolicy, error) {
	if in == nil {
		return nil, status.Error(codes.InvalidArgument, "token policy is required")
	}
	tokenID := strings.TrimSpace(in.GetTokenId())
	if tokenID == "" {
		return nil, status.Error(codes.InvalidArgument, "token_id is required")
	}
	if tokenID == "admin" {
		return nil, status.Error(codes.InvalidArgument, "token_id 'admin' is reserved")
	}
	tokenHash := strings.ToLower(strings.TrimSpace(in.GetTokenHash()))
	if len(tokenHash) != 64 {
		return nil, status.Errorf(codes.InvalidArgument, "token_hash for %q must be 64-char hex sha256", tokenID)
	}
	if _, err := hex.DecodeString(tokenHash); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "token_hash for %q is not valid hex", tokenID)
	}

	prefixes := make([]netip.Prefix, 0, len(in.GetAllowedCidrs()))
	for _, raw := range in.GetAllowedCidrs() {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		var pfx netip.Prefix
		var err error
		if strings.Contains(trimmed, "/") {
			pfx, err = netip.ParsePrefix(trimmed)
		} else {
			var addr netip.Addr
			addr, err = netip.ParseAddr(trimmed)
			if err == nil {
				pfx = netip.PrefixFrom(addr, addr.BitLen())
			}
		}
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid allowed_cidr %q for token %q", raw, tokenID)
		}
		prefixes = append(prefixes, pfx.Masked())
	}

	denied := make(map[uint16]struct{}, len(in.GetDeniedPorts()))
	for _, p := range in.GetDeniedPorts() {
		if p == 0 || p > 65535 {
			return nil, status.Errorf(codes.InvalidArgument, "invalid denied_port %d for token %q", p, tokenID)
		}
		denied[uint16(p)] = struct{}{}
	}

	maxStreams := in.GetMaxConcurrentStreams()
	if maxStreams == 0 {
		maxStreams = defaultPortalMaxStreams
	}

	return &parsedTokenPolicy{
		tokenID:              tokenID,
		tokenHash:            tokenHash,
		allowedPrefixes:      prefixes,
		deniedPorts:          denied,
		maxConcurrentStreams: maxStreams,
		maxBps:               in.GetMaxBps(),
		allowPing:            in.GetAllowPing(),
		allowTunnel:          in.GetAllowTunnel(),
		isReservedPool:       in.GetIsReservedPool(),
	}, nil
}

func (p *parsedTokenPolicy) allowsTarget(addr netip.Addr, port uint16) bool {
	if len(p.allowedPrefixes) == 0 {
		return false
	}
	if _, blocked := p.deniedPorts[port]; blocked {
		return false
	}
	for _, pfx := range p.allowedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// tokenBucket implements a context-aware shared byte-rate limiter for a single token_id.
type tokenBucket struct {
	mu     sync.Mutex
	rate   float64 // bytes per second
	burst  float64
	tokens float64
	last   time.Time
}

func newTokenBucket(maxBps uint64) *tokenBucket {
	if maxBps == 0 {
		return nil
	}
	r := float64(maxBps)
	// Allow a small burst (min 64 KiB or 0.5s of rate) so RFB/TCP frames are not micro-stalled.
	burst := r * 0.5
	if burst < 65536 {
		burst = 65536
	}
	return &tokenBucket{
		rate:   r,
		burst:  burst,
		tokens: burst,
		last:   time.Now(),
	}
}

func (tb *tokenBucket) Wait(ctx context.Context, n int) error {
	if tb == nil || n <= 0 {
		return nil
	}
	remaining := float64(n)
	for remaining > 0 {
		tb.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(tb.last).Seconds()
		if elapsed > 0 {
			tb.tokens += elapsed * tb.rate
			if tb.tokens > tb.burst {
				tb.tokens = tb.burst
			}
			tb.last = now
		}
		if tb.tokens >= remaining {
			tb.tokens -= remaining
			tb.mu.Unlock()
			return nil
		}
		if tb.tokens > 0 {
			remaining -= tb.tokens
			tb.tokens = 0
		}
		waitDur := time.Duration((remaining / tb.rate) * float64(time.Second))
		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		if waitDur > 250*time.Millisecond {
			waitDur = 250 * time.Millisecond
		}
		tb.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

type tokenEntry struct {
	policy        *parsedTokenPolicy
	limiter       atomic.Pointer[tokenBucket]
	rxBytes       atomic.Uint64
	txBytes       atomic.Uint64
	activeStreams atomic.Int64
	deniedDials   atomic.Uint64
}

type activeTunnelStream struct {
	id         uint64
	tokenID    string
	tokenHash  string
	addr       netip.Addr
	port       uint16
	authorized bool
	cancel     context.CancelFunc
}

// TokenPolicyStore manages scoped data-plane tokens, per-token quotas, active stream revocation,
// and per-token traffic counters in memory.
type TokenPolicyStore struct {
	mu              sync.RWMutex
	byID            map[string]*tokenEntry
	byHash          map[string]*tokenEntry
	active          map[uint64]*activeTunnelStream
	nextStreamID    uint64
	maxGlobal       int
	reservedGlobal  int
	nonReservedOpen int
}

func newTokenPolicyStore(maxGlobal, reservedGlobal int) *TokenPolicyStore {
	if maxGlobal < 1 {
		maxGlobal = defaultMaxConcurrentStreams
	}
	if reservedGlobal < 0 {
		if maxGlobal >= 4 {
			reservedGlobal = maxGlobal / 4
			if reservedGlobal > 64 {
				reservedGlobal = 64
			}
		} else if maxGlobal >= 2 {
			reservedGlobal = 1
		} else {
			reservedGlobal = 0
		}
	}
	if reservedGlobal >= maxGlobal {
		reservedGlobal = maxGlobal - 1
	}
	return &TokenPolicyStore{
		byID:           make(map[string]*tokenEntry),
		byHash:         make(map[string]*tokenEntry),
		active:         make(map[uint64]*activeTunnelStream),
		maxGlobal:      maxGlobal,
		reservedGlobal: reservedGlobal,
	}
}

// LookupByRawToken resolves a raw bearer token to its Principal if present in the policy store.
func (s *TokenPolicyStore) LookupByRawToken(raw string) (Principal, bool) {
	h := hashTokenHex(raw)
	s.mu.RLock()
	entry, ok := s.byHash[h]
	var tokenID, tokenHash string
	if ok && entry.policy != nil {
		tokenID = entry.policy.tokenID
		tokenHash = entry.policy.tokenHash
	} else {
		ok = false
	}
	s.mu.RUnlock()
	if !ok {
		return Principal{}, false
	}
	return Principal{IsAdmin: false, TokenID: tokenID, TokenHash: tokenHash}, true
}

// Sync replaces the full set of scoped token policies atomically and cancels any active streams
// whose token was removed, rotated, or whose target is no longer allowed by the updated policy.
func (s *TokenPolicyStore) Sync(in []*pb.TokenPolicy) (uint32, uint32, error) {
	parsed := make([]*parsedTokenPolicy, 0, len(in))
	seenID := make(map[string]struct{}, len(in))
	seenHash := make(map[string]struct{}, len(in))
	for _, raw := range in {
		pol, err := parseTokenPolicy(raw)
		if err != nil {
			return 0, 0, err
		}
		if _, dup := seenID[pol.tokenID]; dup {
			return 0, 0, status.Errorf(codes.InvalidArgument, "duplicate token_id %q", pol.tokenID)
		}
		if _, dup := seenHash[pol.tokenHash]; dup {
			return 0, 0, status.Errorf(codes.InvalidArgument, "duplicate token_hash for token_id %q", pol.tokenID)
		}
		seenID[pol.tokenID] = struct{}{}
		seenHash[pol.tokenHash] = struct{}{}
		parsed = append(parsed, pol)
	}

	s.mu.Lock()
	newByID := make(map[string]*tokenEntry, len(parsed))
	newByHash := make(map[string]*tokenEntry, len(parsed))
	for _, pol := range parsed {
		entry := s.byID[pol.tokenID]
		if entry == nil {
			entry = &tokenEntry{}
		}
		if entry.policy == nil || entry.policy.maxBps != pol.maxBps {
			entry.limiter.Store(newTokenBucket(pol.maxBps))
		}
		entry.policy = pol
		newByID[pol.tokenID] = entry
		newByHash[pol.tokenHash] = entry
	}
	s.byID = newByID
	s.byHash = newByHash

	var toCancel []context.CancelFunc
	for _, st := range s.active {
		if st.tokenID == "admin" {
			continue
		}
		entry, ok := s.byID[st.tokenID]
		if !ok || entry.policy == nil ||
			st.tokenHash != entry.policy.tokenHash ||
			!entry.policy.allowTunnel ||
			(st.authorized && !entry.policy.allowsTarget(st.addr, st.port)) {
			toCancel = append(toCancel, st.cancel)
		}
	}
	count := uint32(len(s.byID))
	s.mu.Unlock()

	for _, cancel := range toCancel {
		cancel()
	}
	return count, uint32(len(toCancel)), nil
}

// Upsert adds or updates a single scoped token policy and cancels streams that are no longer allowed
// or were opened with a rotated token hash.
func (s *TokenPolicyStore) Upsert(in *pb.TokenPolicy) (uint32, error) {
	pol, err := parseTokenPolicy(in)
	if err != nil {
		return 0, err
	}

	s.mu.Lock()
	if other, dup := s.byHash[pol.tokenHash]; dup && other.policy.tokenID != pol.tokenID {
		s.mu.Unlock()
		return 0, status.Errorf(codes.InvalidArgument, "token_hash already assigned to another token_id")
	}

	entry := s.byID[pol.tokenID]
	if entry != nil && entry.policy != nil {
		delete(s.byHash, entry.policy.tokenHash)
	} else {
		entry = &tokenEntry{}
		s.byID[pol.tokenID] = entry
	}
	if entry.policy == nil || entry.policy.maxBps != pol.maxBps {
		entry.limiter.Store(newTokenBucket(pol.maxBps))
	}
	entry.policy = pol
	s.byHash[pol.tokenHash] = entry

	var toCancel []context.CancelFunc
	for _, st := range s.active {
		if st.tokenID != pol.tokenID {
			continue
		}
		if st.tokenHash != pol.tokenHash ||
			!pol.allowTunnel ||
			(st.authorized && !pol.allowsTarget(st.addr, st.port)) {
			toCancel = append(toCancel, st.cancel)
		}
	}
	s.mu.Unlock()

	for _, cancel := range toCancel {
		cancel()
	}
	return uint32(len(toCancel)), nil
}

// Delete removes a scoped token policy and terminates every active stream opened with it.
func (s *TokenPolicyStore) Delete(tokenID string) uint32 {
	tokenID = strings.TrimSpace(tokenID)
	if tokenID == "" {
		return 0
	}
	s.mu.Lock()
	if entry, ok := s.byID[tokenID]; ok {
		if entry.policy != nil {
			delete(s.byHash, entry.policy.tokenHash)
		}
		delete(s.byID, tokenID)
	}
	var toCancel []context.CancelFunc
	for _, st := range s.active {
		if st.tokenID == tokenID {
			toCancel = append(toCancel, st.cancel)
		}
	}
	s.mu.Unlock()

	for _, cancel := range toCancel {
		cancel()
	}
	return uint32(len(toCancel))
}

func parseLiteralTarget(host string, port uint32) (netip.Addr, uint16, error) {
	if port == 0 || port > 65535 {
		return netip.Addr{}, 0, status.Error(codes.InvalidArgument, "target_port must be between 1 and 65535")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, 0, status.Error(codes.PermissionDenied, "scoped tokens require a literal IP target_host")
	}
	return addr.Unmap(), uint16(port), nil
}

// AuthorizePing enforces PingTarget permissions and IP/port allowlists for non-admin tokens,
// returning the normalized host string to dial.
func (s *TokenPolicyStore) AuthorizePing(p Principal, host string, port uint32) (string, error) {
	if p.IsAdmin {
		trimmed := strings.TrimSpace(host)
		if trimmed == "" {
			return "", status.Error(codes.InvalidArgument, "target_host is required")
		}
		if port == 0 || port > 65535 {
			return "", status.Error(codes.InvalidArgument, "target_port must be between 1 and 65535")
		}
		return trimmed, nil
	}
	s.mu.RLock()
	entry, ok := s.byID[p.TokenID]
	var pol *parsedTokenPolicy
	if ok {
		pol = entry.policy
	}
	s.mu.RUnlock()
	if !ok || pol == nil {
		return "", status.Error(codes.Unauthenticated, "token revoked")
	}
	if p.TokenHash != "" && pol.tokenHash != p.TokenHash {
		return "", status.Error(codes.Unauthenticated, "token rotated")
	}
	if !pol.allowPing {
		entry.deniedDials.Add(1)
		return "", status.Error(codes.PermissionDenied, "ping is not permitted for this token")
	}
	addr, p16, err := parseLiteralTarget(host, port)
	if err != nil {
		entry.deniedDials.Add(1)
		return "", err
	}
	if !pol.allowsTarget(addr, p16) {
		entry.deniedDials.Add(1)
		return "", status.Errorf(codes.PermissionDenied, "target %s:%d is not permitted by token policy", addr, p16)
	}
	return addr.String(), nil
}

type tunnelLease struct {
	store       *TokenPolicyStore
	streamID    uint64
	tokenID     string
	tokenHash   string
	entry       *tokenEntry
	isAdmin     bool
	nonReserved bool
	released    atomic.Bool
}

func (l *tunnelLease) RecordRx(n int) {
	if l != nil && l.entry != nil && n > 0 {
		l.entry.rxBytes.Add(uint64(n))
	}
}

func (l *tunnelLease) RecordTx(n int) {
	if l != nil && l.entry != nil && n > 0 {
		l.entry.txBytes.Add(uint64(n))
	}
}

func (l *tunnelLease) WaitBandwidth(ctx context.Context, n int) error {
	if l == nil || l.entry == nil {
		return nil
	}
	tb := l.entry.limiter.Load()
	if tb == nil {
		return nil
	}
	return tb.Wait(ctx, n)
}

func (l *tunnelLease) Release() {
	if l == nil || l.store == nil || !l.released.CompareAndSwap(false, true) {
		return
	}
	l.store.mu.Lock()
	delete(l.store.active, l.streamID)
	if l.nonReserved && l.store.nonReservedOpen > 0 {
		l.store.nonReservedOpen--
	}
	if l.entry != nil {
		l.entry.activeStreams.Add(-1)
	}
	l.store.mu.Unlock()
}

// ReserveTunnel enforces tunnel permissions, reserved-pool headroom, and per-token stream caps
// BEFORE a global stream slot is acquired or the initial TunnelHeader frame is read.
func (s *TokenPolicyStore) ReserveTunnel(p Principal, cancel context.CancelFunc) (*tunnelLease, error) {
	if p.IsAdmin {
		return &tunnelLease{isAdmin: true}, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.byID[p.TokenID]
	if !ok || entry.policy == nil {
		return nil, status.Error(codes.Unauthenticated, "token revoked")
	}
	pol := entry.policy
	if p.TokenHash != "" && pol.tokenHash != p.TokenHash {
		return nil, status.Error(codes.Unauthenticated, "token rotated")
	}
	if !pol.allowTunnel {
		entry.deniedDials.Add(1)
		return nil, status.Error(codes.PermissionDenied, "tunnel is not permitted for this token")
	}

	if !pol.isReservedPool {
		nonReservedLimit := s.maxGlobal - s.reservedGlobal
		if nonReservedLimit < 1 {
			nonReservedLimit = 1
		}
		if s.nonReservedOpen >= nonReservedLimit {
			return nil, status.Error(codes.ResourceExhausted, "non-reserved stream capacity reached")
		}
	}

	if cur := entry.activeStreams.Load(); cur >= int64(pol.maxConcurrentStreams) {
		return nil, status.Errorf(codes.ResourceExhausted, "token stream cap (%d) reached", pol.maxConcurrentStreams)
	}

	s.nextStreamID++
	id := s.nextStreamID
	s.active[id] = &activeTunnelStream{
		id:        id,
		tokenID:   pol.tokenID,
		tokenHash: pol.tokenHash,
		cancel:    cancel,
	}
	entry.activeStreams.Add(1)
	nonReserved := !pol.isReservedPool
	if nonReserved {
		s.nonReservedOpen++
	}
	return &tunnelLease{
		store:       s,
		streamID:    id,
		tokenID:     pol.tokenID,
		tokenHash:   pol.tokenHash,
		entry:       entry,
		nonReserved: nonReserved,
	}, nil
}

// AuthorizeTarget validates the requested target host/port against the token's live policy,
// binds the parsed destination to the active stream for live policy revocation, and returns
// the canonical host string to dial.
func (l *tunnelLease) AuthorizeTarget(host string, port uint32) (string, error) {
	if l == nil || l.isAdmin {
		trimmed := strings.TrimSpace(host)
		if trimmed == "" {
			return "", status.Error(codes.InvalidArgument, "target_host is required")
		}
		if port == 0 || port > 65535 {
			return "", status.Error(codes.InvalidArgument, "target_port must be between 1 and 65535")
		}
		return trimmed, nil
	}

	l.store.mu.Lock()
	defer l.store.mu.Unlock()

	entry, ok := l.store.byID[l.tokenID]
	if !ok || entry.policy == nil {
		return "", status.Error(codes.Unauthenticated, "token revoked")
	}
	pol := entry.policy
	if pol.tokenHash != l.tokenHash {
		return "", status.Error(codes.Unauthenticated, "token rotated")
	}
	if !pol.allowTunnel {
		entry.deniedDials.Add(1)
		return "", status.Error(codes.PermissionDenied, "tunnel is not permitted for this token")
	}

	addr, p16, err := parseLiteralTarget(host, port)
	if err != nil {
		entry.deniedDials.Add(1)
		return "", err
	}
	if !pol.allowsTarget(addr, p16) {
		entry.deniedDials.Add(1)
		return "", status.Errorf(codes.PermissionDenied, "target %s:%d is not permitted by token policy", addr, p16)
	}

	if st, exists := l.store.active[l.streamID]; exists {
		st.addr = addr
		st.port = p16
		st.authorized = true
	}
	return addr.String(), nil
}

// AcquireTunnel reserves and authorizes a tunnel stream in a single call.
func (s *TokenPolicyStore) AcquireTunnel(p Principal, host string, port uint32, cancel context.CancelFunc) (*tunnelLease, error) {
	lease, err := s.ReserveTunnel(p, cancel)
	if err != nil {
		return nil, err
	}
	if _, err := lease.AuthorizeTarget(host, port); err != nil {
		lease.Release()
		return nil, err
	}
	return lease, nil
}

// SnapshotStats returns deterministic per-token runtime counters for GetStats.
func (s *TokenPolicyStore) SnapshotStats() []*pb.TokenTransferStats {
	s.mu.RLock()
	out := make([]*pb.TokenTransferStats, 0, len(s.byID))
	for id, entry := range s.byID {
		active := entry.activeStreams.Load()
		if active < 0 {
			active = 0
		}
		out = append(out, &pb.TokenTransferStats{
			TokenId:          id,
			RxBytes:          entry.rxBytes.Load(),
			TxBytes:          entry.txBytes.Load(),
			ActiveStreams:    uint32(active),
			DeniedDialsTotal: entry.deniedDials.Load(),
		})
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].TokenId < out[j].TokenId })
	return out
}
