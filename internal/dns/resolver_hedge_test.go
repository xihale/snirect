package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	miekgdns "github.com/miekg/dns"
	"github.com/xihale/snirect/internal/config"
)

type tcpDNSProbeServer struct {
	ln       net.Listener
	delay    time.Duration
	dials    atomic.Int32
	queries  atomic.Int32
	ip       string
	ttl      uint32
	stopOnce sync.Once
}

func startTCPDNSProbeServer(t *testing.T, delay time.Duration, ip string, ttl uint32) *tcpDNSProbeServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	s := &tcpDNSProbeServer{
		ln:    ln,
		delay: delay,
		ip:    ip,
		ttl:   ttl,
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.dials.Add(1)
			go func(raw net.Conn) {
				dc := &miekgdns.Conn{Conn: raw}
				defer dc.Close()
				for {
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					s.queries.Add(1)
					if s.delay > 0 {
						time.Sleep(s.delay)
					}
					resp := new(miekgdns.Msg)
					resp.SetReply(req)
					if len(req.Question) > 0 && req.Question[0].Qtype == miekgdns.TypeA {
						resp.Answer = append(resp.Answer, &miekgdns.A{
							Hdr: miekgdns.RR_Header{
								Name:   req.Question[0].Name,
								Rrtype: miekgdns.TypeA,
								Class:  miekgdns.ClassINET,
								Ttl:    s.ttl,
							},
							A: net.ParseIP(s.ip).To4(),
						})
					}
					if err := dc.WriteMsg(resp); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	t.Cleanup(func() { s.Close() })
	return s
}

func (s *tcpDNSProbeServer) Addr() string {
	return s.ln.Addr().String()
}

func (s *tcpDNSProbeServer) Close() {
	s.stopOnce.Do(func() {
		_ = s.ln.Close()
	})
}

// TestStdBackend_HedgedSteadyState_FastPrimaryZeroSecondaryDials mirrors the
// power_metrics_probe.go scenario: one fast (2ms) and one slow (40ms) TCP
// upstream across 20 unique cache misses must produce 1.00 exchange per miss
// (20 fast, 0 slow) and 0 slow upstream dials.
func TestStdBackend_HedgedSteadyState_FastPrimaryZeroSecondaryDials(t *testing.T) {
	fast := startTCPDNSProbeServer(t, 2*time.Millisecond, "192.0.2.10", 300)
	slow := startTCPDNSProbeServer(t, 40*time.Millisecond, "192.0.2.20", 300)

	cfg := &config.Config{
		DNS: config.DNSConfig{
			Nameserver: []string{
				"tcp://" + fast.Addr(),
				"tcp://" + slow.Addr(),
			},
		},
		Timeout: config.TimeoutConfig{DNS: 5},
	}
	r := NewResolver(cfg, nil)
	defer r.Close()

	const numQueries = 20
	for i := 0; i < numQueries; i++ {
		host := fmt.Sprintf("probe-%d.example.com", i)
		ip, err := r.Resolve(context.Background(), host, nil)
		if err != nil {
			t.Fatalf("Resolve(%s) failed: %v", host, err)
		}
		if ip != "192.0.2.10" {
			t.Fatalf("Resolve(%s) = %q, want 192.0.2.10", host, ip)
		}
	}

	fastQueries := fast.queries.Load()
	slowQueries := slow.queries.Load()
	fastDials := fast.dials.Load()
	slowDials := slow.dials.Load()

	if fastQueries != numQueries {
		t.Fatalf("fast upstream queries = %d, want %d", fastQueries, numQueries)
	}
	if slowQueries != 0 {
		t.Fatalf("slow upstream queries = %d, want 0 (expected 1.00 exchange/miss)", slowQueries)
	}
	if fastDials != 1 {
		t.Fatalf("fast upstream dials = %d, want 1 (pooled connection reuse)", fastDials)
	}
	if slowDials != 0 {
		t.Fatalf("slow upstream dials = %d, want 0", slowDials)
	}
}

type scriptableUpstream struct {
	addr  string
	calls atomic.Int32
	fn    func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error)
}

func (u *scriptableUpstream) Address() string { return u.addr }

func (u *scriptableUpstream) Exchange(m *miekgdns.Msg) (*miekgdns.Msg, error) {
	return u.ExchangeContext(context.Background(), m)
}

func (u *scriptableUpstream) ExchangeContext(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
	u.calls.Add(1)
	return u.fn(ctx, m)
}

func TestStdBackend_HedgedFailoverOnPrimaryStallAndPromotion(t *testing.T) {
	const hedgeDelay = 50 * time.Millisecond

	stalledResp := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.1"}, 300)
	secondaryResp := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.2"}, 300)

	primary := &scriptableUpstream{
		addr: "primary",
		fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-timer.C:
				return stalledResp, nil
			}
		},
	}
	secondary := &scriptableUpstream{
		addr: "secondary",
		fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
			time.Sleep(10 * time.Millisecond)
			return secondaryResp, nil
		},
	}

	b := &stdBackend{
		upstreams:  []stdUpstream{primary, secondary},
		timeout:    2 * time.Second,
		hedgeDelay: hedgeDelay,
	}

	q := new(miekgdns.Msg)
	q.SetQuestion("stall.example.com.", miekgdns.TypeA)

	start := time.Now()
	reply, addr, err := b.Exchange(q)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("first Exchange failed: %v", err)
	}
	if addr != "secondary" || reply != secondaryResp {
		t.Fatalf("expected secondary reply, got addr=%q reply=%v", addr, reply)
	}
	if elapsed < hedgeDelay || elapsed > 500*time.Millisecond {
		t.Fatalf("expected hedged reply around hedgeDelay+10ms, took %v", elapsed)
	}
	if got := b.primary.Load(); got != 1 {
		t.Fatalf("expected secondary (index 1) promoted to primary, got %d", got)
	}

	// Subsequent query must go directly to the promoted primary without hitting old primary.
	primaryCallsBefore := primary.calls.Load()
	start2 := time.Now()
	reply2, addr2, err := b.Exchange(q)
	elapsed2 := time.Since(start2)
	if err != nil {
		t.Fatalf("second Exchange failed: %v", err)
	}
	if addr2 != "secondary" || reply2 != secondaryResp {
		t.Fatalf("expected promoted primary reply, got addr=%q", addr2)
	}
	if elapsed2 >= hedgeDelay {
		t.Fatalf("expected promoted primary to answer immediately (< %v), took %v", hedgeDelay, elapsed2)
	}
	if primary.calls.Load() != primaryCallsBefore {
		t.Fatalf("expected old primary not to be called after promotion, calls went %d -> %d", primaryCallsBefore, primary.calls.Load())
	}
}

func TestStdBackend_ImmediateFailoverOnPrimaryError(t *testing.T) {
	const hedgeDelay = 500 * time.Millisecond

	secondaryResp := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.3"}, 300)
	primary := &scriptableUpstream{
		addr: "primary",
		fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
			return nil, errors.New("connection refused")
		},
	}
	secondary := &scriptableUpstream{
		addr: "secondary",
		fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
			return secondaryResp, nil
		},
	}

	b := &stdBackend{
		upstreams:  []stdUpstream{primary, secondary},
		timeout:    2 * time.Second,
		hedgeDelay: hedgeDelay,
	}

	q := new(miekgdns.Msg)
	q.SetQuestion("err.example.com.", miekgdns.TypeA)

	start := time.Now()
	reply, addr, err := b.Exchange(q)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Exchange failed: %v", err)
	}
	if addr != "secondary" || reply != secondaryResp {
		t.Fatalf("expected secondary reply, got addr=%q", addr)
	}
	if elapsed >= 200*time.Millisecond {
		t.Fatalf("expected immediate failover without waiting for %v hedge delay, took %v", hedgeDelay, elapsed)
	}
	if got := b.primary.Load(); got != 1 {
		t.Fatalf("expected secondary (index 1) promoted to primary, got %d", got)
	}
}

func TestStdBackend_ContextCancelDuringHedgeDelaySkipsSecondary(t *testing.T) {
	primary := &scriptableUpstream{
		addr: "primary",
		fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	secondary := &scriptableUpstream{
		addr: "secondary",
		fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
			return makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.4"}, 300), nil
		},
	}

	b := &stdBackend{
		upstreams:  []stdUpstream{primary, secondary},
		timeout:    2 * time.Second,
		hedgeDelay: 500 * time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	q := new(miekgdns.Msg)
	q.SetQuestion("cancel.example.com.", miekgdns.TypeA)
	_, _, err := b.ExchangeContext(ctx, q)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if got := secondary.calls.Load(); got != 0 {
		t.Fatalf("expected secondary not to be called on early cancellation, got %d calls", got)
	}
}

func TestResolver_LookupRecord_CacheRemainingTTLAndRcodes(t *testing.T) {
	var aCalls atomic.Int32
	var aaaaCalls atomic.Int32
	backend := &countingMockBackend{
		aResp: func() *miekgdns.Msg {
			c := aCalls.Add(1)
			if c == 1 {
				return makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.55"}, 120)
			}
			m := new(miekgdns.Msg)
			m.Rcode = miekgdns.RcodeNameError
			return m
		},
		aaaaResp: func() *miekgdns.Msg {
			aaaaCalls.Add(1)
			return makeDNSResponse(miekgdns.TypeAAAA, nil, 0) // NODATA
		},
	}

	r := NewResolver(&config.Config{
		Timeout: config.TimeoutConfig{DNS: 5},
	}, nil)
	defer r.Close()
	r.backend = backend

	// First A lookup populates cache.
	ip1, ttl1, rcode1, err := r.LookupRecord(context.Background(), "Cached.Example.COM.", miekgdns.TypeA)
	if err != nil || rcode1 != miekgdns.RcodeSuccess || ip1 != "192.0.2.55" || ttl1 != 120 {
		t.Fatalf("first LookupRecord = (%q, %d, %d, %v), want (192.0.2.55, 120, NOERROR, nil)", ip1, ttl1, rcode1, err)
	}

	// Second A lookup hits cache with remaining TTL (> 0, <= 120) and 0 extra upstream calls.
	ip2, ttl2, rcode2, err := r.LookupRecord(context.Background(), "cached.example.com", miekgdns.TypeA)
	if err != nil || rcode2 != miekgdns.RcodeSuccess || ip2 != "192.0.2.55" || ttl2 == 0 || ttl2 > 120 {
		t.Fatalf("cached LookupRecord = (%q, %d, %d, %v), want (192.0.2.55, 1..120, NOERROR, nil)", ip2, ttl2, rcode2, err)
	}
	if aCalls.Load() != 1 {
		t.Fatalf("expected 1 backend A call, got %d", aCalls.Load())
	}

	// NODATA returns empty IP with RcodeSuccess and is negative-cached.
	ipN, _, rcodeN, err := r.LookupRecord(context.Background(), "nodata.example.com.", miekgdns.TypeAAAA)
	if err != nil || rcodeN != miekgdns.RcodeSuccess || ipN != "" {
		t.Fatalf("NODATA LookupRecord = (%q, %d, %v), want empty NOERROR", ipN, rcodeN, err)
	}
	ipN2, _, rcodeN2, err := r.LookupRecord(context.Background(), "nodata.example.com.", miekgdns.TypeAAAA)
	if err != nil || rcodeN2 != miekgdns.RcodeSuccess || ipN2 != "" {
		t.Fatalf("cached NODATA LookupRecord = (%q, %d, %v), want empty NOERROR", ipN2, rcodeN2, err)
	}
	if aaaaCalls.Load() != 1 {
		t.Fatalf("expected 1 backend AAAA call for cached NODATA, got %d", aaaaCalls.Load())
	}

	// NXDOMAIN returns RcodeNameError and is negative-cached.
	ipX, _, rcodeX, err := r.LookupRecord(context.Background(), "missing.example.com.", miekgdns.TypeA)
	if err != nil || rcodeX != miekgdns.RcodeNameError || ipX != "" {
		t.Fatalf("NXDOMAIN LookupRecord = (%q, %d, %v), want empty NXDOMAIN", ipX, rcodeX, err)
	}
	ipX2, _, rcodeX2, err := r.LookupRecord(context.Background(), "missing.example.com.", miekgdns.TypeA)
	if err != nil || rcodeX2 != miekgdns.RcodeNameError || ipX2 != "" {
		t.Fatalf("cached NXDOMAIN LookupRecord = (%q, %d, %v), want empty NXDOMAIN", ipX2, rcodeX2, err)
	}
	if aCalls.Load() != 2 {
		t.Fatalf("expected 2 total backend A calls (1 hit + 1 NXDOMAIN), got %d", aCalls.Load())
	}

	// Unsupported record type returns error.
	if _, _, rcodeT, err := r.LookupRecord(context.Background(), "example.com", miekgdns.TypeTXT); err == nil || rcodeT != miekgdns.RcodeNotImplemented {
		t.Fatalf("expected RcodeNotImplemented error for TXT, got rcode=%d err=%v", rcodeT, err)
	}

	// Nil backend returns SERVFAIL error without panicking.
	rNil := &Resolver{Config: &config.Config{}, cache: make(map[dnsCacheKey]*cacheEntry)}
	if _, _, rcodeNil, err := rNil.LookupRecord(context.Background(), "example.com", miekgdns.TypeA); err == nil || rcodeNil != miekgdns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL error on nil backend, got rcode=%d err=%v", rcodeNil, err)
	}

	// Concurrent misses coalesce via singleflight.
	sfBackend := &gatedBackend{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	rSF := NewResolver(&config.Config{Timeout: config.TimeoutConfig{DNS: 5}}, nil)
	defer rSF.Close()
	rSF.backend = sfBackend

	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip, ttl, rcode, err := rSF.LookupRecord(context.Background(), "sf-"+strconv.Itoa(0)+".example.com.", miekgdns.TypeA)
			if err != nil || rcode != miekgdns.RcodeSuccess || ip != "192.0.2.99" || ttl == 0 {
				errs <- fmt.Errorf("worker %d: got (%q, %d, %d, %v)", id, ip, ttl, rcode, err)
			}
		}(i)
	}
	<-sfBackend.started
	time.Sleep(15 * time.Millisecond)
	close(sfBackend.release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := sfBackend.calls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced singleflight backend call, got %d", got)
	}
}
