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

func TestStdBackend_AdaptiveHedgeDelay_250msPrimary300msSecondary(t *testing.T) {
	primary := startTCPDNSProbeServer(t, 250*time.Millisecond, "192.0.2.11", 300)
	secondary := startTCPDNSProbeServer(t, 300*time.Millisecond, "192.0.2.22", 300)

	cfg := &config.Config{
		DNS: config.DNSConfig{
			Nameserver: []string{
				"tcp://" + primary.Addr(),
				"tcp://" + secondary.Addr(),
			},
		},
		Timeout: config.TimeoutConfig{DNS: 5},
	}
	r := NewResolver(cfg, nil)
	defer r.Close()

	// Warm-up query (cold socket grace allows 250ms primary to complete and seed EWMA).
	if ip, err := r.Resolve(context.Background(), "warmup.mobile.example.com", nil); err != nil || ip != "192.0.2.11" {
		t.Fatalf("warmup Resolve = (%q, %v), want (192.0.2.11, nil)", ip, err)
	}

	primaryBefore := primary.queries.Load()
	secondaryBefore := secondary.queries.Load()
	secondaryDialsBefore := secondary.dials.Load()

	const steadyMisses = 5
	for i := range steadyMisses {
		host := fmt.Sprintf("mobile-%d.example.com", i)
		ip, err := r.Resolve(context.Background(), host, nil)
		if err != nil {
			t.Fatalf("Resolve(%s) failed: %v", host, err)
		}
		if ip != "192.0.2.11" {
			t.Fatalf("Resolve(%s) = %q, want 192.0.2.11", host, ip)
		}
	}

	primaryDelta := primary.queries.Load() - primaryBefore
	secondaryDelta := secondary.queries.Load() - secondaryBefore
	secondaryDialsDelta := secondary.dials.Load() - secondaryDialsBefore
	exchangesPerMiss := float64(primaryDelta+secondaryDelta) / float64(steadyMisses)

	if primaryDelta != steadyMisses {
		t.Fatalf("steady-state primary queries = %d, want %d", primaryDelta, steadyMisses)
	}
	if secondaryDelta != 0 || secondaryDialsDelta != 0 {
		t.Fatalf("steady-state secondary queries=%d dials=%d, want 0 (exchanges/miss=%.2f)", secondaryDelta, secondaryDialsDelta, exchangesPerMiss)
	}
	if exchangesPerMiss > 1.05 {
		t.Fatalf("steady-state exchanges/miss = %.2f, want ~1.00", exchangesPerMiss)
	}
}

func TestStdBackend_ColdSocketGraceAfterCloseIdleConnections(t *testing.T) {
	primaryResp := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.31"}, 300)
	secondaryResp := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.32"}, 300)

	var primaryDelay atomic.Int64
	primaryDelay.Store(int64(5 * time.Millisecond))

	primary := &scriptableUpstream{
		addr: "primary",
		fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
			timer := time.NewTimer(time.Duration(primaryDelay.Load()))
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-timer.C:
				return primaryResp, nil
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
		upstreams: []stdUpstream{primary, secondary},
		timeout:   3 * time.Second,
	}

	q := new(miekgdns.Msg)
	q.SetQuestion("cold-grace.example.com.", miekgdns.TypeA)

	// 1. Warm up with a fast 5ms primary so EWMA is well below 200ms floor.
	if _, addr, err := b.Exchange(q); err != nil || addr != "primary" {
		t.Fatalf("warmup Exchange = (%q, %v), want (primary, nil)", addr, err)
	}
	if got := b.effectiveHedgeDelay(); got != minHedgeDelay {
		t.Fatalf("warm effectiveHedgeDelay = %v, want %v", got, minHedgeDelay)
	}

	// 2. Drain idle connections -> cold-socket grace window must activate.
	b.CloseIdleConnections()
	if got := b.effectiveHedgeDelay(); got != coldHedgeGraceDelay {
		t.Fatalf("cold effectiveHedgeDelay = %v, want %v", got, coldHedgeGraceDelay)
	}

	// 3. A 350ms cold primary dial must complete without launching secondary.
	primaryDelay.Store(int64(350 * time.Millisecond))
	if reply, addr, err := b.Exchange(q); err != nil || addr != "primary" || reply != primaryResp {
		t.Fatalf("cold Exchange = (%q, %v), want (primary, nil)", addr, err)
	}
	if got := secondary.calls.Load(); got != 0 {
		t.Fatalf("expected 0 secondary calls during cold-socket grace window, got %d", got)
	}

	// 4. Grace window must be one-shot: after successful exchange, effective delay drops back below coldHedgeGraceDelay.
	if got := b.effectiveHedgeDelay(); got >= coldHedgeGraceDelay {
		t.Fatalf("post-warmup effectiveHedgeDelay = %v, want < %v", got, coldHedgeGraceDelay)
	}
}

func TestStdBackend_StaggeredSecondaryEscalation_ThreeUpstreams(t *testing.T) {
	const hedgeDelay = 80 * time.Millisecond

	t.Run("first_secondary_succeeds_without_launching_second", func(t *testing.T) {
		sec1Resp := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.41"}, 300)
		sec2Resp := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.42"}, 300)

		u0 := &scriptableUpstream{
			addr: "u0",
			fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		u1 := &scriptableUpstream{
			addr: "u1",
			fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
				time.Sleep(15 * time.Millisecond)
				return sec1Resp, nil
			},
		}
		u2 := &scriptableUpstream{
			addr: "u2",
			fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
				return sec2Resp, nil
			},
		}

		b := &stdBackend{
			upstreams:  []stdUpstream{u0, u1, u2},
			timeout:    2 * time.Second,
			hedgeDelay: hedgeDelay,
		}

		q := new(miekgdns.Msg)
		q.SetQuestion("stagger1.example.com.", miekgdns.TypeA)
		reply, addr, err := b.Exchange(q)
		if err != nil || addr != "u1" || reply != sec1Resp {
			t.Fatalf("Exchange = (%q, %v), want (u1, nil)", addr, err)
		}
		if got := u1.calls.Load(); got != 1 {
			t.Fatalf("u1 calls = %d, want 1", got)
		}
		if got := u2.calls.Load(); got != 0 {
			t.Fatalf("u2 calls = %d, want 0 (must not fan out simultaneously)", got)
		}
	})

	t.Run("staggered_escalation_across_two_intervals", func(t *testing.T) {
		sec2Resp := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.43"}, 300)
		var t0, t1, t2 atomic.Int64

		u0 := &scriptableUpstream{
			addr: "u0",
			fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
				t0.Store(time.Now().UnixNano())
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		u1 := &scriptableUpstream{
			addr: "u1",
			fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
				t1.Store(time.Now().UnixNano())
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		u2 := &scriptableUpstream{
			addr: "u2",
			fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
				t2.Store(time.Now().UnixNano())
				return sec2Resp, nil
			},
		}

		b := &stdBackend{
			upstreams:  []stdUpstream{u0, u1, u2},
			timeout:    2 * time.Second,
			hedgeDelay: hedgeDelay,
		}

		q := new(miekgdns.Msg)
		q.SetQuestion("stagger2.example.com.", miekgdns.TypeA)
		reply, addr, err := b.Exchange(q)
		if err != nil || addr != "u2" || reply != sec2Resp {
			t.Fatalf("Exchange = (%q, %v), want (u2, nil)", addr, err)
		}

		gap01 := time.Duration(t1.Load() - t0.Load())
		gap12 := time.Duration(t2.Load() - t1.Load())
		minGap := hedgeDelay - 20*time.Millisecond
		if gap01 < minGap {
			t.Fatalf("u0->u1 launch gap = %v, want >= %v", gap01, minGap)
		}
		if gap12 < minGap {
			t.Fatalf("u1->u2 launch gap = %v, want >= %v (must stagger one secondary per hedge interval)", gap12, minGap)
		}
	})
}

func TestStdBackend_PromotionHysteresis(t *testing.T) {
	const hedgeDelay = 40 * time.Millisecond

	u0Resp := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.51"}, 300)
	u1Resp := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.52"}, 300)

	var u0Delay atomic.Int64
	var u1Err atomic.Bool
	u0Delay.Store(int64(5 * time.Millisecond))

	u0 := &scriptableUpstream{
		addr: "u0",
		fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
			timer := time.NewTimer(time.Duration(u0Delay.Load()))
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-timer.C:
				return u0Resp, nil
			}
		},
	}
	u1 := &scriptableUpstream{
		addr: "u1",
		fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
			if u1Err.Load() {
				return nil, errors.New("connection reset")
			}
			time.Sleep(5 * time.Millisecond)
			return u1Resp, nil
		},
	}

	b := &stdBackend{
		upstreams:  []stdUpstream{u0, u1},
		timeout:    2 * time.Second,
		hedgeDelay: hedgeDelay,
	}

	q := new(miekgdns.Msg)
	q.SetQuestion("hysteresis.example.com.", miekgdns.TypeA)

	// 1. Establish u0 as healthy primary.
	if _, addr, err := b.Exchange(q); err != nil || addr != "u0" {
		t.Fatalf("establish Exchange = (%q, %v), want (u0, nil)", addr, err)
	}
	if got := b.primary.Load(); got != 0 {
		t.Fatalf("primary = %d, want 0", got)
	}

	// 2. Single-query latency jitter on u0 lets u1 win, but must NOT flap primary.
	u0Delay.Store(int64(200 * time.Millisecond))
	if _, addr, err := b.Exchange(q); err != nil || addr != "u1" {
		t.Fatalf("jitter Exchange = (%q, %v), want (u1, nil)", addr, err)
	}
	if got := b.primary.Load(); got != 0 {
		t.Fatalf("primary flapped to %d on single-query jitter, want 0", got)
	}

	// 3. u0 recovers and wins, resetting the secondary win streak.
	u0Delay.Store(int64(5 * time.Millisecond))
	if _, addr, err := b.Exchange(q); err != nil || addr != "u0" {
		t.Fatalf("recovery Exchange = (%q, %v), want (u0, nil)", addr, err)
	}
	if got := b.primary.Load(); got != 0 {
		t.Fatalf("primary = %d after recovery, want 0", got)
	}

	// 4. Two consecutive secondary wins promote u1.
	u0Delay.Store(int64(200 * time.Millisecond))
	if _, addr, err := b.Exchange(q); err != nil || addr != "u1" {
		t.Fatalf("first slow Exchange = (%q, %v), want (u1, nil)", addr, err)
	}
	if got := b.primary.Load(); got != 0 {
		t.Fatalf("primary promoted too early to %d after 1 win (streak should have reset), want 0", got)
	}
	if _, addr, err := b.Exchange(q); err != nil || addr != "u1" {
		t.Fatalf("second slow Exchange = (%q, %v), want (u1, nil)", addr, err)
	}
	if got := b.primary.Load(); got != 1 {
		t.Fatalf("primary = %d after 2 consecutive secondary wins, want 1", got)
	}

	// 5. Primary transport error promotes the healthy secondary immediately.
	u0Delay.Store(int64(5 * time.Millisecond))
	u1Err.Store(true)
	if _, addr, err := b.Exchange(q); err != nil || addr != "u0" {
		t.Fatalf("error failover Exchange = (%q, %v), want (u0, nil)", addr, err)
	}
	if got := b.primary.Load(); got != 0 {
		t.Fatalf("primary = %d after primary transport error, want immediate promotion to 0", got)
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
	rNil := &Resolver{Config: &config.Config{}}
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

type funcMockBackend struct {
	calls atomic.Int32
	fn    func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, string, error)
}

func (b *funcMockBackend) Exchange(m *miekgdns.Msg) (*miekgdns.Msg, string, error) {
	return b.ExchangeContext(context.Background(), m)
}

func (b *funcMockBackend) ExchangeContext(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, string, error) {
	b.calls.Add(1)
	return b.fn(ctx, m)
}

func TestResolver_ExchangeCached_TXT_TTLDecayOPTAndFlush(t *testing.T) {
	const optFlags uint32 = 0x00008000 // DO bit set in OPT pseudo-record TTL field
	backend := &funcMockBackend{
		fn: func(ctx context.Context, req *miekgdns.Msg) (*miekgdns.Msg, string, error) {
			resp := new(miekgdns.Msg)
			resp.SetReply(req)
			resp.RecursionAvailable = true
			q := req.Question[0]
			resp.Answer = []miekgdns.RR{
				&miekgdns.TXT{
					Hdr: miekgdns.RR_Header{Name: q.Name, Rrtype: miekgdns.TypeTXT, Class: miekgdns.ClassINET, Ttl: 120},
					Txt: []string{"v=spf1 ~all"},
				},
			}
			resp.Extra = []miekgdns.RR{
				&miekgdns.OPT{
					Hdr: miekgdns.RR_Header{Name: ".", Rrtype: miekgdns.TypeOPT, Class: 1232, Ttl: optFlags},
				},
			}
			return resp, "mock-upstream", nil
		},
	}

	r := NewResolver(&config.Config{
		Timeout: config.TimeoutConfig{DNS: 5},
	}, nil)
	defer r.Close()
	r.backend = backend

	req1 := new(miekgdns.Msg)
	req1.SetQuestion("txt.example.com.", miekgdns.TypeTXT)
	req1.Id = 0x1111

	resp1, err := r.ExchangeCached(context.Background(), req1)
	if err != nil {
		t.Fatalf("first ExchangeCached failed: %v", err)
	}
	if resp1.Id != req1.Id || len(resp1.Answer) != 1 {
		t.Fatalf("unexpected first reply: id=%d answers=%d", resp1.Id, len(resp1.Answer))
	}
	if backend.calls.Load() != 1 {
		t.Fatalf("expected 1 backend call, got %d", backend.calls.Load())
	}

	// Mutate caller's returned copy to verify cached entry isolation.
	resp1.Answer[0].(*miekgdns.TXT).Txt[0] = "mutated"

	// Backdate cachedAt by 10 seconds to test TTL decay without sleeping.
	key := dnsCacheKey{host: "txt.example.com", qType: miekgdns.TypeTXT}
	if !r.withMsgCacheEntry(key, func(entry *msgCacheEntry) {
		entry.cachedAt = entry.cachedAt.Add(-10 * time.Second)
	}) {
		t.Fatalf("expected msgCache entry for %+v", key)
	}

	req2 := new(miekgdns.Msg)
	req2.SetQuestion("TXT.Example.COM.", miekgdns.TypeTXT)
	req2.Id = 0x2222

	resp2, err := r.ExchangeCached(context.Background(), req2)
	if err != nil {
		t.Fatalf("cached ExchangeCached failed: %v", err)
	}
	if backend.calls.Load() != 1 {
		t.Fatalf("expected 0 additional backend calls on cache hit, got %d", backend.calls.Load())
	}
	if resp2.Id != req2.Id {
		t.Fatalf("cached reply Id = %#x, want %#x", resp2.Id, req2.Id)
	}
	if len(resp2.Question) != 1 || resp2.Question[0].Name != "TXT.Example.COM." {
		t.Fatalf("cached reply Question = %+v, want restored original casing", resp2.Question)
	}
	txt2 := resp2.Answer[0].(*miekgdns.TXT)
	if txt2.Txt[0] != "v=spf1 ~all" {
		t.Fatalf("cached TXT record was mutated: got %q", txt2.Txt[0])
	}
	if txt2.Hdr.Ttl > 110 || txt2.Hdr.Ttl < 105 {
		t.Fatalf("expected decayed TXT TTL ~110s after 10s elapsed, got %d", txt2.Hdr.Ttl)
	}
	if len(resp2.Extra) != 1 {
		t.Fatalf("expected 1 OPT record in Extra, got %d", len(resp2.Extra))
	}
	if gotOPT := resp2.Extra[0].Header().Ttl; gotOPT != optFlags {
		t.Fatalf("OPT pseudo-record TTL mutated: got %#x, want %#x", gotOPT, optFlags)
	}

	// FlushCache clears msgCache.
	r.FlushCache()
	req3 := new(miekgdns.Msg)
	req3.SetQuestion("txt.example.com.", miekgdns.TypeTXT)
	req3.Id = 0x3333
	if _, err := r.ExchangeCached(context.Background(), req3); err != nil {
		t.Fatalf("post-flush ExchangeCached failed: %v", err)
	}
	if backend.calls.Load() != 2 {
		t.Fatalf("expected 2 backend calls after FlushCache, got %d", backend.calls.Load())
	}
}

func TestResolver_ExchangeCached_SingleflightAndEdgeCases(t *testing.T) {
	// 1. Singleflight coalescing for concurrent TXT misses, preserving per-caller IDs.
	started := make(chan struct{})
	release := make(chan struct{})
	var startedOnce sync.Once
	sfBackend := &funcMockBackend{
		fn: func(ctx context.Context, req *miekgdns.Msg) (*miekgdns.Msg, string, error) {
			startedOnce.Do(func() { close(started) })
			<-release
			resp := new(miekgdns.Msg)
			resp.SetReply(req)
			resp.Answer = []miekgdns.RR{
				&miekgdns.TXT{
					Hdr: miekgdns.RR_Header{Name: req.Question[0].Name, Rrtype: miekgdns.TypeTXT, Class: miekgdns.ClassINET, Ttl: 90},
					Txt: []string{"coalesced"},
				},
			}
			return resp, "sf-upstream", nil
		},
	}

	rSF := NewResolver(&config.Config{Timeout: config.TimeoutConfig{DNS: 5}}, nil)
	defer rSF.Close()
	rSF.backend = sfBackend

	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			req := new(miekgdns.Msg)
			req.SetQuestion("sf-txt.example.com.", miekgdns.TypeTXT)
			req.Id = 1000 + id
			resp, err := rSF.ExchangeCached(context.Background(), req)
			if err != nil {
				errs <- fmt.Errorf("worker %d: err=%v", id, err)
				return
			}
			if resp.Id != req.Id || len(resp.Answer) != 1 {
				errs <- fmt.Errorf("worker %d: got id=%d want %d answers=%d", id, resp.Id, req.Id, len(resp.Answer))
			}
		}(uint16(i))
	}
	<-started
	time.Sleep(15 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := sfBackend.calls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced ExchangeCached call, got %d", got)
	}

	// 2. Non-cacheable replies (TC=1, SERVFAIL, REFUSED, FORMERR, transport error) must not be cached.
	cases := []struct {
		name  string
		reply func(req *miekgdns.Msg) (*miekgdns.Msg, error)
	}{
		{
			name: "truncated",
			reply: func(req *miekgdns.Msg) (*miekgdns.Msg, error) {
				resp := new(miekgdns.Msg)
				resp.SetReply(req)
				resp.Truncated = true
				return resp, nil
			},
		},
		{
			name: "servfail",
			reply: func(req *miekgdns.Msg) (*miekgdns.Msg, error) {
				resp := new(miekgdns.Msg)
				resp.SetRcode(req, miekgdns.RcodeServerFailure)
				return resp, nil
			},
		},
		{
			name: "refused",
			reply: func(req *miekgdns.Msg) (*miekgdns.Msg, error) {
				resp := new(miekgdns.Msg)
				resp.SetRcode(req, miekgdns.RcodeRefused)
				return resp, nil
			},
		},
		{
			name: "formerr",
			reply: func(req *miekgdns.Msg) (*miekgdns.Msg, error) {
				resp := new(miekgdns.Msg)
				resp.SetRcode(req, miekgdns.RcodeFormatError)
				return resp, nil
			},
		},
		{
			name: "transport_error",
			reply: func(req *miekgdns.Msg) (*miekgdns.Msg, error) {
				return nil, errors.New("udp timeout")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &funcMockBackend{
				fn: func(ctx context.Context, req *miekgdns.Msg) (*miekgdns.Msg, string, error) {
					resp, err := tc.reply(req)
					return resp, "mock", err
				},
			}
			r := NewResolver(&config.Config{Timeout: config.TimeoutConfig{DNS: 5}}, nil)
			defer r.Close()
			r.backend = b

			req := new(miekgdns.Msg)
			req.SetQuestion(tc.name+".example.com.", miekgdns.TypeTXT)
			_, _ = r.ExchangeCached(context.Background(), req)
			_, _ = r.ExchangeCached(context.Background(), req)

			if got := b.calls.Load(); got != 2 {
				t.Fatalf("%s: expected 2 backend calls (uncached), got %d", tc.name, got)
			}
		})
	}

	// 3. Bounded cache size respects Config.Limit.DNSCacheSize.
	const cacheLimit = 4
	boundedBackend := &funcMockBackend{
		fn: func(ctx context.Context, req *miekgdns.Msg) (*miekgdns.Msg, string, error) {
			resp := new(miekgdns.Msg)
			resp.SetReply(req)
			resp.Answer = []miekgdns.RR{
				&miekgdns.TXT{
					Hdr: miekgdns.RR_Header{Name: req.Question[0].Name, Rrtype: miekgdns.TypeTXT, Class: miekgdns.ClassINET, Ttl: 120},
					Txt: []string{"bounded"},
				},
			}
			return resp, "bounded", nil
		},
	}
	rBounded := NewResolver(&config.Config{
		Timeout: config.TimeoutConfig{DNS: 5},
		Limit:   config.LimitConfig{DNSCacheSize: cacheLimit},
	}, nil)
	defer rBounded.Close()
	rBounded.backend = boundedBackend

	for i := 0; i < 12; i++ {
		req := new(miekgdns.Msg)
		req.SetQuestion(fmt.Sprintf("item-%d.example.com.", i), miekgdns.TypeTXT)
		if _, err := rBounded.ExchangeCached(context.Background(), req); err != nil {
			t.Fatalf("bounded ExchangeCached %d failed: %v", i, err)
		}
	}
	size := rBounded.msgCacheLen()
	if size > cacheLimit {
		t.Fatalf("msgCache size = %d, want <= %d", size, cacheLimit)
	}
}
