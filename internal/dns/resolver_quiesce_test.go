package dns

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	miekgdns "github.com/miekg/dns"
	"github.com/xihale/snirect/internal/config"
)

type blockingFlushBackend struct {
	mu       sync.Mutex
	calls    int
	started  chan struct{}
	release  chan struct{}
	answerIP func(call int) string
}

func (b *blockingFlushBackend) Exchange(m *miekgdns.Msg) (*miekgdns.Msg, string, error) {
	return b.ExchangeContext(context.Background(), m)
}

func (b *blockingFlushBackend) ExchangeContext(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, string, error) {
	b.mu.Lock()
	b.calls++
	call := b.calls
	b.mu.Unlock()

	if call == 1 {
		close(b.started)
		select {
		case <-b.release:
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}

	resp := new(miekgdns.Msg)
	resp.SetReply(m)
	resp.Answer = append(resp.Answer, &miekgdns.A{
		Hdr: miekgdns.RR_Header{
			Name:   m.Question[0].Name,
			Rrtype: miekgdns.TypeA,
			Class:  miekgdns.ClassINET,
			Ttl:    300,
		},
		A: net.ParseIP(b.answerIP(call)).To4(),
	})
	return resp, "mock:53", nil
}

func TestResolver_FlushCache_ClearsPositiveNegativeAutoECSAndForgetsSingleflight(t *testing.T) {
	backend := &blockingFlushBackend{
		started: make(chan struct{}),
		release: make(chan struct{}),
		answerIP: func(call int) string {
			if call == 1 {
				return "198.51.100.1"
			}
			return "198.51.100.2"
		},
	}

	cfg := &config.Config{
		IPv6: false,
		ECS:  "auto",
		Timeout: config.TimeoutConfig{
			DNS: 5,
		},
	}
	r := &Resolver{
		Config:  cfg,
		backend: backend,
	}
	defer r.Close()

	// Seed positive, negative, system, and auto-ECS entries.
	r.setCache("pos.example.com", "203.0.113.10", miekgdns.TypeA, 300)
	r.setNegativeCacheWithRcode("neg.example.com", miekgdns.TypeA, time.Minute, miekgdns.RcodeSuccess)
	r.setCache("sys.example.com", "203.0.113.20", 0, 300)
	_, net4, _ := net.ParseCIDR("198.51.100.0/24")
	_, net6, _ := net.ParseCIDR("2001:db8::/48")
	r.autoECSNetMu.Lock()
	r.autoECSNet4 = net4
	r.autoECSNet6 = net6
	r.autoECSNetMu.Unlock()

	// Start an in-flight lookup for inflight.example.com that blocks in backend.
	type firstResult struct {
		ip  string
		err error
	}
	firstDone := make(chan firstResult, 1)
	go func() {
		ip, err := r.Resolve(context.Background(), "inflight.example.com", nil)
		firstDone <- firstResult{ip: ip, err: err}
	}()

	<-backend.started

	// FlushCache while the first singleflight lookup is active.
	r.FlushCache()

	// The flushed in-flight lookup must be cancelled promptly without waiting
	// for backend.release.
	select {
	case res := <-firstDone:
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("expected flushed in-flight lookup to fail with context.Canceled, got ip=%q err=%v", res.ip, res.err)
		}
	case <-time.After(500 * time.Millisecond):
		close(backend.release)
		t.Fatal("flushed in-flight lookup was not cancelled promptly by FlushCache")
	}

	// Positive, negative, and system cache entries must all be cleared.
	if _, _, ok := r.getCacheEntry("pos.example.com", miekgdns.TypeA); ok {
		t.Fatal("expected positive cache entry to be cleared")
	}
	if _, _, ok := r.getCacheEntry("neg.example.com", miekgdns.TypeA); ok {
		t.Fatal("expected negative cache entry to be cleared")
	}
	if _, _, ok := r.getCacheEntry("sys.example.com", 0); ok {
		t.Fatal("expected system cache entry to be cleared")
	}

	// Auto-ECS entries must be cleared.
	r.autoECSNetMu.RLock()
	ecs4, ecs6 := r.autoECSNet4, r.autoECSNet6
	r.autoECSNetMu.RUnlock()
	if ecs4 != nil || ecs6 != nil {
		t.Fatalf("expected auto-ECS entries to be nil after FlushCache, got v4=%v v6=%v", ecs4, ecs6)
	}

	// Because FlushCache forgot the active singleflight key and rotated the
	// flight epoch, a second Resolve for inflight.example.com must start a new
	// backend query immediately and populate the fresh cache entry.
	ip2, err := r.Resolve(context.Background(), "inflight.example.com", nil)
	if err != nil {
		t.Fatalf("second Resolve after FlushCache failed: %v", err)
	}
	if ip2 != "198.51.100.2" {
		t.Fatalf("expected fresh IP 198.51.100.2, got %q", ip2)
	}
	if cached, ok := r.getCache("inflight.example.com", miekgdns.TypeA); !ok || cached != "198.51.100.2" {
		t.Fatalf("expected fresh cache entry 198.51.100.2, got cached=%q ok=%v", cached, ok)
	}
}

func TestResolver_CloseIdleConnections_CancelsActiveFlightsAndKeepsCache(t *testing.T) {
	var calls atomic.Int32
	var block atomic.Bool
	block.Store(true)
	started := make(chan string, 4)

	backend := &funcContextBackend{
		fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, string, error) {
			calls.Add(1)
			q := m.Question[0]
			if block.Load() {
				started <- q.Name
				<-ctx.Done()
				return nil, "", ctx.Err()
			}
			resp := new(miekgdns.Msg)
			resp.SetReply(m)
			if q.Qtype == miekgdns.TypeTXT {
				resp.Answer = append(resp.Answer, &miekgdns.TXT{
					Hdr: miekgdns.RR_Header{Name: q.Name, Rrtype: miekgdns.TypeTXT, Class: miekgdns.ClassINET, Ttl: 60},
					Txt: []string{"ok"},
				})
			} else {
				resp.Answer = append(resp.Answer, &miekgdns.A{
					Hdr: miekgdns.RR_Header{Name: q.Name, Rrtype: miekgdns.TypeA, Class: miekgdns.ClassINET, Ttl: 60},
					A:   net.ParseIP("198.51.100.9").To4(),
				})
			}
			return resp, "mock:53", nil
		},
	}

	sysStarted := make(chan struct{}, 2)
	r := &Resolver{
		Config:  &config.Config{Timeout: config.TimeoutConfig{DNS: 5}},
		backend: backend,
		systemLookup: func(ctx context.Context, host string) ([]string, error) {
			if block.Load() {
				sysStarted <- struct{}{}
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return []string{"198.51.100.10"}, nil
		},
	}
	defer r.Close()

	// Seed a cached entry that must survive CloseIdleConnections (OnSleep path).
	r.setCache("cached.example.com", "203.0.113.10", miekgdns.TypeA, 300)

	lookupErrCh := make(chan error, 1)
	go func() {
		_, _, _, err := r.LookupRecord(context.Background(), "sleep-a.example.com", miekgdns.TypeA)
		lookupErrCh <- err
	}()

	txtReq := new(miekgdns.Msg)
	txtReq.SetQuestion("sleep-txt.example.com.", miekgdns.TypeTXT)
	exchangeErrCh := make(chan error, 1)
	go func() {
		_, err := r.ExchangeCached(context.Background(), txtReq)
		exchangeErrCh <- err
	}()

	sysErrCh := make(chan error, 1)
	go func() {
		_, err := r.resolveSystem(context.Background(), "sleep-sys.example.com", "sleep-sys.example.com")
		sysErrCh <- err
	}()

	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for backend flight %d/2 to start", i+1)
		}
	}
	select {
	case <-sysStarted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for system flight to start")
	}

	r.CloseIdleConnections()

	for name, ch := range map[string]chan error{
		"LookupRecord":   lookupErrCh,
		"ExchangeCached": exchangeErrCh,
		"resolveSystem":  sysErrCh,
	} {
		select {
		case err := <-ch:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("%s: expected context.Canceled after CloseIdleConnections, got %v", name, err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("%s did not cancel promptly after CloseIdleConnections", name)
		}
	}

	// Cached entry must remain intact after CloseIdleConnections.
	if cached, ok := r.getCache("cached.example.com", miekgdns.TypeA); !ok || cached != "203.0.113.10" {
		t.Fatalf("expected cached entry to survive CloseIdleConnections, got cached=%q ok=%v", cached, ok)
	}

	// Subsequent lookups on the rotated epoch must succeed.
	block.Store(false)
	ip, _, rcode, err := r.LookupRecord(context.Background(), "sleep-a.example.com", miekgdns.TypeA)
	if err != nil || rcode != miekgdns.RcodeSuccess || ip != "198.51.100.9" {
		t.Fatalf("LookupRecord after CloseIdleConnections failed: ip=%q rcode=%d err=%v", ip, rcode, err)
	}
	reply, err := r.ExchangeCached(context.Background(), txtReq)
	if err != nil || reply == nil || len(reply.Answer) == 0 {
		t.Fatalf("ExchangeCached after CloseIdleConnections failed: reply=%v err=%v", reply, err)
	}
	sysIP, err := r.resolveSystem(context.Background(), "sleep-sys.example.com", "sleep-sys.example.com")
	if err != nil || sysIP != "198.51.100.10" {
		t.Fatalf("resolveSystem after CloseIdleConnections failed: ip=%q err=%v", sysIP, err)
	}
}

func TestResolver_Singleflight_CallerCancelKeepsPeerRunning(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var backendCalls atomic.Int32
	var backendCanceled atomic.Bool

	backend := &funcContextBackend{
		fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, string, error) {
			if backendCalls.Add(1) == 1 {
				close(started)
			}
			select {
			case <-release:
			case <-ctx.Done():
				backendCanceled.Store(true)
				return nil, "", ctx.Err()
			}
			resp := new(miekgdns.Msg)
			resp.SetReply(m)
			resp.Answer = append(resp.Answer, &miekgdns.A{
				Hdr: miekgdns.RR_Header{
					Name:   m.Question[0].Name,
					Rrtype: miekgdns.TypeA,
					Class:  miekgdns.ClassINET,
					Ttl:    60,
				},
				A: net.ParseIP("198.51.100.42").To4(),
			})
			return resp, "mock:53", nil
		},
	}

	r := &Resolver{
		Config:  &config.Config{Timeout: config.TimeoutConfig{DNS: 5}},
		backend: backend,
	}
	defer r.Close()

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()

	err1Ch := make(chan error, 1)
	go func() {
		_, _, _, err := r.LookupRecord(ctx1, "shared.example.com", miekgdns.TypeA)
		err1Ch <- err
	}()

	<-started

	type peerResult struct {
		ip  string
		err error
	}
	peerCh := make(chan peerResult, 1)
	go func() {
		ip, _, _, err := r.LookupRecord(context.Background(), "shared.example.com", miekgdns.TypeA)
		peerCh <- peerResult{ip: ip, err: err}
	}()

	// Give peer goroutine time to join the singleflight key.
	time.Sleep(25 * time.Millisecond)

	// Cancelling caller 1 must return context.Canceled to caller 1 without
	// cancelling the shared upstream flight for caller 2.
	cancel1()
	select {
	case err := <-err1Ch:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("caller 1 expected context.Canceled, got %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("caller 1 did not return promptly after cancellation")
	}

	if backendCanceled.Load() {
		t.Fatal("shared singleflight backend was unexpectedly cancelled by individual caller cancel")
	}

	close(release)
	select {
	case res := <-peerCh:
		if res.err != nil || res.ip != "198.51.100.42" {
			t.Fatalf("peer caller failed: ip=%q err=%v", res.ip, res.err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("peer caller did not receive shared result after release")
	}

	if got := backendCalls.Load(); got != 1 {
		t.Fatalf("expected 1 shared backend call, got %d", got)
	}
}

type funcContextBackend struct {
	fn func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, string, error)
}

func (f *funcContextBackend) Exchange(m *miekgdns.Msg) (*miekgdns.Msg, string, error) {
	return f.fn(context.Background(), m)
}

func (f *funcContextBackend) ExchangeContext(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, string, error) {
	return f.fn(ctx, m)
}

type trackingRoundTripper struct {
	base        http.RoundTripper
	closedCount atomic.Int32
}

func (t *trackingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.base.RoundTrip(req)
}

func (t *trackingRoundTripper) CloseIdleConnections() {
	t.closedCount.Add(1)
	if c, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

func TestResolver_CloseIdleConnections_DrainsTCPPoolAndDoHClient(t *testing.T) {
	// 1. Local TCP DNS server.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer rawLn.Close()

	var tcpConns atomic.Int32
	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			tcpConns.Add(1)
			go func(raw net.Conn) {
				dc := &miekgdns.Conn{Conn: raw}
				defer dc.Close()
				for {
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					resp := new(miekgdns.Msg)
					resp.SetReply(req)
					resp.Answer = append(resp.Answer, &miekgdns.A{
						Hdr: miekgdns.RR_Header{
							Name:   req.Question[0].Name,
							Rrtype: miekgdns.TypeA,
							Class:  miekgdns.ClassINET,
							Ttl:    60,
						},
						A: net.ParseIP("192.0.2.10").To4(),
					})
					if err := dc.WriteMsg(resp); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	// 2. Local DoH server.
	dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req miekgdns.Msg
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		if err := req.Unpack(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := new(miekgdns.Msg)
		resp.SetReply(&req)
		resp.Answer = append(resp.Answer, &miekgdns.A{
			Hdr: miekgdns.RR_Header{
				Name:   req.Question[0].Name,
				Rrtype: miekgdns.TypeA,
				Class:  miekgdns.ClassINET,
				Ttl:    60,
			},
			A: net.ParseIP("192.0.2.20").To4(),
		})
		packed, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	}))
	defer dohSrv.Close()

	tcpUp := &dnsUpstream{
		addr:    rawLn.Addr().String(),
		network: "tcp",
		timeout: 2 * time.Second,
	}
	rt := &trackingRoundTripper{base: dohSrv.Client().Transport}
	dohUp := &dohUpstream{
		addr:   dohSrv.URL,
		client: &http.Client{Timeout: 2 * time.Second, Transport: rt},
	}

	r := &Resolver{
		Config:  &config.Config{Timeout: config.TimeoutConfig{DNS: 2}},
		backend: &stdBackend{upstreams: []stdUpstream{tcpUp, dohUp}, timeout: 2 * time.Second},
	}
	defer r.Close()

	// Exercise both upstreams directly so each has an idle pooled connection.
	q := new(miekgdns.Msg)
	q.SetQuestion("pool.example.com.", miekgdns.TypeA)
	q.Id = miekgdns.Id()
	if _, err := tcpUp.Exchange(q); err != nil {
		t.Fatalf("tcpUp.Exchange failed: %v", err)
	}
	if _, err := dohUp.Exchange(q); err != nil {
		t.Fatalf("dohUp.Exchange failed: %v", err)
	}

	tcpUp.poolMu.Lock()
	beforePool := len(tcpUp.pool)
	tcpUp.poolMu.Unlock()
	if beforePool != 1 {
		t.Fatalf("expected 1 pooled TCP conn before CloseIdleConnections, got %d", beforePool)
	}

	// Drain idle connections.
	r.CloseIdleConnections()

	tcpUp.poolMu.Lock()
	afterPool := len(tcpUp.pool)
	closedFlag := tcpUp.closed
	tcpUp.poolMu.Unlock()
	if afterPool != 0 {
		t.Fatalf("expected 0 pooled TCP conns after CloseIdleConnections, got %d", afterPool)
	}
	if closedFlag {
		t.Fatal("CloseIdleConnections must not mark dnsUpstream as closed")
	}
	if got := rt.closedCount.Load(); got != 1 {
		t.Fatalf("expected dohUpstream CloseIdleConnections count=1, got %d", got)
	}

	// Subsequent queries must still succeed on fresh connections.
	if _, err := tcpUp.Exchange(q); err != nil {
		t.Fatalf("tcpUp.Exchange after CloseIdleConnections failed: %v", err)
	}
	if tcpConns.Load() < 2 {
		t.Fatalf("expected fresh TCP dial after CloseIdleConnections, total conns=%d", tcpConns.Load())
	}
	if _, err := dohUp.Exchange(q); err != nil {
		t.Fatalf("dohUp.Exchange after CloseIdleConnections failed: %v", err)
	}
}

func TestResolver_ConcurrentFlushCacheAndCloseIdleConnections(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer rawLn.Close()

	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				dc := &miekgdns.Conn{Conn: raw}
				defer dc.Close()
				for {
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					resp := new(miekgdns.Msg)
					resp.SetReply(req)
					resp.Answer = append(resp.Answer, &miekgdns.A{
						Hdr: miekgdns.RR_Header{
							Name:   req.Question[0].Name,
							Rrtype: miekgdns.TypeA,
							Class:  miekgdns.ClassINET,
							Ttl:    60,
						},
						A: net.ParseIP("192.0.2.55").To4(),
					})
					if err := dc.WriteMsg(resp); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	cfg := &config.Config{
		IPv6: false,
		DNS: config.DNSConfig{
			Nameserver: []string{"tcp://" + rawLn.Addr().String()},
		},
		Timeout: config.TimeoutConfig{DNS: 2},
	}
	r := NewResolver(cfg, nil)
	defer r.Close()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _ = r.Resolve(context.Background(), "race.example.com", nil)
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				r.FlushCache()
				r.CloseIdleConnections()
			}
		}()
	}
	wg.Wait()

	// Resolver must still resolve cleanly after concurrent stress.
	ip, err := r.Resolve(context.Background(), "after-race.example.com", nil)
	if err != nil || ip != "192.0.2.55" {
		t.Fatalf("Resolve after concurrent quiesce failed: ip=%q err=%v", ip, err)
	}
}

func TestResolver_PutMsgCacheEntry_EvictsExpiredAndOldest(t *testing.T) {
	makeMsg := func(name string) *miekgdns.Msg {
		m := new(miekgdns.Msg)
		m.SetQuestion(miekgdns.Fqdn(name), miekgdns.TypeA)
		return m
	}

	t.Run("EvictsExpiredFirst", func(t *testing.T) {
		r := &Resolver{
			Config: &config.Config{
				Limit: config.LimitConfig{DNSCacheSize: 2},
			},
		}
		base := time.Now()
		expiredKey := dnsCacheKey{host: "expired.example.com", qType: miekgdns.TypeA}
		liveKey := dnsCacheKey{host: "live.example.com", qType: miekgdns.TypeA}
		freshKey := dnsCacheKey{host: "fresh.example.com", qType: miekgdns.TypeA}

		r.putMsgCacheEntry(expiredKey, makeMsg(expiredKey.host), base, 5*time.Second)
		r.putMsgCacheEntry(liveKey, makeMsg(liveKey.host), base.Add(time.Second), time.Minute)
		r.putMsgCacheEntry(freshKey, makeMsg(freshKey.host), base.Add(10*time.Second), time.Minute)

		if got := r.msgCacheLen(); got != 2 {
			t.Fatalf("expected 2 entries in msgCache, got %d", got)
		}
		if r.hasMsgCacheEntry(expiredKey) {
			t.Fatal("expected expired entry to be evicted")
		}
		if !r.hasMsgCacheEntry(liveKey) {
			t.Fatal("expected live entry to be retained")
		}
		if !r.hasMsgCacheEntry(freshKey) {
			t.Fatal("expected fresh entry to be present")
		}
	})

	t.Run("EvictsOldestAccessed", func(t *testing.T) {
		r := &Resolver{
			Config: &config.Config{
				Limit: config.LimitConfig{DNSCacheSize: 2},
			},
		}
		base := time.Now()
		oldestKey := dnsCacheKey{host: "oldest.example.com", qType: miekgdns.TypeA}
		newerKey := dnsCacheKey{host: "newer.example.com", qType: miekgdns.TypeA}
		newestKey := dnsCacheKey{host: "newest.example.com", qType: miekgdns.TypeA}
		fourthKey := dnsCacheKey{host: "fourth.example.com", qType: miekgdns.TypeA}

		r.putMsgCacheEntry(oldestKey, makeMsg(oldestKey.host), base, time.Minute)
		r.putMsgCacheEntry(newerKey, makeMsg(newerKey.host), base.Add(2*time.Second), time.Minute)
		r.putMsgCacheEntry(newestKey, makeMsg(newestKey.host), base.Add(4*time.Second), time.Minute)

		if got := r.msgCacheLen(); got != 2 {
			t.Fatalf("expected 2 entries in msgCache, got %d", got)
		}
		if r.hasMsgCacheEntry(oldestKey) {
			t.Fatal("expected oldest entry to be evicted")
		}
		if !r.withMsgCacheEntry(newerKey, func(entry *msgCacheEntry) {
			// Touch newerKey so newestKey becomes the least recently accessed entry.
			entry.lastAccessed.Store(base.Add(5 * time.Second).UnixNano())
		}) {
			t.Fatal("expected newer entry to be retained")
		}

		r.putMsgCacheEntry(fourthKey, makeMsg(fourthKey.host), base.Add(6*time.Second), time.Minute)

		if got := r.msgCacheLen(); got != 2 {
			t.Fatalf("expected 2 entries in msgCache after second eviction, got %d", got)
		}
		if r.hasMsgCacheEntry(newestKey) {
			t.Fatal("expected least recently accessed entry to be evicted")
		}
		if !r.hasMsgCacheEntry(newerKey) {
			t.Fatal("expected recently accessed entry to be retained")
		}
		if !r.hasMsgCacheEntry(fourthKey) {
			t.Fatal("expected fourth entry to be present")
		}
	})
}

func TestTrackedSingleflight_ForgetAllAndRefcountCleanup(t *testing.T) {
	var sf trackedSingleflight

	// Zero-value forgetAll must be a safe no-op.
	sf.forgetAll()

	type sfRes struct {
		val any
		err error
	}

	started1 := make(chan struct{})
	release1 := make(chan struct{})
	res1Ch := make(chan sfRes, 1)
	go func() {
		v, err := sf.do(context.Background(), "example.com", nil, func(flightCtx context.Context) (any, error) {
			close(started1)
			<-release1
			return "v1", nil
		})
		res1Ch <- sfRes{val: v, err: err}
	}()
	<-started1

	sf.mu.Lock()
	f1 := sf.flights["example.com"]
	if f1 == nil || f1.waiters != 1 {
		sf.mu.Unlock()
		close(release1)
		t.Fatalf("expected flight 1 with waiters=1, got %+v", f1)
	}
	sf.mu.Unlock()

	// forgetAll must detach flight 1 so a second flight for the same key starts
	// immediately without blocking on flight 1.
	sf.forgetAll()

	started2 := make(chan struct{})
	canceled2 := make(chan struct{})
	ctx2, cancel2 := context.WithCancel(context.Background())
	res2Ch := make(chan sfRes, 1)
	go func() {
		v, err := sf.do(ctx2, "example.com", nil, func(flightCtx context.Context) (any, error) {
			close(started2)
			<-flightCtx.Done()
			close(canceled2)
			return nil, flightCtx.Err()
		})
		res2Ch <- sfRes{val: v, err: err}
	}()

	select {
	case <-started2:
	case <-time.After(2 * time.Second):
		close(release1)
		cancel2()
		t.Fatal("second flight did not start after forgetAll")
	}

	sf.mu.Lock()
	f2 := sf.flights["example.com"]
	if f2 == nil || f2 == f1 || f2.waiters != 1 {
		sf.mu.Unlock()
		close(release1)
		cancel2()
		t.Fatalf("expected distinct flight 2 with waiters=1, got %+v", f2)
	}
	sf.mu.Unlock()

	// Finishing detached flight 1 must not delete flight 2 from sf.flights.
	close(release1)
	res1 := <-res1Ch
	if res1.err != nil || res1.val != "v1" {
		cancel2()
		t.Fatalf("unexpected flight 1 result: val=%v err=%v", res1.val, res1.err)
	}

	sf.mu.Lock()
	cur := sf.flights["example.com"]
	sf.mu.Unlock()
	if cur != f2 {
		cancel2()
		t.Fatalf("expected flight 2 to remain active after flight 1 completed, got %+v", cur)
	}

	// Cancelling the sole waiter on flight 2 must remove the key and cancel flight 2's context.
	cancel2()
	select {
	case <-canceled2:
	case <-time.After(2 * time.Second):
		t.Fatal("flight 2 context was not cancelled when sole waiter exited")
	}
	res2 := <-res2Ch
	if !errors.Is(res2.err, context.Canceled) {
		t.Fatalf("expected context.Canceled from flight 2, got val=%v err=%v", res2.val, res2.err)
	}

	sf.mu.Lock()
	remaining := len(sf.flights)
	sf.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected flights map to be empty after all flights finished, got %d entries", remaining)
	}
}

func TestResolver_Standard_DualStackCancelsLosingFlightBeforeHedge(t *testing.T) {
	t.Run("AWinsAfter50ms_CancelsStalledAAAAAndSkipsHedge", func(t *testing.T) {
		aaaaStarted := make(chan struct{})
		aaaaCanceled := make(chan struct{})
		var aaaaStartOnce, aaaaCancelOnce sync.Once

		primary := &scriptableUpstream{
			addr: "primary",
			fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
				if m.Question[0].Qtype == miekgdns.TypeA {
					time.Sleep(5 * time.Millisecond)
					return makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.10"}, 300), nil
				}
				aaaaStartOnce.Do(func() { close(aaaaStarted) })
				<-ctx.Done()
				aaaaCancelOnce.Do(func() { close(aaaaCanceled) })
				return nil, ctx.Err()
			},
		}
		secondary := &scriptableUpstream{
			addr: "secondary",
			fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
				if m.Question[0].Qtype == miekgdns.TypeAAAA {
					return makeDNSResponse(miekgdns.TypeAAAA, []string{"2001:db8::99"}, 300), nil
				}
				return makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.99"}, 300), nil
			},
		}

		r := &Resolver{
			Config: &config.Config{
				IPv6:       true,
				Preference: config.PreferenceConfig{Mode: config.IPPreferenceStandard},
				Timeout:    config.TimeoutConfig{DNS: 5},
			},
			backend: &stdBackend{
				upstreams:  []stdUpstream{primary, secondary},
				timeout:    5 * time.Second,
				hedgeDelay: defaultHedgeDelay,
			},
		}
		defer r.Close()

		start := time.Now()
		ip, err := r.Resolve(context.Background(), "slow-v6.example.com", nil)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Resolve failed: %v", err)
		}
		if ip != "192.0.2.10" {
			t.Fatalf("Resolve = %q, want 192.0.2.10", ip)
		}
		if elapsed >= 150*time.Millisecond {
			t.Fatalf("expected IPv4 win around 50ms resolution delay, took %v", elapsed)
		}

		select {
		case <-aaaaStarted:
		case <-time.After(time.Second):
			t.Fatal("expected AAAA lookup to have started")
		}

		select {
		case <-aaaaCanceled:
		case <-time.After(100 * time.Millisecond):
			t.Fatal("stalled AAAA flight was not cancelled promptly after A won")
		}

		// Wait past defaultHedgeDelay (200ms) to confirm secondary hedge fanout never fires.
		time.Sleep(defaultHedgeDelay + 50*time.Millisecond)
		if got := secondary.calls.Load(); got != 0 {
			t.Fatalf("expected 0 secondary hedge calls for abandoned AAAA flight, got %d", got)
		}
		if cachedIP, neg, ok := r.getCacheEntry("slow-v6.example.com", miekgdns.TypeAAAA); ok {
			t.Fatalf("expected cancelled AAAA flight not to be cached, got ip=%q neg=%v", cachedIP, neg)
		}
	})

	t.Run("AAAAWinsImmediately_CancelsStalledAAndSkipsHedge", func(t *testing.T) {
		aStarted := make(chan struct{})
		aCanceled := make(chan struct{})
		var aStartOnce, aCancelOnce sync.Once

		primary := &scriptableUpstream{
			addr: "primary",
			fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
				if m.Question[0].Qtype == miekgdns.TypeA {
					aStartOnce.Do(func() { close(aStarted) })
					<-ctx.Done()
					aCancelOnce.Do(func() { close(aCanceled) })
					return nil, ctx.Err()
				}
				// Ensure A is actively in-flight before AAAA wins so cancellation is exercised.
				select {
				case <-aStarted:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return makeDNSResponse(miekgdns.TypeAAAA, []string{"2001:db8::10"}, 300), nil
			},
		}
		secondary := &scriptableUpstream{
			addr: "secondary",
			fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
				return makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.99"}, 300), nil
			},
		}

		r := &Resolver{
			Config: &config.Config{
				IPv6:       true,
				Preference: config.PreferenceConfig{Mode: config.IPPreferenceStandard},
				Timeout:    config.TimeoutConfig{DNS: 5},
			},
			backend: &stdBackend{
				upstreams:  []stdUpstream{primary, secondary},
				timeout:    5 * time.Second,
				hedgeDelay: defaultHedgeDelay,
			},
		}
		defer r.Close()

		ip, err := r.Resolve(context.Background(), "fast-v6.example.com", nil)
		if err != nil {
			t.Fatalf("Resolve failed: %v", err)
		}
		if ip != "2001:db8::10" {
			t.Fatalf("Resolve = %q, want 2001:db8::10", ip)
		}

		select {
		case <-aCanceled:
		case <-time.After(100 * time.Millisecond):
			t.Fatal("stalled A flight was not cancelled promptly after AAAA won")
		}

		// Wait past defaultHedgeDelay (200ms) to confirm secondary hedge fanout never fires.
		time.Sleep(defaultHedgeDelay + 50*time.Millisecond)
		if got := secondary.calls.Load(); got != 0 {
			t.Fatalf("expected 0 secondary hedge calls for abandoned A flight, got %d", got)
		}
		if cachedIP, neg, ok := r.getCacheEntry("fast-v6.example.com", miekgdns.TypeA); ok {
			t.Fatalf("expected cancelled A flight not to be cached, got ip=%q neg=%v", cachedIP, neg)
		}
	})
}

func TestResolver_Standard_DualStackCancelKeepsPeerWaiterAlive(t *testing.T) {
	aaaaStarted := make(chan struct{})
	aaaaRelease := make(chan struct{})
	var aaaaCalls atomic.Int32
	var aaaaCanceled atomic.Bool

	backend := &funcContextBackend{
		fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, string, error) {
			if m.Question[0].Qtype == miekgdns.TypeA {
				return makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.42"}, 300), "mock:53", nil
			}
			if aaaaCalls.Add(1) == 1 {
				close(aaaaStarted)
			}
			select {
			case <-aaaaRelease:
				return makeDNSResponse(miekgdns.TypeAAAA, []string{"2001:db8::42"}, 300), "mock:53", nil
			case <-ctx.Done():
				aaaaCanceled.Store(true)
				return nil, "", ctx.Err()
			}
		},
	}

	r := &Resolver{
		Config: &config.Config{
			IPv6:       true,
			Preference: config.PreferenceConfig{Mode: config.IPPreferenceStandard},
			Timeout:    config.TimeoutConfig{DNS: 5},
		},
		backend: backend,
	}
	defer r.Close()

	type peerRes struct {
		ip  string
		err error
	}
	peerCh := make(chan peerRes, 1)
	go func() {
		ip, _, _, err := r.LookupRecord(context.Background(), "shared-v6.example.com", miekgdns.TypeAAAA)
		peerCh <- peerRes{ip: ip, err: err}
	}()

	<-aaaaStarted

	// Dual-stack Resolve joins the in-flight AAAA key, wins with A after 50ms,
	// and cancels its AAAA child context. The peer LookupRecord must still receive
	// the shared AAAA result without cancelling or duplicating the upstream query.
	ip, err := r.Resolve(context.Background(), "shared-v6.example.com", nil)
	if err != nil || ip != "192.0.2.42" {
		close(aaaaRelease)
		t.Fatalf("Resolve = (%q, %v), want (192.0.2.42, nil)", ip, err)
	}

	if aaaaCanceled.Load() {
		close(aaaaRelease)
		t.Fatal("shared AAAA flight was cancelled while peer waiter remained active")
	}

	close(aaaaRelease)
	select {
	case res := <-peerCh:
		if res.err != nil || res.ip != "2001:db8::42" {
			t.Fatalf("peer LookupRecord = (%q, %v), want (2001:db8::42, nil)", res.ip, res.err)
		}
	case <-time.After(time.Second):
		t.Fatal("peer LookupRecord did not receive shared AAAA result")
	}

	if got := aaaaCalls.Load(); got != 1 {
		t.Fatalf("expected 1 shared AAAA backend call, got %d", got)
	}
}

func TestResolver_Singleflight_AllWaitersCancelAbortsAcrossPaths(t *testing.T) {
	t.Run("LookupRecord", func(t *testing.T) {
		started := make(chan struct{})
		canceled := make(chan struct{})
		backend := &funcContextBackend{
			fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, string, error) {
				close(started)
				<-ctx.Done()
				close(canceled)
				return nil, "", ctx.Err()
			},
		}
		r := &Resolver{
			Config:  &config.Config{Timeout: config.TimeoutConfig{DNS: 5}},
			backend: backend,
		}
		defer r.Close()

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, _, _, err := r.LookupRecord(ctx, "cancel-lookup.example.com", miekgdns.TypeA)
			errCh <- err
		}()
		<-started
		cancel()

		select {
		case err := <-errCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled, got %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("LookupRecord did not return promptly after cancel")
		}
		select {
		case <-canceled:
		case <-time.After(time.Second):
			t.Fatal("LookupRecord flight context was not cancelled when sole waiter exited")
		}
		if ip, neg, ok := r.getCacheEntry("cancel-lookup.example.com", miekgdns.TypeA); ok {
			t.Fatalf("expected cancelled lookup not to be cached, got ip=%q neg=%v", ip, neg)
		}
	})

	t.Run("ExchangeCached", func(t *testing.T) {
		started := make(chan struct{})
		canceled := make(chan struct{})
		backend := &funcContextBackend{
			fn: func(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, string, error) {
				close(started)
				<-ctx.Done()
				close(canceled)
				return nil, "", ctx.Err()
			},
		}
		r := &Resolver{
			Config:  &config.Config{Timeout: config.TimeoutConfig{DNS: 5}},
			backend: backend,
		}
		defer r.Close()

		req := new(miekgdns.Msg)
		req.SetQuestion("cancel-msg.example.com.", miekgdns.TypeTXT)
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := r.ExchangeCached(ctx, req)
			errCh <- err
		}()
		<-started
		cancel()

		select {
		case err := <-errCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled, got %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("ExchangeCached did not return promptly after cancel")
		}
		select {
		case <-canceled:
		case <-time.After(time.Second):
			t.Fatal("ExchangeCached flight context was not cancelled when sole waiter exited")
		}
		if r.hasMsgCacheEntry(dnsCacheKey{host: "cancel-msg.example.com", qType: miekgdns.TypeTXT}) {
			t.Fatal("expected cancelled ExchangeCached flight not to be cached")
		}
	})

	t.Run("resolveSystem", func(t *testing.T) {
		started := make(chan struct{})
		canceled := make(chan struct{})
		r := &Resolver{
			Config: &config.Config{Timeout: config.TimeoutConfig{DNS: 5}},
			systemLookup: func(ctx context.Context, host string) ([]string, error) {
				close(started)
				<-ctx.Done()
				close(canceled)
				return nil, ctx.Err()
			},
		}
		defer r.Close()

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := r.resolveSystem(ctx, "cancel-sys.example.com", "cancel-sys.example.com")
			errCh <- err
		}()
		<-started
		cancel()

		select {
		case err := <-errCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled, got %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("resolveSystem did not return promptly after cancel")
		}
		select {
		case <-canceled:
		case <-time.After(time.Second):
			t.Fatal("resolveSystem flight context was not cancelled when sole waiter exited")
		}
		if ip, neg, ok := r.getCacheEntry("cancel-sys.example.com", 0); ok {
			t.Fatalf("expected cancelled resolveSystem flight not to be cached, got ip=%q neg=%v", ip, neg)
		}
	})
}
