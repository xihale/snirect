package dns

import (
	"context"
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
		cache:   make(map[dnsCacheKey]*cacheEntry),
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
	firstDone := make(chan string, 1)
	go func() {
		ip, err := r.Resolve(context.Background(), "inflight.example.com", nil)
		if err == nil {
			firstDone <- ip
		} else {
			firstDone <- ""
		}
	}()

	<-backend.started

	// FlushCache while the first singleflight lookup is active.
	r.FlushCache()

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

	// Because FlushCache forgot the active singleflight key, a second Resolve
	// for inflight.example.com must start a new backend query immediately and
	// return the fresh IP without waiting for call 1.
	ip2, err := r.Resolve(context.Background(), "inflight.example.com", nil)
	if err != nil {
		t.Fatalf("second Resolve after FlushCache failed: %v", err)
	}
	if ip2 != "198.51.100.2" {
		t.Fatalf("expected fresh IP 198.51.100.2, got %q", ip2)
	}

	// Release the stale first lookup and ensure it does not overwrite the fresh cache entry.
	close(backend.release)
	if ip1 := <-firstDone; ip1 != "198.51.100.1" {
		t.Fatalf("unexpected first lookup result: %q", ip1)
	}
	if cached, ok := r.getCache("inflight.example.com", miekgdns.TypeA); !ok || cached != "198.51.100.2" {
		t.Fatalf("stale in-flight lookup overwrote cache: cached=%q ok=%v", cached, ok)
	}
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
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		cache:   make(map[dnsCacheKey]*cacheEntry),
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

		r.cacheMu.RLock()
		defer r.cacheMu.RUnlock()
		if len(r.msgCache) != 2 {
			t.Fatalf("expected 2 entries in msgCache, got %d", len(r.msgCache))
		}
		if _, ok := r.msgCache[expiredKey]; ok {
			t.Fatal("expected expired entry to be evicted")
		}
		if _, ok := r.msgCache[liveKey]; !ok {
			t.Fatal("expected live entry to be retained")
		}
		if _, ok := r.msgCache[freshKey]; !ok {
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

		r.cacheMu.RLock()
		if len(r.msgCache) != 2 {
			r.cacheMu.RUnlock()
			t.Fatalf("expected 2 entries in msgCache, got %d", len(r.msgCache))
		}
		if _, ok := r.msgCache[oldestKey]; ok {
			r.cacheMu.RUnlock()
			t.Fatal("expected oldest entry to be evicted")
		}
		if entry, ok := r.msgCache[newerKey]; !ok {
			r.cacheMu.RUnlock()
			t.Fatal("expected newer entry to be retained")
		} else {
			// Touch newerKey so newestKey becomes the least recently accessed entry.
			entry.lastAccessed.Store(base.Add(5 * time.Second).UnixNano())
		}
		r.cacheMu.RUnlock()

		r.putMsgCacheEntry(fourthKey, makeMsg(fourthKey.host), base.Add(6*time.Second), time.Minute)

		r.cacheMu.RLock()
		defer r.cacheMu.RUnlock()
		if len(r.msgCache) != 2 {
			t.Fatalf("expected 2 entries in msgCache after second eviction, got %d", len(r.msgCache))
		}
		if _, ok := r.msgCache[newestKey]; ok {
			t.Fatal("expected least recently accessed entry to be evicted")
		}
		if _, ok := r.msgCache[newerKey]; !ok {
			t.Fatal("expected recently accessed entry to be retained")
		}
		if _, ok := r.msgCache[fourthKey]; !ok {
			t.Fatal("expected fourth entry to be present")
		}
	})
}

func TestTrackedSingleflight_ForgetAllAndRefcountCleanup(t *testing.T) {
	var sf trackedSingleflight

	// Zero-value forgetAll must be a safe no-op.
	sf.forgetAll()

	started1 := make(chan struct{})
	release1 := make(chan struct{})
	ch1 := sf.doChan("example.com", func() (any, error) {
		close(started1)
		<-release1
		return "v1", nil
	})
	<-started1

	sf.mu.Lock()
	if got := sf.active["example.com"]; got != 1 {
		sf.mu.Unlock()
		t.Fatalf("expected active refcount 1, got %d", got)
	}
	sf.mu.Unlock()

	// forgetAll must snapshot and release mu before calling Forget so a second
	// flight for the same key starts immediately without blocking on flight 1.
	sf.forgetAll()

	started2 := make(chan struct{})
	release2 := make(chan struct{})
	ch2 := sf.doChan("example.com", func() (any, error) {
		close(started2)
		<-release2
		return "v2", nil
	})

	select {
	case <-started2:
	case <-time.After(2 * time.Second):
		close(release1)
		close(release2)
		t.Fatal("second flight did not start after forgetAll")
	}

	sf.mu.Lock()
	if got := sf.active["example.com"]; got != 2 {
		sf.mu.Unlock()
		close(release1)
		close(release2)
		t.Fatalf("expected overlapping active refcount 2, got %d", got)
	}
	sf.mu.Unlock()

	close(release1)
	res1 := <-ch1
	if res1.Err != nil || res1.Val != "v1" {
		close(release2)
		t.Fatalf("unexpected flight 1 result: val=%v err=%v", res1.Val, res1.Err)
	}

	sf.mu.Lock()
	if got := sf.active["example.com"]; got != 1 {
		sf.mu.Unlock()
		close(release2)
		t.Fatalf("expected active refcount 1 after flight 1 completed, got %d", got)
	}
	sf.mu.Unlock()

	close(release2)
	res2 := <-ch2
	if res2.Err != nil || res2.Val != "v2" {
		t.Fatalf("unexpected flight 2 result: val=%v err=%v", res2.Val, res2.Err)
	}

	sf.mu.Lock()
	remaining := len(sf.active)
	sf.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected active map to be empty after all flights finished, got %d entries", remaining)
	}
}
