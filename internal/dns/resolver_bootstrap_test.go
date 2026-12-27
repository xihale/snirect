package dns

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	miekgdns "github.com/miekg/dns"
	"github.com/xihale/snirect/internal/config"
	ruleslib "github.com/xihale/snirect/internal/rules"
)

func TestEnsureHostPort(t *testing.T) {
	cases := []struct {
		in, port, want string
	}{
		{"223.5.5.5", "853", "223.5.5.5:853"},
		{"223.5.5.5:853", "853", "223.5.5.5:853"},
		{"[2001:db8::1]", "853", "[2001:db8::1]:853"},
		{"[2001:db8::1]:853", "853", "[2001:db8::1]:853"},
		{"dns.google", "853", "dns.google:853"},
		{"dns.google:853", "853", "dns.google:853"},
	}
	for _, tc := range cases {
		got := ensureHostPort(tc.in, tc.port)
		if got != tc.want {
			t.Errorf("ensureHostPort(%q, %q) = %q, want %q", tc.in, tc.port, got, tc.want)
		}
	}
}

func TestIsHostnameEndpoint(t *testing.T) {
	hostnames := []string{
		"https://dnschina1.soraharu.com/dns-query",
		"https://dns.google/dns-query",
		"tls://dns.google",
		"tls://dns.google:853",
		"tcp://dns.google",
		"tcp://dns.google:53",
		"TCP://dns.google",
		"udp://dns.google",
		"udp://dns.google:53",
		"dns.google",
	}
	for _, ns := range hostnames {
		if !IsHostnameEndpoint(ns) {
			t.Errorf("IsHostnameEndpoint(%q) = false, want true", ns)
		}
	}
	literals := []string{
		"tls://223.5.5.5",
		"tls://223.5.5.5:853",
		"https://1.1.1.1/dns-query",
		"https://[::1]/dns-query",
		"https://[2606:4700:4700::1111]/dns-query",
		"1.1.1.1",
		"1.1.1.1:53",
		"tcp://1.1.1.1:53",
		"TCP://8.8.8.8",
		"udp://8.8.8.8:53",
	}
	for _, ns := range literals {
		if IsHostnameEndpoint(ns) {
			t.Errorf("IsHostnameEndpoint(%q) = true, want false", ns)
		}
	}
}

func TestNewBackend_TlsDefaultPort(t *testing.T) {
	cfg := &config.Config{
		DNS:     config.DNSConfig{Nameserver: []string{"tls://223.5.5.5"}},
		Timeout: config.TimeoutConfig{DNS: 5},
	}
	b := newBackend(cfg, ruleslib.NewRules(), nil)
	std, ok := b.(*stdBackend)
	if !ok || len(std.upstreams) != 1 {
		t.Fatalf("expected 1 upstream, got %T %#v", b, b)
	}
	up, ok := std.upstreams[0].(*dnsUpstream)
	if !ok {
		t.Fatalf("expected *dnsUpstream, got %T", std.upstreams[0])
	}
	if up.addr != "223.5.5.5:853" {
		t.Errorf("tls default port: addr = %q, want 223.5.5.5:853", up.addr)
	}
}

func TestNewBackend_HostnameUpstreamWithBootstrap(t *testing.T) {
	cfg := &config.Config{
		DNS: config.DNSConfig{
			Nameserver:   []string{"https://dnschina1.soraharu.com/dns-query", "tls://223.5.5.5"},
			BootstrapDNS: []string{"tls://223.5.5.5"},
		},
		Timeout: config.TimeoutConfig{DNS: 5},
	}
	b := newBackend(cfg, ruleslib.NewRules(), nil)
	if b == nil {
		t.Fatal("expected backend when hostname DoH is paired with IP-literal bootstrap")
	}
	std := b.(*stdBackend)
	if len(std.upstreams) != 2 {
		t.Fatalf("expected 2 upstreams, got %d", len(std.upstreams))
	}
	doh, ok := std.upstreams[0].(*dohUpstream)
	if !ok {
		t.Fatalf("upstream 0: expected *dohUpstream, got %T", std.upstreams[0])
	}
	if doh.addr != "https://dnschina1.soraharu.com/dns-query" {
		t.Errorf("DoH URL rewritten: %q", doh.addr)
	}
}

func TestNewBootstrapResolver_SkipsHostname(t *testing.T) {
	// A hostname-only bootstrap list cannot resolve itself.
	resolve, closer := newBootstrapResolver([]string{"https://dns.google/dns-query"}, 5e9, nil)
	if resolve != nil || closer != nil {
		t.Fatalf("expected nil resolver and closer when every bootstrap entry is a hostname, got resolve=%v closer=%v", resolve != nil, closer)
	}
	resolve, closer = newBootstrapResolver([]string{"tls://223.5.5.5"}, 5e9, nil)
	if resolve == nil || closer == nil {
		t.Fatalf("expected non-nil resolver and closer for IP-literal bootstrap, got resolve=%v closer=%v", resolve != nil, closer)
	}
	if err := closer.Close(); err != nil {
		t.Fatalf("closer.Close: %v", err)
	}
}

func TestStdBackend_CloseClosesBootstrap(t *testing.T) {
	cfg := &config.Config{
		DNS: config.DNSConfig{
			Nameserver:   []string{"https://dns.google/dns-query"},
			BootstrapDNS: []string{"tcp://127.0.0.1:5353"},
		},
		Timeout: config.TimeoutConfig{DNS: 5},
	}
	b := newBackend(cfg, ruleslib.NewRules(), nil)
	std, ok := b.(*stdBackend)
	if !ok {
		t.Fatalf("expected *stdBackend, got %T", b)
	}
	if std.bootstrap == nil {
		t.Fatal("expected stdBackend.bootstrap to be set")
	}
	bootBackend := std.bootstrap.backend
	if bootBackend == nil || len(bootBackend.upstreams) != 1 {
		t.Fatalf("expected bootstrap backend with 1 upstream, got %#v", bootBackend)
	}
	bootUpstream, ok := bootBackend.upstreams[0].(*dnsUpstream)
	if !ok {
		t.Fatalf("expected bootstrap *dnsUpstream, got %T", bootBackend.upstreams[0])
	}

	c1, c2 := net.Pipe()
	defer c2.Close()
	bootUpstream.putPooledConn("127.0.0.1:5353", &miekgdns.Conn{Conn: c1})

	if err := std.Close(); err != nil {
		t.Fatalf("std.Close: %v", err)
	}

	bootUpstream.poolMu.Lock()
	closed := bootUpstream.closed
	poolLen := len(bootUpstream.pool)
	timerNil := bootUpstream.idleTimer == nil
	bootUpstream.poolMu.Unlock()
	if !closed || poolLen != 0 || !timerNil {
		t.Fatalf("expected bootstrap upstream closed with empty pool and nil timer, got closed=%v poolLen=%d timerNil=%v", closed, poolLen, timerNil)
	}

	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected bootstrap pooled connection to be closed by stdBackend.Close")
	}

	// Empty nameservers with valid bootstrap should return nil and close bootstrap cleanly.
	emptyCfg := &config.Config{
		DNS: config.DNSConfig{
			BootstrapDNS: []string{"tcp://127.0.0.1:5353"},
		},
		Timeout: config.TimeoutConfig{DNS: 5},
	}
	if nb := newBackend(emptyCfg, ruleslib.NewRules(), nil); nb != nil {
		t.Fatalf("expected nil backend when no nameservers are configured, got %T", nb)
	}
}

func TestResolver_FlushCache_EvictsBootstrapCache(t *testing.T) {
	// 1. Local UDP bootstrap DNS server returning 127.0.0.1 for doh.bootstrap.test.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp bootstrap: %v", err)
	}
	var bootQueries atomic.Int32
	bootStarted := make(chan struct{})
	bootSrv := &miekgdns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(bootStarted) },
		Handler: miekgdns.HandlerFunc(func(w miekgdns.ResponseWriter, req *miekgdns.Msg) {
			bootQueries.Add(1)
			resp := new(miekgdns.Msg)
			resp.SetReply(req)
			resp.Answer = append(resp.Answer, &miekgdns.A{
				Hdr: miekgdns.RR_Header{
					Name:   req.Question[0].Name,
					Rrtype: miekgdns.TypeA,
					Class:  miekgdns.ClassINET,
					Ttl:    300,
				},
				A: net.ParseIP("127.0.0.1").To4(),
			})
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = bootSrv.ActivateAndServe() }()
	<-bootStarted
	defer bootSrv.Shutdown()

	// 2. Local HTTPS DoH server answering target queries.
	dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var q miekgdns.Msg
		if err := q.Unpack(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := new(miekgdns.Msg)
		resp.SetReply(&q)
		resp.Answer = append(resp.Answer, &miekgdns.A{
			Hdr: miekgdns.RR_Header{
				Name:   q.Question[0].Name,
				Rrtype: miekgdns.TypeA,
				Class:  miekgdns.ClassINET,
				Ttl:    300,
			},
			A: net.ParseIP("198.51.100.42").To4(),
		})
		packed, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	}))
	defer dohSrv.Close()

	_, dohPort, err := net.SplitHostPort(dohSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split doh addr: %v", err)
	}

	cfg := &config.Config{
		IPv6: false,
		DNS: config.DNSConfig{
			Nameserver:   []string{"https://doh.bootstrap.test:" + dohPort + "/dns-query"},
			BootstrapDNS: []string{"udp://" + pc.LocalAddr().String()},
		},
		Timeout: config.TimeoutConfig{DNS: 3},
	}
	r := NewResolver(cfg, nil)
	defer r.Close()

	// Allow the test TLS server's self-signed certificate on the DoH transport.
	std := r.backend.(*stdBackend)
	dohUp := std.upstreams[0].(*dohUpstream)
	dohUp.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	// First lookup populates both the bootstrap cache and main DNS cache.
	ip, err := r.Resolve(context.Background(), "one.example.test", nil)
	if err != nil || ip != "198.51.100.42" {
		t.Fatalf("first Resolve failed: ip=%q err=%v", ip, err)
	}
	if got := bootQueries.Load(); got != 1 {
		t.Fatalf("expected 1 bootstrap query after initial resolve, got %d", got)
	}

	// Draining idle connections without flushing cache should reuse the cached
	// bootstrap IP when dialing a new DoH connection for another host.
	r.CloseIdleConnections()
	ip, err = r.Resolve(context.Background(), "two.example.test", nil)
	if err != nil || ip != "198.51.100.42" {
		t.Fatalf("second Resolve failed: ip=%q err=%v", ip, err)
	}
	if got := bootQueries.Load(); got != 1 {
		t.Fatalf("expected bootstrap cache hit (1 query) before FlushCache, got %d", got)
	}

	// Closing idle connections and flushing cache must evict the bootstrap cache
	// so the next DoH dial queries the bootstrap server again.
	r.CloseIdleConnections()
	r.FlushCache()

	ip, err = r.Resolve(context.Background(), "three.example.test", nil)
	if err != nil || ip != "198.51.100.42" {
		t.Fatalf("third Resolve after FlushCache failed: ip=%q err=%v", ip, err)
	}
	if got := bootQueries.Load(); got != 2 {
		t.Fatalf("expected 2 bootstrap queries after FlushCache, got %d", got)
	}
}

func TestBootstrapResolver_FlushCache_ForgetsActiveSingleflight(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32

	up := &blockingBootstrapUpstream{
		started: started,
		release: release,
		calls:   &calls,
	}
	br := &bootstrapResolver{
		backend: &stdBackend{upstreams: []stdUpstream{up}, timeout: 2 * time.Second},
		cache:   make(map[string]bootstrapCacheEntry),
	}

	firstDone := make(chan string, 1)
	go func() {
		ip, err := br.Resolve(context.Background(), "sf.bootstrap.test")
		if err != nil {
			firstDone <- ""
			return
		}
		firstDone <- ip
	}()

	<-started
	br.FlushCache()

	// Second lookup must not block on the forgotten first singleflight call.
	ip2, err := br.Resolve(context.Background(), "sf.bootstrap.test")
	if err != nil {
		t.Fatalf("second Resolve after FlushCache failed: %v", err)
	}
	if ip2 != "198.51.100.2" {
		t.Fatalf("expected fresh bootstrap IP 198.51.100.2, got %q", ip2)
	}

	close(release)
	if ip1 := <-firstDone; ip1 != "198.51.100.1" {
		t.Fatalf("unexpected first bootstrap result: %q", ip1)
	}

	// Stale first lookup must not overwrite the fresh cached IP.
	ip3, err := br.Resolve(context.Background(), "sf.bootstrap.test")
	if err != nil || ip3 != "198.51.100.2" {
		t.Fatalf("stale in-flight bootstrap lookup overwrote cache: ip=%q err=%v", ip3, err)
	}
}

type blockingBootstrapUpstream struct {
	mu      sync.Mutex
	started chan struct{}
	release chan struct{}
	calls   *atomic.Int32
}

func (u *blockingBootstrapUpstream) Address() string { return "mock-bootstrap:53" }

func (u *blockingBootstrapUpstream) Exchange(m *miekgdns.Msg) (*miekgdns.Msg, error) {
	call := u.calls.Add(1)
	ip := "198.51.100.2"
	if call == 1 {
		ip = "198.51.100.1"
		u.mu.Lock()
		select {
		case <-u.started:
		default:
			close(u.started)
		}
		u.mu.Unlock()
		<-u.release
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
		A: net.ParseIP(ip).To4(),
	})
	return resp, nil
}

type ctxBlockingBootstrapUpstream struct {
	addr       string
	calls      atomic.Int32
	started    chan struct{}
	canceled   chan struct{}
	release    chan struct{}
	ip         string
	startOnce  sync.Once
	cancelOnce sync.Once
	onCall     func(call int32, ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error)
}

func (u *ctxBlockingBootstrapUpstream) Address() string {
	if u.addr != "" {
		return u.addr
	}
	return "mock-ctx-bootstrap:53"
}

func (u *ctxBlockingBootstrapUpstream) Exchange(m *miekgdns.Msg) (*miekgdns.Msg, error) {
	return u.ExchangeContext(context.Background(), m)
}

func (u *ctxBlockingBootstrapUpstream) ExchangeContext(ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
	call := u.calls.Add(1)
	if u.onCall != nil {
		return u.onCall(call, ctx, m)
	}
	u.startOnce.Do(func() {
		if u.started != nil {
			close(u.started)
		}
	})
	select {
	case <-ctx.Done():
		u.cancelOnce.Do(func() {
			if u.canceled != nil {
				close(u.canceled)
			}
		})
		return nil, ctx.Err()
	case <-u.release:
		return makeBootstrapAResponse(m, u.ip), nil
	}
}

func makeBootstrapAResponse(m *miekgdns.Msg, ip string) *miekgdns.Msg {
	resp := new(miekgdns.Msg)
	resp.SetReply(m)
	resp.Answer = append(resp.Answer, &miekgdns.A{
		Hdr: miekgdns.RR_Header{
			Name:   m.Question[0].Name,
			Rrtype: miekgdns.TypeA,
			Class:  miekgdns.ClassINET,
			Ttl:    300,
		},
		A: net.ParseIP(ip).To4(),
	})
	return resp
}

func TestDialResolved_CancelsBootstrapFlight(t *testing.T) {
	up := &ctxBlockingBootstrapUpstream{
		started:  make(chan struct{}),
		canceled: make(chan struct{}),
		release:  make(chan struct{}),
		ip:       "198.51.100.10",
	}
	br := &bootstrapResolver{
		backend: &stdBackend{upstreams: []stdUpstream{up}, timeout: 5 * time.Second},
		cache:   make(map[string]bootstrapCacheEntry),
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		conn, err := dialResolved(ctx, "tcp", "doh.cancel.test:443", nil, br.Resolve, 5*time.Second)
		if conn != nil {
			_ = conn.Close()
		}
		errCh <- err
	}()

	select {
	case <-up.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for bootstrap lookup to start")
	}

	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from dialResolved, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dialResolved did not abort promptly after context cancellation")
	}

	select {
	case <-up.canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("bootstrap upstream context was not cancelled after dialResolved caller cancelled")
	}
}

func TestDNSUpstream_ExchangeContext_CancelsBootstrapFlight(t *testing.T) {
	up := &ctxBlockingBootstrapUpstream{
		started:  make(chan struct{}),
		canceled: make(chan struct{}),
		release:  make(chan struct{}),
		ip:       "198.51.100.11",
	}
	br := &bootstrapResolver{
		backend: &stdBackend{upstreams: []stdUpstream{up}, timeout: 5 * time.Second},
		cache:   make(map[string]bootstrapCacheEntry),
	}

	dnsUp := &dnsUpstream{
		addr:    "dot.cancel.test:853",
		network: "tcp-tls",
		timeout: 5 * time.Second,
		resolve: br.Resolve,
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		q := new(miekgdns.Msg)
		q.SetQuestion("example.com.", miekgdns.TypeA)
		_, err := dnsUp.ExchangeContext(ctx, q)
		errCh <- err
	}()

	select {
	case <-up.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for bootstrap lookup to start")
	}

	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from dnsUpstream.ExchangeContext, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dnsUpstream.ExchangeContext did not abort promptly after context cancellation")
	}

	select {
	case <-up.canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("bootstrap upstream context was not cancelled after ExchangeContext caller cancelled")
	}
}

func TestBootstrapResolver_CoalescedPeerPreservedOnSingleCancel(t *testing.T) {
	up := &ctxBlockingBootstrapUpstream{
		started:  make(chan struct{}),
		canceled: make(chan struct{}),
		release:  make(chan struct{}),
		ip:       "198.51.100.12",
	}
	br := &bootstrapResolver{
		backend: &stdBackend{upstreams: []stdUpstream{up}, timeout: 5 * time.Second},
		cache:   make(map[string]bootstrapCacheEntry),
	}

	ctxA, cancelA := context.WithCancel(context.Background())
	errChA := make(chan error, 1)
	go func() {
		_, err := br.Resolve(ctxA, "coalesce.bootstrap.test")
		errChA <- err
	}()

	select {
	case <-up.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for bootstrap lookup to start")
	}

	type resolveResult struct {
		ip  string
		err error
	}
	resChB := make(chan resolveResult, 1)
	go func() {
		ip, err := br.Resolve(context.Background(), "coalesce.bootstrap.test")
		resChB <- resolveResult{ip: ip, err: err}
	}()

	// Wait until caller B has joined the active flight.
	deadline := time.Now().Add(2 * time.Second)
	for {
		br.mu.Lock()
		f := br.flights["coalesce.bootstrap.test"]
		waiters := 0
		if f != nil {
			waiters = f.waiters
		}
		br.mu.Unlock()
		if waiters == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for coalesced peer to join flight (waiters=%d)", waiters)
		}
		time.Sleep(time.Millisecond)
	}

	// Cancel caller A only; the shared flight must stay alive for caller B.
	cancelA()

	select {
	case err := <-errChA:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected caller A to get context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("caller A did not return promptly after cancellation")
	}

	select {
	case <-up.canceled:
		t.Fatal("shared bootstrap flight was cancelled while caller B was still waiting")
	default:
	}

	close(up.release)

	select {
	case resB := <-resChB:
		if resB.err != nil || resB.ip != "198.51.100.12" {
			t.Fatalf("expected caller B to succeed with 198.51.100.12, got ip=%q err=%v", resB.ip, resB.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("caller B did not complete after releasing bootstrap upstream")
	}

	if got := up.calls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced bootstrap query, got %d", got)
	}
}

func TestBootstrapResolver_CancellationPreventsSecondaryHedge(t *testing.T) {
	primary := &ctxBlockingBootstrapUpstream{
		addr:     "primary-bootstrap:53",
		started:  make(chan struct{}),
		canceled: make(chan struct{}),
		release:  make(chan struct{}),
		ip:       "198.51.100.13",
	}
	secondary := &ctxBlockingBootstrapUpstream{
		addr: "secondary-bootstrap:53",
		onCall: func(_ int32, _ context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
			return makeBootstrapAResponse(m, "198.51.100.14"), nil
		},
	}

	br := &bootstrapResolver{
		backend: &stdBackend{
			upstreams:  []stdUpstream{primary, secondary},
			timeout:    5 * time.Second,
			hedgeDelay: 60 * time.Millisecond,
		},
		cache: make(map[string]bootstrapCacheEntry),
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := br.Resolve(ctx, "hedge.bootstrap.test")
		errCh <- err
	}()

	select {
	case <-primary.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for primary bootstrap lookup to start")
	}

	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Resolve did not return promptly after cancellation")
	}

	select {
	case <-primary.canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("primary bootstrap upstream was not cancelled")
	}

	// Wait past hedgeDelay to confirm no secondary hedge dial is launched.
	time.Sleep(120 * time.Millisecond)
	if got := secondary.calls.Load(); got != 0 {
		t.Fatalf("expected 0 secondary hedge calls after cancellation, got %d", got)
	}
}

func TestBootstrapResolver_FlushCache_CancelsActiveFlight(t *testing.T) {
	started := make(chan struct{})
	canceled := make(chan struct{})
	up := &ctxBlockingBootstrapUpstream{
		onCall: func(call int32, ctx context.Context, m *miekgdns.Msg) (*miekgdns.Msg, error) {
			if call == 1 {
				close(started)
				<-ctx.Done()
				close(canceled)
				return nil, ctx.Err()
			}
			return makeBootstrapAResponse(m, "198.51.100.20"), nil
		},
	}

	br := &bootstrapResolver{
		backend: &stdBackend{upstreams: []stdUpstream{up}, timeout: 5 * time.Second},
		cache:   make(map[string]bootstrapCacheEntry),
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := br.Resolve(context.Background(), "flush.bootstrap.test")
		errCh <- err
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for bootstrap lookup to start")
	}

	br.FlushCache()

	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("FlushCache did not cancel active bootstrap flight")
	}

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected active flight to fail with context.Canceled after FlushCache, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked Resolve did not unblock after FlushCache")
	}

	ip, err := br.Resolve(context.Background(), "flush.bootstrap.test")
	if err != nil || ip != "198.51.100.20" {
		t.Fatalf("expected fresh Resolve after FlushCache to return 198.51.100.20, got ip=%q err=%v", ip, err)
	}
}

func TestBootstrapResolver_Close_CancelsActiveFlight(t *testing.T) {
	up := &ctxBlockingBootstrapUpstream{
		started:  make(chan struct{}),
		canceled: make(chan struct{}),
		release:  make(chan struct{}),
		ip:       "198.51.100.21",
	}

	br := &bootstrapResolver{
		backend: &stdBackend{upstreams: []stdUpstream{up}, timeout: 5 * time.Second},
		cache:   make(map[string]bootstrapCacheEntry),
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := br.Resolve(context.Background(), "close.bootstrap.test")
		errCh <- err
	}()

	select {
	case <-up.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for bootstrap lookup to start")
	}

	if err := br.Close(); err != nil {
		t.Fatalf("br.Close: %v", err)
	}

	select {
	case <-up.canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not cancel active bootstrap flight")
	}

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected active flight to fail with context.Canceled after Close, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked Resolve did not unblock after Close")
	}
}
