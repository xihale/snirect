package dns

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/xihale/snirect/internal/config"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type blockingRoundTripper struct {
	started  chan struct{}
	requests atomic.Int32
	canceled atomic.Int32
}

func (b *blockingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	b.requests.Add(1)
	select {
	case b.started <- struct{}{}:
	default:
	}

	<-req.Context().Done()
	if errors.Is(req.Context().Err(), context.Canceled) {
		b.canceled.Add(1)
	}
	return nil, req.Context().Err()
}

func TestResolver_AutoECSCancelOnClose(t *testing.T) {
	rt := &blockingRoundTripper{started: make(chan struct{}, 8)}
	r := NewResolver(&config.Config{ECS: "auto", IPv6: true}, nil, withAutoECSTransport(rt))

	// Wait for all 6 concurrent Auto-ECS probes (3 IPv4 + 3 IPv6) to enter RoundTrip.
	deadline := time.After(2 * time.Second)
	for i := 0; i < 6; i++ {
		select {
		case <-rt.started:
		case <-deadline:
			t.Fatalf("timed out waiting for Auto-ECS requests to start (started=%d)", rt.requests.Load())
		}
	}

	closeStart := time.Now()
	if err := r.Close(); err != nil {
		t.Fatalf("Close() returned error: %v", err)
	}

	done := make(chan struct{})
	go func() {
		r.autoECSWg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatalf("Auto-ECS goroutines did not exit promptly after Close()")
	}

	if elapsed := time.Since(closeStart); elapsed > 1*time.Second {
		t.Fatalf("Auto-ECS cancellation took too long: %v", elapsed)
	}
	if got := rt.canceled.Load(); got != 6 {
		t.Fatalf("expected 6 canceled requests (3 IPv4 + 3 IPv6), got %d", got)
	}
	if got := rt.requests.Load(); got != 6 {
		t.Fatalf("expected no extra endpoints attempted after Close, got %d requests", got)
	}

	// Verify Close is idempotent and nil-safe.
	if err := r.Close(); err != nil {
		t.Fatalf("second Close() returned error: %v", err)
	}
	var nilResolver *Resolver
	if err := nilResolver.Close(); err != nil {
		t.Fatalf("nil Resolver.Close() returned error: %v", err)
	}
}

func TestResolver_WithDisableAutoECS(t *testing.T) {
	rt := &blockingRoundTripper{started: make(chan struct{}, 8)}
	r := NewResolver(&config.Config{ECS: "auto"}, nil, WithDisableAutoECS(), withAutoECSTransport(rt))
	defer func() { _ = r.Close() }()

	// Give any erroneously spawned goroutine a brief window to start.
	time.Sleep(25 * time.Millisecond)

	if got := rt.requests.Load(); got != 0 {
		t.Fatalf("expected 0 Auto-ECS HTTP requests when WithDisableAutoECS is set, got %d", got)
	}

	buf := make([]byte, 1<<16)
	n := runtime.Stack(buf, true)
	stack := string(buf[:n])
	if strings.Contains(stack, "initAutoECS") || strings.Contains(stack, "detectPublicIP") {
		t.Fatalf("unexpected Auto-ECS goroutine running when WithDisableAutoECS is set")
	}
}

func TestResolver_AutoECSRacesEndpoints(t *testing.T) {
	var blockedCanceled atomic.Int32
	var blockedStarted sync.WaitGroup
	blockedStarted.Add(4)

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case "https://ifconfig.me/ip":
			blockedStarted.Wait()
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("203.0.113.42\n")),
				Request:    req,
			}, nil
		case "https://ifconfig.co/ip":
			blockedStarted.Wait()
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("2001:db8:abcd::1\n")),
				Request:    req,
			}, nil
		default:
			// Simulate the first two endpoints per family being blackholed.
			blockedStarted.Done()
			<-req.Context().Done()
			if errors.Is(req.Context().Err(), context.Canceled) {
				blockedCanceled.Add(1)
			}
			return nil, req.Context().Err()
		}
	})

	start := time.Now()
	r := NewResolver(&config.Config{ECS: "auto", IPv6: true}, nil, withAutoECSTransport(rt))
	defer func() { _ = r.Close() }()

	done := make(chan struct{})
	go func() {
		r.autoECSWg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatalf("Auto-ECS detection did not finish promptly with blocked primary endpoints")
	}

	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("Auto-ECS racing took too long: %v", elapsed)
	}

	r.autoECSNetMu.RLock()
	got4 := r.autoECSNet4
	got6 := r.autoECSNet6
	r.autoECSNetMu.RUnlock()

	if got4 == nil || got4.String() != "203.0.113.0/24" {
		t.Fatalf("expected autoECSNet4=203.0.113.0/24, got %v", got4)
	}
	if got6 == nil || got6.String() != "2001:db8:abcd::/48" {
		t.Fatalf("expected autoECSNet6=2001:db8:abcd::/48, got %v", got6)
	}
	if got := blockedCanceled.Load(); got != 4 {
		t.Fatalf("expected 4 blocked sibling probes to be canceled, got %d", got)
	}
}

type trackingReadCloser struct {
	r      io.Reader
	readN  atomic.Int64
	closed atomic.Bool
}

func (tr *trackingReadCloser) Read(p []byte) (int, error) {
	n, err := tr.r.Read(p)
	tr.readN.Add(int64(n))
	return n, err
}

func (tr *trackingReadCloser) Close() error {
	tr.closed.Store(true)
	return nil
}

func TestResolver_AutoECSStatusAndBodyLimit(t *testing.T) {
	non200Body4 := &trackingReadCloser{r: strings.NewReader("198.51.100.1")}
	oversizedBody4 := &trackingReadCloser{r: bytes.NewReader(bytes.Repeat([]byte("<html>blocked</html>"), 64*1024))}
	non200Body6 := &trackingReadCloser{r: strings.NewReader("2001:db8:dead::1")}
	oversizedBody6 := &trackingReadCloser{r: bytes.NewReader(bytes.Repeat([]byte("<html>portal</html>"), 64*1024))}

	var badResponsesDone sync.WaitGroup
	badResponsesDone.Add(4)

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case "https://v4.ident.me":
			defer badResponsesDone.Done()
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: non200Body4, Request: req}, nil
		case "https://api4.ipify.org":
			defer badResponsesDone.Done()
			return &http.Response{StatusCode: http.StatusOK, Body: oversizedBody4, Request: req}, nil
		case "https://v6.ident.me":
			defer badResponsesDone.Done()
			return &http.Response{StatusCode: http.StatusForbidden, Body: non200Body6, Request: req}, nil
		case "https://api6.ipify.org":
			defer badResponsesDone.Done()
			return &http.Response{StatusCode: http.StatusOK, Body: oversizedBody6, Request: req}, nil
		case "https://ifconfig.me/ip":
			badResponsesDone.Wait()
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("203.0.113.77")),
				Request:    req,
			}, nil
		case "https://ifconfig.co/ip":
			badResponsesDone.Wait()
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("2001:db8:1234::9")),
				Request:    req,
			}, nil
		default:
			return nil, errors.New("unexpected url")
		}
	})

	r := NewResolver(&config.Config{ECS: "auto", IPv6: true}, nil, withAutoECSTransport(rt))
	defer func() { _ = r.Close() }()
	r.autoECSWg.Wait()

	if !non200Body4.closed.Load() || non200Body4.readN.Load() != 0 {
		t.Fatalf("expected non-200 IPv4 body closed without reading, closed=%v readN=%d", non200Body4.closed.Load(), non200Body4.readN.Load())
	}
	if !non200Body6.closed.Load() || non200Body6.readN.Load() != 0 {
		t.Fatalf("expected non-200 IPv6 body closed without reading, closed=%v readN=%d", non200Body6.closed.Load(), non200Body6.readN.Load())
	}
	if !oversizedBody4.closed.Load() || oversizedBody4.readN.Load() > autoECSMaxBodyBytes {
		t.Fatalf("expected oversized IPv4 body bounded to <=%d bytes and closed, closed=%v readN=%d", autoECSMaxBodyBytes, oversizedBody4.closed.Load(), oversizedBody4.readN.Load())
	}
	if !oversizedBody6.closed.Load() || oversizedBody6.readN.Load() > autoECSMaxBodyBytes {
		t.Fatalf("expected oversized IPv6 body bounded to <=%d bytes and closed, closed=%v readN=%d", autoECSMaxBodyBytes, oversizedBody6.closed.Load(), oversizedBody6.readN.Load())
	}

	r.autoECSNetMu.RLock()
	got4 := r.autoECSNet4
	got6 := r.autoECSNet6
	r.autoECSNetMu.RUnlock()

	if got4 == nil || got4.String() != "203.0.113.0/24" {
		t.Fatalf("expected autoECSNet4=203.0.113.0/24, got %v", got4)
	}
	if got6 == nil || got6.String() != "2001:db8:1234::/48" {
		t.Fatalf("expected autoECSNet6=2001:db8:1234::/48, got %v", got6)
	}
}

type ecsRecordingBackend struct {
	mu          sync.Mutex
	queries     int
	ecsSeen     []string
	flushCalled atomic.Int32
}

func (b *ecsRecordingBackend) Exchange(m *dns.Msg) (*dns.Msg, string, error) {
	b.mu.Lock()
	b.queries++
	ecsStr := ""
	if opt := m.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if sub, ok := o.(*dns.EDNS0_SUBNET); ok {
				ecsStr = sub.Address.String()
			}
		}
	}
	b.ecsSeen = append(b.ecsSeen, ecsStr)
	b.mu.Unlock()

	resp := new(dns.Msg)
	resp.SetReply(m)
	ip := "198.51.100.10"
	if ecsStr != "" {
		ip = "198.51.100.20"
	}
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.RR_Header{
			Name:   m.Question[0].Name,
			Rrtype: dns.TypeA,
			Class:  dns.ClassINET,
			Ttl:    300,
		},
		A: net.ParseIP(ip),
	})
	return resp, "mock-upstream", nil
}

func (b *ecsRecordingBackend) FlushCache() {
	b.flushCalled.Add(1)
}

func TestResolver_AutoECSFlushesPreECSCache(t *testing.T) {
	release := make(chan struct{})
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		select {
		case <-release:
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
		switch req.URL.String() {
		case "https://v4.ident.me":
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("203.0.113.55")), Request: req}, nil
		case "https://v6.ident.me":
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("2001:db8:cafe::1")), Request: req}, nil
		default:
			return nil, errors.New("unused")
		}
	})

	r := NewResolver(&config.Config{ECS: "auto"}, nil, withAutoECSTransport(rt))
	defer func() { _ = r.Close() }()
	backend := &ecsRecordingBackend{}
	r.backend = backend

	ctx := context.Background()
	ip, _, rcode, err := r.LookupRecord(ctx, "example.com", dns.TypeA)
	if err != nil || rcode != dns.RcodeSuccess || ip != "198.51.100.10" {
		t.Fatalf("pre-ECS LookupRecord = (%q, %d, %v), want (198.51.100.10, NOERROR, nil)", ip, rcode, err)
	}

	// Second lookup before Auto-ECS completes should hit cache.
	ip, _, _, err = r.LookupRecord(ctx, "example.com", dns.TypeA)
	if err != nil || ip != "198.51.100.10" {
		t.Fatalf("cached pre-ECS LookupRecord = (%q, %v), want (198.51.100.10, nil)", ip, err)
	}
	backend.mu.Lock()
	if backend.queries != 1 {
		backend.mu.Unlock()
		t.Fatalf("expected 1 backend query before Auto-ECS completes, got %d", backend.queries)
	}
	backend.mu.Unlock()

	// Complete Auto-ECS detection and wait for both families to finish.
	close(release)
	r.autoECSWg.Wait()

	if backend.flushCalled.Load() == 0 {
		t.Fatalf("expected backend FlushCache to be called after Auto-ECS detection")
	}

	// Post-ECS lookup must miss the flushed cache and send the detected ECS subnet.
	ip, _, rcode, err = r.LookupRecord(ctx, "example.com", dns.TypeA)
	if err != nil || rcode != dns.RcodeSuccess || ip != "198.51.100.20" {
		t.Fatalf("post-ECS LookupRecord = (%q, %d, %v), want (198.51.100.20, NOERROR, nil)", ip, rcode, err)
	}

	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.queries != 2 {
		t.Fatalf("expected 2 backend queries after pre-ECS cache flush, got %d", backend.queries)
	}
	if backend.ecsSeen[0] != "" {
		t.Fatalf("expected first query to have no ECS, got %q", backend.ecsSeen[0])
	}
	if backend.ecsSeen[1] != "203.0.113.0" {
		t.Fatalf("expected second query to carry ECS 203.0.113.0, got %q", backend.ecsSeen[1])
	}
}

func TestResolver_AutoECSFailureDoesNotFlushCache(t *testing.T) {
	release := make(chan struct{})
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		select {
		case <-release:
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
		// Return wrong-family IP for IPv4 endpoints and HTTP 500 for IPv6 endpoints.
		if strings.Contains(req.URL.Host, "v4") || strings.Contains(req.URL.Host, "api4") || req.URL.Host == "ifconfig.me" {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("2001:db8::1")), Request: req}, nil
		}
		return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader("error")), Request: req}, nil
	})

	r := NewResolver(&config.Config{ECS: "auto"}, nil, withAutoECSTransport(rt))
	defer func() { _ = r.Close() }()
	backend := &ecsRecordingBackend{}
	r.backend = backend

	ctx := context.Background()
	ip, _, _, err := r.LookupRecord(ctx, "example.com", dns.TypeA)
	if err != nil || ip != "198.51.100.10" {
		t.Fatalf("initial LookupRecord = (%q, %v), want (198.51.100.10, nil)", ip, err)
	}

	close(release)
	r.autoECSWg.Wait()

	if backend.flushCalled.Load() != 0 {
		t.Fatalf("expected backend FlushCache not to be called when Auto-ECS fails, got %d", backend.flushCalled.Load())
	}

	ip, _, _, err = r.LookupRecord(ctx, "example.com", dns.TypeA)
	if err != nil || ip != "198.51.100.10" {
		t.Fatalf("cached LookupRecord after failed Auto-ECS = (%q, %v), want (198.51.100.10, nil)", ip, err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.queries != 1 {
		t.Fatalf("expected cache entry to remain intact (1 backend query), got %d", backend.queries)
	}
}

func TestResolver_AutoECSIPv6Gating(t *testing.T) {
	t.Run("IPv6 disabled skips IPv6 probes", func(t *testing.T) {
		var mu sync.Mutex
		var requestedURLs []string

		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			mu.Lock()
			requestedURLs = append(requestedURLs, req.URL.String())
			mu.Unlock()

			switch req.URL.String() {
			case "https://v4.ident.me", "https://api4.ipify.org", "https://ifconfig.me/ip":
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("203.0.113.10\n")),
					Request:    req,
				}, nil
			default:
				return nil, errors.New("unexpected probe url: " + req.URL.String())
			}
		})

		r := NewResolver(&config.Config{ECS: "auto", IPv6: false}, nil, withAutoECSTransport(rt))
		defer func() { _ = r.Close() }()
		r.autoECSWg.Wait()

		mu.Lock()
		urls := append([]string(nil), requestedURLs...)
		mu.Unlock()

		for _, u := range urls {
			if strings.Contains(u, "v6.ident.me") || strings.Contains(u, "api6.ipify.org") || strings.Contains(u, "ifconfig.co/ip") {
				t.Fatalf("unexpected IPv6 probe request when IPv6 is disabled: %s", u)
			}
		}

		r.autoECSNetMu.RLock()
		got4 := r.autoECSNet4
		got6 := r.autoECSNet6
		r.autoECSNetMu.RUnlock()

		if got4 == nil || got4.String() != "203.0.113.0/24" {
			t.Fatalf("expected autoECSNet4=203.0.113.0/24, got %v", got4)
		}
		if got6 != nil {
			t.Fatalf("expected autoECSNet6=nil when IPv6 is disabled, got %v", got6)
		}
	})

	t.Run("IPv6 enabled probes both IPv4 and IPv6", func(t *testing.T) {
		var v4Probed, v6Probed atomic.Bool

		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case "https://v4.ident.me", "https://api4.ipify.org", "https://ifconfig.me/ip":
				v4Probed.Store(true)
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("203.0.113.11")),
					Request:    req,
				}, nil
			case "https://v6.ident.me", "https://api6.ipify.org", "https://ifconfig.co/ip":
				v6Probed.Store(true)
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("2001:db8:abcd::2")),
					Request:    req,
				}, nil
			default:
				return nil, errors.New("unexpected probe url: " + req.URL.String())
			}
		})

		r := NewResolver(&config.Config{ECS: "auto", IPv6: true}, nil, withAutoECSTransport(rt))
		defer func() { _ = r.Close() }()
		r.autoECSWg.Wait()

		if !v4Probed.Load() || !v6Probed.Load() {
			t.Fatalf("expected both IPv4 and IPv6 probes when IPv6=true, got v4=%v v6=%v", v4Probed.Load(), v6Probed.Load())
		}

		r.autoECSNetMu.RLock()
		got4 := r.autoECSNet4
		got6 := r.autoECSNet6
		r.autoECSNetMu.RUnlock()

		if got4 == nil || got4.String() != "203.0.113.0/24" {
			t.Fatalf("expected autoECSNet4=203.0.113.0/24, got %v", got4)
		}
		if got6 == nil || got6.String() != "2001:db8:abcd::/48" {
			t.Fatalf("expected autoECSNet6=2001:db8:abcd::/48, got %v", got6)
		}
	})
}

func TestResolver_AutoECSCustomDialer(t *testing.T) {
	var serverHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		serverHits.Add(1)
		_, _ = io.WriteString(w, "203.0.113.88\n")
	}))
	defer srv.Close()

	t.Run("rejecting custom dialer blocks probe", func(t *testing.T) {
		var dialControlCalls atomic.Int32
		rejectErr := errors.New("dial blocked by custom dialer")
		customDialer := &net.Dialer{
			Timeout: 2 * time.Second,
			Control: func(network, address string, c syscall.RawConn) error {
				dialControlCalls.Add(1)
				return rejectErr
			},
		}

		r := NewResolver(&config.Config{ECS: "auto"}, nil, WithDisableAutoECS(), WithDialer(customDialer))
		defer func() { _ = r.Close() }()

		var wg sync.WaitGroup
		wg.Add(1)
		r.detectPublicIP(4, []string{srv.URL}, &wg)
		wg.Wait()

		if dialControlCalls.Load() == 0 {
			t.Fatalf("expected custom dialer Control hook to be called")
		}
		if serverHits.Load() != 0 {
			t.Fatalf("expected 0 server hits when custom dialer rejects dials, got %d", serverHits.Load())
		}
		r.autoECSNetMu.RLock()
		got4 := r.autoECSNet4
		r.autoECSNetMu.RUnlock()
		if got4 != nil {
			t.Fatalf("expected autoECSNet4=nil when custom dialer fails, got %v", got4)
		}
	})

	t.Run("allowing custom dialer routes probe", func(t *testing.T) {
		var dialControlCalls atomic.Int32
		customDialer := &net.Dialer{
			Timeout: 2 * time.Second,
			Control: func(network, address string, c syscall.RawConn) error {
				dialControlCalls.Add(1)
				return nil
			},
		}

		r := NewResolver(&config.Config{ECS: "auto"}, nil, WithDisableAutoECS(), WithDialer(customDialer))
		defer func() { _ = r.Close() }()

		var wg sync.WaitGroup
		wg.Add(1)
		r.detectPublicIP(4, []string{srv.URL}, &wg)
		wg.Wait()

		if dialControlCalls.Load() == 0 {
			t.Fatalf("expected custom dialer Control hook to be called")
		}
		if serverHits.Load() != 1 {
			t.Fatalf("expected 1 server hit through custom dialer, got %d", serverHits.Load())
		}
		r.autoECSNetMu.RLock()
		got4 := r.autoECSNet4
		r.autoECSNetMu.RUnlock()
		if got4 == nil || got4.String() != "203.0.113.0/24" {
			t.Fatalf("expected autoECSNet4=203.0.113.0/24, got %v", got4)
		}
	})
}

func TestResolver_AutoECSEphemeralTransportNoProxyAndNoIdleSockets(t *testing.T) {
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		proxyHits.Add(1)
		http.Error(w, "proxy should not be used", http.StatusBadGateway)
	}))
	defer proxySrv.Close()

	t.Setenv("HTTP_PROXY", proxySrv.URL)
	t.Setenv("HTTPS_PROXY", proxySrv.URL)
	t.Setenv("http_proxy", proxySrv.URL)
	t.Setenv("https_proxy", proxySrv.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	t.Run("ignores HTTP_PROXY for non-loopback target", func(t *testing.T) {
		var mu sync.Mutex
		var dialedAddrs []string
		customDialer := &net.Dialer{
			Timeout: 2 * time.Second,
			Control: func(network, address string, c syscall.RawConn) error {
				mu.Lock()
				dialedAddrs = append(dialedAddrs, address)
				mu.Unlock()
				return errors.New("abort dial after inspecting address")
			},
		}

		r := NewResolver(&config.Config{ECS: "auto"}, nil, WithDisableAutoECS(), WithDialer(customDialer))
		defer func() { _ = r.Close() }()

		var wg sync.WaitGroup
		wg.Add(1)
		r.detectPublicIP(4, []string{"http://198.51.100.1:80/ip"}, &wg)
		wg.Wait()

		if proxyHits.Load() != 0 {
			t.Fatalf("expected 0 requests to HTTP_PROXY server, got %d", proxyHits.Load())
		}
		mu.Lock()
		addrs := append([]string(nil), dialedAddrs...)
		mu.Unlock()
		if len(addrs) == 0 {
			t.Fatalf("expected dial attempt to target host")
		}
		for _, addr := range addrs {
			if addr != "198.51.100.1:80" {
				t.Fatalf("expected direct dial to 198.51.100.1:80 (Proxy: nil), got %q", addr)
			}
		}
	})

	t.Run("leaves zero open or idle sockets after completion and Close", func(t *testing.T) {
		var openConns atomic.Int32
		var idleTransitions atomic.Int32

		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			_, _ = io.WriteString(w, "203.0.113.99\n")
		}))
		srv.Config.ConnState = func(c net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				openConns.Add(1)
			case http.StateIdle:
				idleTransitions.Add(1)
			case http.StateClosed, http.StateHijacked:
				openConns.Add(-1)
			}
		}
		srv.Start()
		defer srv.Close()

		r := NewResolver(&config.Config{ECS: "auto"}, nil, WithDisableAutoECS())

		var wg sync.WaitGroup
		wg.Add(1)
		r.detectPublicIP(4, []string{srv.URL}, &wg)
		wg.Wait()

		r.autoECSNetMu.RLock()
		got4 := r.autoECSNet4
		r.autoECSNetMu.RUnlock()
		if got4 == nil || got4.String() != "203.0.113.0/24" {
			t.Fatalf("expected autoECSNet4=203.0.113.0/24, got %v", got4)
		}

		// Wait briefly for the server to observe the peer TCP FIN after DisableKeepAlives close.
		deadline := time.Now().Add(1 * time.Second)
		for openConns.Load() != 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if got := openConns.Load(); got != 0 {
			t.Fatalf("expected 0 open sockets after detectPublicIP completion, got %d", got)
		}
		if got := idleTransitions.Load(); got != 0 {
			t.Fatalf("expected 0 keep-alive idle transitions with DisableKeepAlives, got %d", got)
		}

		if err := r.Close(); err != nil {
			t.Fatalf("Close() returned error: %v", err)
		}
		if got := openConns.Load(); got != 0 {
			t.Fatalf("expected 0 open sockets after Resolver.Close(), got %d", got)
		}
		if got := proxyHits.Load(); got != 0 {
			t.Fatalf("expected 0 requests to HTTP_PROXY server, got %d", got)
		}
	})
}
