package dns

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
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
	r := NewResolver(&config.Config{ECS: "auto"}, nil, withAutoECSTransport(rt))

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
	r := NewResolver(&config.Config{ECS: "auto"}, nil, withAutoECSTransport(rt))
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

	r := NewResolver(&config.Config{ECS: "auto"}, nil, withAutoECSTransport(rt))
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
