package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	miekgdns "github.com/miekg/dns"
)

func assertDoHTransportConfig(t *testing.T, tr *http.Transport, wantTLSTimeout time.Duration) {
	t.Helper()
	if tr == nil {
		t.Fatal("expected non-nil *http.Transport")
	}
	if !tr.ForceAttemptHTTP2 {
		t.Errorf("ForceAttemptHTTP2 = false, want true")
	}
	if tr.MaxIdleConns != dohMaxIdleConns {
		t.Errorf("MaxIdleConns = %d, want %d", tr.MaxIdleConns, dohMaxIdleConns)
	}
	if tr.MaxIdleConnsPerHost != dohMaxIdleConnsPerHost {
		t.Errorf("MaxIdleConnsPerHost = %d, want %d", tr.MaxIdleConnsPerHost, dohMaxIdleConnsPerHost)
	}
	if tr.IdleConnTimeout != dohIdleConnTimeout {
		t.Errorf("IdleConnTimeout = %v, want %v", tr.IdleConnTimeout, dohIdleConnTimeout)
	}
	if tr.TLSHandshakeTimeout != wantTLSTimeout {
		t.Errorf("TLSHandshakeTimeout = %v, want %v", tr.TLSHandshakeTimeout, wantTLSTimeout)
	}
	if tr.TLSClientConfig == nil {
		t.Errorf("TLSClientConfig = nil, want non-nil")
	} else if tr.TLSClientConfig.ClientSessionCache == nil {
		t.Errorf("TLSClientConfig.ClientSessionCache = nil, want non-nil")
	}
	if tr.DialContext == nil {
		t.Errorf("DialContext = nil, want non-nil fail-closed rejector")
	} else if _, err := tr.DialContext(context.Background(), "tcp", "127.0.0.1:80"); err == nil {
		t.Errorf("DialContext(tcp, 127.0.0.1:80) = nil error, want plaintext dial rejection")
	}
	if tr.DialTLSContext == nil {
		t.Errorf("DialTLSContext = nil, want non-nil")
	}
}

func makeDoHQuery(name string) *miekgdns.Msg {
	q := new(miekgdns.Msg)
	q.SetQuestion(miekgdns.Fqdn(name), miekgdns.TypeA)
	q.RecursionDesired = true
	return q
}

func writeDoHOKResponse(w http.ResponseWriter, r *http.Request, ip net.IP) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	q := new(miekgdns.Msg)
	if err := q.Unpack(body); err != nil {
		http.Error(w, "unpack failed", http.StatusBadRequest)
		return
	}
	m := new(miekgdns.Msg)
	m.SetReply(q)
	if len(q.Question) > 0 {
		m.Answer = append(m.Answer, &miekgdns.A{
			Hdr: miekgdns.RR_Header{
				Name:   q.Question[0].Name,
				Rrtype: miekgdns.TypeA,
				Class:  miekgdns.ClassINET,
				Ttl:    300,
			},
			A: ip,
		})
	}
	packed, err := m.Pack()
	if err != nil {
		http.Error(w, "pack failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(packed)
}

func TestNewDoHTransport_SharedConfig(t *testing.T) {
	t.Run("parseUpstream uses configured timeout", func(t *testing.T) {
		up, err := parseUpstream("https://1.1.1.1/dns-query", 3*time.Second, nil, nil)
		if err != nil {
			t.Fatalf("parseUpstream: %v", err)
		}
		doh, ok := up.(*dohUpstream)
		if !ok {
			t.Fatalf("expected *dohUpstream, got %T", up)
		}
		defer doh.Close()
		if doh.client.CheckRedirect == nil {
			t.Errorf("CheckRedirect = nil, want non-nil")
		}
		tr, ok := doh.client.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("expected *http.Transport, got %T", doh.client.Transport)
		}
		assertDoHTransportConfig(t, tr, 3*time.Second)
	})

	t.Run("parseUpstream defaults TLSHandshakeTimeout when timeout unset", func(t *testing.T) {
		up, err := parseUpstream("https://1.1.1.1/dns-query", 0, nil, nil)
		if err != nil {
			t.Fatalf("parseUpstream: %v", err)
		}
		doh := up.(*dohUpstream)
		defer doh.Close()
		if doh.client.CheckRedirect == nil {
			t.Errorf("CheckRedirect = nil, want non-nil")
		}
		tr := doh.client.Transport.(*http.Transport)
		assertDoHTransportConfig(t, tr, 5*time.Second)
	})

	t.Run("lazy ExchangeContext fallback uses shared helper", func(t *testing.T) {
		respIP := net.ParseIP("192.0.2.11").To4()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeDoHOKResponse(w, r, respIP)
		}))
		defer srv.Close()

		u := &dohUpstream{
			addr:   srv.URL,
			client: &http.Client{Timeout: 4 * time.Second},
			dialer: &net.Dialer{Timeout: 4 * time.Second},
		}
		defer u.Close()

		// First call triggers lazy initialization of CheckRedirect and Transport
		// (fails certificate verification against self-signed test server).
		if _, err := u.ExchangeContext(context.Background(), makeDoHQuery("lazy-init.example.com")); err == nil {
			t.Fatalf("expected TLS verification error before trusting test cert")
		}
		if u.client.CheckRedirect == nil {
			t.Errorf("CheckRedirect = nil after lazy init, want non-nil")
		}
		tr, ok := u.client.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("expected *http.Transport after lazy init, got %T", u.client.Transport)
		}
		assertDoHTransportConfig(t, tr, 4*time.Second)

		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		tr.TLSClientConfig.RootCAs = pool

		reply, err := u.ExchangeContext(context.Background(), makeDoHQuery("lazy.example.com"))
		if err != nil {
			t.Fatalf("ExchangeContext: %v", err)
		}
		if reply == nil || len(reply.Answer) == 0 {
			t.Fatalf("expected non-empty reply, got %v", reply)
		}
	})
}

func TestDoHUpstream_HTTP2_ConcurrentBursts(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cl := &countingListener{Listener: rawLn}
	respIP := net.ParseIP("192.0.2.21").To4()

	var h2Count atomic.Int64
	var h1Count atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 {
			h2Count.Add(1)
		} else {
			h1Count.Add(1)
		}
		writeDoHOKResponse(w, r, respIP)
	}))
	srv.Listener = cl
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	up, err := parseUpstream(srv.URL+"/dns-query", 5*time.Second, nil, nil)
	if err != nil {
		t.Fatalf("parseUpstream: %v", err)
	}
	doh := up.(*dohUpstream)
	defer doh.Close()

	tr := doh.client.Transport.(*http.Transport)
	if tr.TLSClientConfig == nil {
		t.Fatalf("expected non-nil TLSClientConfig from parseUpstream")
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr.TLSClientConfig.RootCAs = pool

	// Establish the HTTP/2 session before launching concurrent bursts so
	// net/http knows the upstream negotiated h2 and multiplexes all burst requests.
	if _, err := doh.ExchangeContext(context.Background(), makeDoHQuery("warmup.example.com")); err != nil {
		t.Fatalf("warmup query failed: %v", err)
	}
	h2Count.Store(0)
	h1Count.Store(0)

	const bursts = 5
	const perBurst = 16
	const total = bursts * perBurst

	for b := 0; b < bursts; b++ {
		var wg sync.WaitGroup
		errCh := make(chan error, perBurst)
		for i := 0; i < perBurst; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				reply, err := doh.ExchangeContext(context.Background(), makeDoHQuery("h2.example.com"))
				if err != nil {
					errCh <- err
					return
				}
				if reply == nil || len(reply.Answer) == 0 {
					errCh <- io.ErrUnexpectedEOF
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("burst %d query failed: %v", b, err)
		}
	}

	if got := h2Count.Load(); got != total {
		t.Errorf("HTTP/2 request count = %d, want %d (HTTP/1 count = %d)", got, total, h1Count.Load())
	}
	if got := h1Count.Load(); got != 0 {
		t.Errorf("HTTP/1 request count = %d, want 0", got)
	}
	if got := cl.accepts.Load(); got != 1 {
		t.Errorf("accepted TCP connections = %d, want 1", got)
	}
}

func TestDoHUpstream_HTTP1_PoolReuseAndErrorDrain(t *testing.T) {
	t.Run("reuses pooled connections across bursts on HTTP/1.1-only TLS server", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		cl := &countingListener{Listener: rawLn}
		respIP := net.ParseIP("192.0.2.31").To4()

		var h1Count atomic.Int64
		var h2Count atomic.Int64
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor == 2 {
				h2Count.Add(1)
			} else {
				h1Count.Add(1)
			}
			// Small delay so concurrent requests in a burst actually overlap on distinct HTTP/1.1 connections.
			time.Sleep(5 * time.Millisecond)
			writeDoHOKResponse(w, r, respIP)
		}))
		srv.Listener = cl
		srv.EnableHTTP2 = false
		srv.StartTLS()
		defer srv.Close()

		up, err := parseUpstream(srv.URL+"/dns-query", 5*time.Second, nil, nil)
		if err != nil {
			t.Fatalf("parseUpstream: %v", err)
		}
		doh := up.(*dohUpstream)
		defer doh.Close()

		tr := doh.client.Transport.(*http.Transport)
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}

		const bursts = 4
		const perBurst = 8
		const total = bursts * perBurst

		for b := 0; b < bursts; b++ {
			var wg sync.WaitGroup
			errCh := make(chan error, perBurst)
			for i := 0; i < perBurst; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					reply, err := doh.ExchangeContext(context.Background(), makeDoHQuery("h1.example.com"))
					if err != nil {
						errCh <- err
						return
					}
					if reply == nil || len(reply.Answer) == 0 {
						errCh <- io.ErrUnexpectedEOF
					}
				}()
			}
			wg.Wait()
			close(errCh)
			for err := range errCh {
				t.Fatalf("burst %d failed: %v", b, err)
			}
			// Allow net/http.Transport's persistConn.readLoop goroutines to return
			// closed connections to the idle pool before starting the next burst.
			if b+1 < bursts {
				time.Sleep(15 * time.Millisecond)
			}
		}

		if got := h1Count.Load(); got != total {
			t.Errorf("HTTP/1 request count = %d, want %d", got, total)
		}
		if got := h2Count.Load(); got != 0 {
			t.Errorf("HTTP/2 request count = %d, want 0", got)
		}
		// With MaxIdleConnsPerHost == 16 >= perBurst (8), all connections opened in burst 1 are pooled and reused.
		if got := cl.accepts.Load(); got > perBurst {
			t.Errorf("accepted TCP connections = %d, want <= %d (pooled across %d bursts)", got, perBurst, bursts)
		}
	})

	t.Run("drains small non-200 error body and reuses HTTP/1.1 connection", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		cl := &countingListener{Listener: rawLn}
		respIP := net.ParseIP("192.0.2.32").To4()

		var reqNum atomic.Int32
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := reqNum.Add(1)
			switch n {
			case 2:
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write(bytes.Repeat([]byte("e"), 512))
			case 4:
				// Oversized error body (> 4096 bytes) should still return error promptly without unbounded read.
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write(bytes.Repeat([]byte("x"), 32*1024))
			default:
				writeDoHOKResponse(w, r, respIP)
			}
		}))
		srv.Listener = cl
		srv.EnableHTTP2 = false
		srv.StartTLS()
		defer srv.Close()

		up, err := parseUpstream(srv.URL+"/dns-query", 5*time.Second, nil, nil)
		if err != nil {
			t.Fatalf("parseUpstream: %v", err)
		}
		doh := up.(*dohUpstream)
		defer doh.Close()

		tr := doh.client.Transport.(*http.Transport)
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}

		// 1: 200 OK opens 1 connection
		if _, err := doh.ExchangeContext(context.Background(), makeDoHQuery("drain1.example.com")); err != nil {
			t.Fatalf("req 1 failed: %v", err)
		}
		if got := cl.accepts.Load(); got != 1 {
			t.Fatalf("after req 1 accepts = %d, want 1", got)
		}

		// 2: 500 with 512B body (<= 4096B) returns exact error format and drains body
		_, err = doh.ExchangeContext(context.Background(), makeDoHQuery("drain2.example.com"))
		if err == nil || !strings.Contains(err.Error(), "doh status code: 500") {
			t.Fatalf("req 2 error = %v, want 'doh status code: 500'", err)
		}

		// 3: 200 OK must reuse the exact same TCP connection
		if _, err := doh.ExchangeContext(context.Background(), makeDoHQuery("drain3.example.com")); err != nil {
			t.Fatalf("req 3 failed: %v", err)
		}
		if got := cl.accepts.Load(); got != 1 {
			t.Errorf("after small non-200 error, accepts = %d, want 1 (connection should be reused)", got)
		}

		// 4: 502 with oversized body (> 4096B) still returns exact error format promptly
		_, err = doh.ExchangeContext(context.Background(), makeDoHQuery("drain4.example.com"))
		if err == nil || !strings.Contains(err.Error(), "doh status code: 502") {
			t.Fatalf("req 4 error = %v, want 'doh status code: 502'", err)
		}
	})
}

func TestDoHUpstream_CloseViaStdBackend(t *testing.T) {
	// Verify nil-client Close is a safe no-op.
	if err := (&dohUpstream{}).Close(); err != nil {
		t.Fatalf("nil-client Close() returned error: %v", err)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cl := &countingListener{Listener: rawLn}
	respIP := net.ParseIP("192.0.2.41").To4()

	closedCh := make(chan struct{}, 4)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeDoHOKResponse(w, r, respIP)
	}))
	srv.Listener = cl
	srv.EnableHTTP2 = true
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			select {
			case closedCh <- struct{}{}:
			default:
			}
		}
	}
	srv.StartTLS()
	defer srv.Close()

	up, err := parseUpstream(srv.URL+"/dns-query", 5*time.Second, nil, nil)
	if err != nil {
		t.Fatalf("parseUpstream: %v", err)
	}
	doh := up.(*dohUpstream)
	tr := doh.client.Transport.(*http.Transport)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr.TLSClientConfig = &tls.Config{RootCAs: pool}

	backend := &stdBackend{
		upstreams: []stdUpstream{doh},
		timeout:   5 * time.Second,
	}

	// Open and leave an idle DoH connection in the client's transport pool.
	if _, _, err := backend.ExchangeContext(context.Background(), makeDoHQuery("close1.example.com")); err != nil {
		t.Fatalf("first exchange failed: %v", err)
	}
	if got := cl.accepts.Load(); got != 1 {
		t.Fatalf("before Close accepts = %d, want 1", got)
	}

	// stdBackend.Close must call dohUpstream.Close and close idle connections.
	if err := backend.Close(); err != nil {
		t.Fatalf("backend.Close: %v", err)
	}

	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for idle DoH connection to close after stdBackend.Close")
	}

	// A subsequent query must open a fresh TCP connection since the idle one was closed.
	if _, _, err := backend.ExchangeContext(context.Background(), makeDoHQuery("close2.example.com")); err != nil {
		t.Fatalf("second exchange failed: %v", err)
	}
	if got := cl.accepts.Load(); got != 2 {
		t.Errorf("after Close + second exchange accepts = %d, want 2", got)
	}
	_ = backend.Close()
}

func TestDoHUpstream_TLSSessionResumption(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cl := &countingListener{Listener: rawLn}
	respIP := net.ParseIP("192.0.2.51").To4()

	type reqInfo struct {
		proto     string
		version   uint16
		didResume bool
	}
	var mu sync.Mutex
	var reqs []reqInfo

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			http.Error(w, "missing TLS state", http.StatusInternalServerError)
			return
		}
		mu.Lock()
		reqs = append(reqs, reqInfo{
			proto:     r.Proto,
			version:   r.TLS.Version,
			didResume: r.TLS.DidResume,
		})
		mu.Unlock()
		writeDoHOKResponse(w, r, respIP)
	}))
	srv.Listener = cl
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()

	up, err := parseUpstream(srv.URL+"/dns-query", 5*time.Second, nil, nil)
	if err != nil {
		t.Fatalf("parseUpstream: %v", err)
	}
	doh := up.(*dohUpstream)
	defer doh.Close()

	tr := doh.client.Transport.(*http.Transport)
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.ClientSessionCache == nil {
		t.Fatalf("expected non-nil TLSClientConfig with ClientSessionCache from parseUpstream")
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr.TLSClientConfig.RootCAs = pool

	if _, err := doh.ExchangeContext(context.Background(), makeDoHQuery("resume1.example.com")); err != nil {
		t.Fatalf("first exchange failed: %v", err)
	}

	doh.CloseIdleConnections()

	if _, err := doh.ExchangeContext(context.Background(), makeDoHQuery("resume2.example.com")); err != nil {
		t.Fatalf("second exchange failed: %v", err)
	}

	if got := cl.accepts.Load(); got != 2 {
		t.Errorf("accepted TCP connections = %d, want 2", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 2 {
		t.Fatalf("recorded requests = %d, want 2", len(reqs))
	}
	for i, req := range reqs {
		if req.proto != "HTTP/2.0" {
			t.Errorf("req[%d].Proto = %q, want %q", i, req.proto, "HTTP/2.0")
		}
		if req.version != tls.VersionTLS13 {
			t.Errorf("req[%d].TLS.Version = 0x%x, want TLS 1.3 (0x%x)", i, req.version, tls.VersionTLS13)
		}
	}
	if reqs[0].didResume {
		t.Errorf("req[0].TLS.DidResume = true, want false on initial handshake")
	}
	if !reqs[1].didResume {
		t.Errorf("req[1].TLS.DidResume = false, want true after CloseIdleConnections()")
	}
}

func TestDoHUpstream_BlocksRedirects(t *testing.T) {
	canaryIP := net.ParseIP("127.0.0.2").To4()

	var httpHits atomic.Int64
	httpCanary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		writeDoHOKResponse(w, r, canaryIP)
	}))
	defer httpCanary.Close()

	var httpsTargetHits atomic.Int64
	httpsCanary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpsTargetHits.Add(1)
		writeDoHOKResponse(w, r, canaryIP)
	}))
	defer httpsCanary.Close()

	statuses := []int{
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
	}

	targets := []struct {
		name string
		url  string
		hits *atomic.Int64
	}{
		{name: "plaintext_http", url: httpCanary.URL + "/canary", hits: &httpHits},
		{name: "second_https", url: httpsCanary.URL + "/dns-query", hits: &httpsTargetHits},
	}

	for _, target := range targets {
		for _, status := range statuses {
			name := fmt.Sprintf("%s_%d", target.name, status)
			t.Run(name, func(t *testing.T) {
				target.hits.Store(0)
				var primaryHits atomic.Int64
				primary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					primaryHits.Add(1)
					w.Header().Set("Location", target.url)
					w.WriteHeader(status)
				}))
				defer primary.Close()

				up, err := parseUpstream(primary.URL+"/dns-query", 3*time.Second, nil, nil)
				if err != nil {
					t.Fatalf("parseUpstream: %v", err)
				}
				doh := up.(*dohUpstream)
				defer doh.Close()

				tr := doh.client.Transport.(*http.Transport)
				pool := x509.NewCertPool()
				pool.AddCert(primary.Certificate())
				pool.AddCert(httpsCanary.Certificate())
				tr.TLSClientConfig.RootCAs = pool

				reply, err := doh.ExchangeContext(context.Background(), makeDoHQuery("redirect.example.com"))
				if err == nil {
					t.Fatalf("expected error on HTTP %d redirect to %s, got reply %v", status, target.url, reply)
				}
				if got := primaryHits.Load(); got != 1 {
					t.Errorf("primary HTTPS hits = %d, want 1", got)
				}
				if got := target.hits.Load(); got != 0 {
					t.Errorf("redirect target %s hits = %d, want 0", target.name, got)
				}
			})
		}
	}

	t.Run("lazy_init_blocks_redirect", func(t *testing.T) {
		httpHits.Store(0)
		var primaryHits atomic.Int64
		primary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			primaryHits.Add(1)
			w.Header().Set("Location", httpCanary.URL+"/canary")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}))
		defer primary.Close()

		// Construct dohUpstream directly without parseUpstream and with CheckRedirect unset.
		client := primary.Client()
		client.Timeout = 3 * time.Second
		client.CheckRedirect = nil
		doh := &dohUpstream{
			addr:   primary.URL + "/dns-query",
			client: client,
		}
		defer doh.Close()

		reply, err := doh.ExchangeContext(context.Background(), makeDoHQuery("lazy-redirect.example.com"))
		if err == nil {
			t.Fatalf("expected error on lazy-init HTTP 307 redirect, got reply %v", reply)
		}
		if got := primaryHits.Load(); got != 1 {
			t.Errorf("primary HTTPS hits = %d, want 1", got)
		}
		if got := httpHits.Load(); got != 0 {
			t.Errorf("plaintext redirect target hits = %d, want 0", got)
		}
	})
}

func TestDoHTransport_RejectsPlaintextDial(t *testing.T) {
	var httpHits atomic.Int64
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		writeDoHOKResponse(w, r, net.ParseIP("127.0.0.2").To4())
	}))
	defer plainSrv.Close()

	tr := newDoHTransport(nil, 2*time.Second)
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	resp, err := client.Get(plainSrv.URL + "/canary")
	if err == nil {
		resp.Body.Close()
		t.Fatal("expected cleartext HTTP request via DoH transport to fail")
	}
	if !strings.Contains(err.Error(), "cleartext HTTP connections are disabled") {
		t.Errorf("unexpected error = %v, want cleartext disabled message", err)
	}
	if got := httpHits.Load(); got != 0 {
		t.Errorf("plaintext server hits = %d, want 0", got)
	}
}

func TestDoHUpstream_ExchangeContext_RejectsNonTLSResponse(t *testing.T) {
	respMsg := makeDNSResponse(miekgdns.TypeA, []string{"127.0.0.2"}, 300)
	packed, err := respMsg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}

	t.Run("rejects http upstream URL before dialing", func(t *testing.T) {
		called := false
		doh := &dohUpstream{
			addr: "http://127.0.0.1/dns-query",
			client: &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					called = true
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(bytes.NewReader(packed)),
						Request:    req,
					}, nil
				}),
			},
		}
		if _, err := doh.ExchangeContext(context.Background(), makeDoHQuery("plain.example.com")); err == nil {
			t.Fatal("expected error for http:// DoH upstream")
		}
		if called {
			t.Error("expected transport not to be called for http:// DoH upstream")
		}
	})

	t.Run("rejects response with nil TLS state", func(t *testing.T) {
		doh := &dohUpstream{
			addr: "https://127.0.0.1/dns-query",
			client: &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(bytes.NewReader(packed)),
						Request:    req,
						TLS:        nil,
					}, nil
				}),
			},
		}
		if _, err := doh.ExchangeContext(context.Background(), makeDoHQuery("notls.example.com")); err == nil {
			t.Fatal("expected error when resp.TLS == nil")
		}
	})

	t.Run("rejects response whose request URL scheme is not https", func(t *testing.T) {
		httpURL, _ := url.Parse("http://127.0.0.1/canary")
		doh := &dohUpstream{
			addr: "https://127.0.0.1/dns-query",
			client: &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					cloned := req.Clone(req.Context())
					cloned.URL = httpURL
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(bytes.NewReader(packed)),
						Request:    cloned,
						TLS:        &tls.ConnectionState{Version: tls.VersionTLS13},
					}, nil
				}),
			},
		}
		if _, err := doh.ExchangeContext(context.Background(), makeDoHQuery("wrongscheme.example.com")); err == nil {
			t.Fatal("expected error when resp.Request.URL.Scheme is not https")
		}
	})
}

type countingReadCloser struct {
	r      io.Reader
	readN  atomic.Int64
	closed atomic.Bool
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.readN.Add(int64(n))
	return n, err
}

func (c *countingReadCloser) Close() error {
	c.closed.Store(true)
	return nil
}

func buildExactSizeDoHReply(t *testing.T, q *miekgdns.Msg, targetLen int) []byte {
	t.Helper()
	makeMsg := func(txt []string) *miekgdns.Msg {
		m := new(miekgdns.Msg)
		m.SetReply(q)
		m.Compress = true
		m.Answer = append(m.Answer, &miekgdns.TXT{
			Hdr: miekgdns.RR_Header{
				Name:   q.Question[0].Name,
				Rrtype: miekgdns.TypeTXT,
				Class:  miekgdns.ClassINET,
				Ttl:    60,
			},
			Txt: txt,
		})
		return m
	}

	probe, err := makeMsg([]string{""}).Pack()
	if err != nil {
		t.Fatalf("pack probe DNS reply: %v", err)
	}
	baseOverhead := len(probe) - 1 // exclude the single 0-length TXT string byte
	rdataTarget := targetLen - baseOverhead
	if rdataTarget < 1 {
		t.Fatalf("targetLen %d too small for base overhead %d", targetLen, baseOverhead)
	}

	var chunks []string
	rem := rdataTarget
	for rem > 256 {
		chunks = append(chunks, strings.Repeat("a", 255))
		rem -= 256
	}
	chunks = append(chunks, strings.Repeat("b", rem-1))

	packed, err := makeMsg(chunks).Pack()
	if err != nil {
		t.Fatalf("pack %d-byte DNS reply: %v", targetLen, err)
	}
	if len(packed) != targetLen {
		t.Fatalf("packed DNS reply length = %d, want %d", len(packed), targetLen)
	}
	return packed
}

func TestDoHUpstream_ResponseSizeLimit(t *testing.T) {
	t.Run("accepts valid response at exact 65535-byte limit", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqBody, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read failed", http.StatusBadRequest)
				return
			}
			q := new(miekgdns.Msg)
			if err := q.Unpack(reqBody); err != nil {
				http.Error(w, "unpack failed", http.StatusBadRequest)
				return
			}
			packed := buildExactSizeDoHReply(t, q, dohMaxResponseBytes)
			w.Header().Set("Content-Type", "application/dns-message")
			w.Header().Set("Content-Length", strconv.Itoa(len(packed)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(packed)
		}))
		defer srv.Close()

		u := &dohUpstream{
			addr:   srv.URL + "/dns-query",
			client: srv.Client(),
		}

		reply, err := u.ExchangeContext(context.Background(), makeDoHQuery("max-size.example.com"))
		if err != nil {
			t.Fatalf("ExchangeContext(65535B) failed: %v", err)
		}
		if reply == nil || len(reply.Answer) != 1 {
			t.Fatalf("expected 1 TXT answer, got %v", reply)
		}
	})

	t.Run("rejects Content-Length exceeding 65535 bytes without reading body", func(t *testing.T) {
		body := &countingReadCloser{
			r: bytes.NewReader(bytes.Repeat([]byte("A"), dohMaxResponseBytes+1024)),
		}
		u := &dohUpstream{
			addr: "https://doh.example.test/dns-query",
			client: &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode:    http.StatusOK,
						Header:        http.Header{"Content-Type": []string{"application/dns-message"}},
						ContentLength: dohMaxResponseBytes + 1,
						Body:          body,
						Request:       req,
						TLS:           &tls.ConnectionState{Version: tls.VersionTLS13},
					}, nil
				}),
			},
		}

		_, err := u.ExchangeContext(context.Background(), makeDoHQuery("cl-oversized.example.com"))
		if err == nil || !strings.Contains(err.Error(), "too large") {
			t.Fatalf("ExchangeContext error = %v, want size-limit error", err)
		}
		if got := body.readN.Load(); got != 0 {
			t.Errorf("bytes read from body = %d, want 0 when Content-Length exceeds limit", got)
		}
		if !body.closed.Load() {
			t.Errorf("expected response body to be closed")
		}
	})

	t.Run("rejects unknown-length body after reading at most 65536 bytes", func(t *testing.T) {
		const totalPayload = 16 * 1024 * 1024
		body := &countingReadCloser{
			r: bytes.NewReader(make([]byte, totalPayload)),
		}
		u := &dohUpstream{
			addr: "https://doh.example.test/dns-query",
			client: &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode:    http.StatusOK,
						Header:        http.Header{"Content-Type": []string{"application/dns-message"}},
						ContentLength: -1,
						Body:          body,
						Request:       req,
						TLS:           &tls.ConnectionState{Version: tls.VersionTLS13},
					}, nil
				}),
			},
		}

		_, err := u.ExchangeContext(context.Background(), makeDoHQuery("stream-oversized.example.com"))
		if err == nil || !strings.Contains(err.Error(), "too large") {
			t.Fatalf("ExchangeContext error = %v, want size-limit error", err)
		}
		if got := body.readN.Load(); got != dohMaxResponseBytes+1 {
			t.Errorf("bytes read from body = %d, want %d", got, dohMaxResponseBytes+1)
		}
		if !body.closed.Load() {
			t.Errorf("expected response body to be closed")
		}
	})

	for _, enableH2 := range []bool{false, true} {
		name := "http1 chunked stream"
		if enableH2 {
			name = "http2 stream"
		}
		t.Run("aborts oversized "+name+" without reading full 16 MiB", func(t *testing.T) {
			const totalStreamBytes = 16 * 1024 * 1024
			const chunkSize = 64 * 1024

			var serverWritten atomic.Int64
			handlerDone := make(chan struct{})

			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(handlerDone)
				w.Header().Set("Content-Type", "application/dns-message")
				w.WriteHeader(http.StatusOK)

				flusher, _ := w.(http.Flusher)
				chunk := make([]byte, chunkSize)
				for written := 0; written < totalStreamBytes; {
					select {
					case <-r.Context().Done():
						return
					default:
					}
					n, err := w.Write(chunk)
					serverWritten.Add(int64(n))
					written += n
					if flusher != nil {
						flusher.Flush()
					}
					if err != nil {
						return
					}
				}
			}))
			srv.EnableHTTP2 = enableH2
			srv.StartTLS()
			defer srv.Close()

			up, err := parseUpstream(srv.URL+"/dns-query", 5*time.Second, nil, nil)
			if err != nil {
				t.Fatalf("parseUpstream: %v", err)
			}
			doh := up.(*dohUpstream)
			defer doh.Close()

			tr := doh.client.Transport.(*http.Transport)
			pool := x509.NewCertPool()
			pool.AddCert(srv.Certificate())
			tr.TLSClientConfig.RootCAs = pool

			_, err = doh.ExchangeContext(context.Background(), makeDoHQuery("overflow.example.com"))
			if err == nil || !strings.Contains(err.Error(), "too large") {
				t.Fatalf("ExchangeContext error = %v, want size-limit error", err)
			}

			select {
			case <-handlerDone:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for server streaming handler to abort")
			}

			if got := serverWritten.Load(); got >= totalStreamBytes {
				t.Errorf("server wrote %d bytes (all %d bytes); expected client to abort early", got, totalStreamBytes)
			}
		})
	}
}
