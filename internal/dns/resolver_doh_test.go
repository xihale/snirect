package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
		t.Errorf("DialContext = nil, want non-nil")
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
		tr := doh.client.Transport.(*http.Transport)
		assertDoHTransportConfig(t, tr, 5*time.Second)
	})

	t.Run("lazy ExchangeContext fallback uses shared helper", func(t *testing.T) {
		respIP := net.ParseIP("192.0.2.11").To4()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeDoHOKResponse(w, r, respIP)
		}))
		defer srv.Close()

		u := &dohUpstream{
			addr:   srv.URL,
			client: &http.Client{Timeout: 4 * time.Second},
			dialer: &net.Dialer{Timeout: 4 * time.Second},
		}
		defer u.Close()

		reply, err := u.ExchangeContext(context.Background(), makeDoHQuery("lazy.example.com"))
		if err != nil {
			t.Fatalf("ExchangeContext: %v", err)
		}
		if reply == nil || len(reply.Answer) == 0 {
			t.Fatalf("expected non-empty reply, got %v", reply)
		}
		tr, ok := u.client.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("expected *http.Transport after lazy init, got %T", u.client.Transport)
		}
		assertDoHTransportConfig(t, tr, 4*time.Second)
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
