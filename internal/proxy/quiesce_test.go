package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/cert"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/rules"
)

type quiesceTrackingResolver struct {
	resolveFn  func(ctx context.Context, host string, clientIP net.IP) (string, error)
	flushCount atomic.Int32
	idleCount  atomic.Int32
}

func (r *quiesceTrackingResolver) Resolve(ctx context.Context, host string, clientIP net.IP) (string, error) {
	if r.resolveFn != nil {
		return r.resolveFn(ctx, host, clientIP)
	}
	return "127.0.0.1", nil
}

func (r *quiesceTrackingResolver) Invalidate(string) {}
func (r *quiesceTrackingResolver) Close() error      { return nil }
func (r *quiesceTrackingResolver) FlushCache()       { r.flushCount.Add(1) }
func (r *quiesceTrackingResolver) CloseIdleConnections() {
	r.idleCount.Add(1)
}

func TestProxyServer_QuiesceHooks_CancelStalledDialAndKeepListenerBound(t *testing.T) {
	started := make(chan struct{})
	res := &quiesceTrackingResolver{
		resolveFn: func(ctx context.Context, host string, _ net.IP) (string, error) {
			if host == "stalled.example.com" {
				select {
				case <-started:
				default:
					close(started)
				}
				<-ctx.Done()
				return "", ctx.Err()
			}
			return "127.0.0.1", nil
		},
	}

	cfg := &config.Config{
		Server: config.ServerConfig{
			Address: "127.0.0.1",
			Port:    0,
			PACHost: "127.0.0.1",
		},
		Timeout: config.TimeoutConfig{Dial: 10},
	}
	ps := NewProxyServer(cfg, rules.NewRules(), &mockCertificateManager{}, res)
	if err := ps.Listen(); err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	go func() { _ = ps.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ps.Shutdown(ctx)
	}()

	// Verify OnNetworkChange cancels an in-flight stalled resolve/dial immediately.
	errCh := make(chan error, 1)
	go func() {
		_, err := ps.connectToRemote(context.Background(), "stalled.example.com", "443", "127.0.0.1:12345", "stalled.example.com", "stalled.example.com", []string{"http/1.1"})
		errCh <- err
	}()

	<-started
	ps.OnNetworkChange()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled after OnNetworkChange, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight dial was not cancelled promptly by OnNetworkChange")
	}

	if res.idleCount.Load() != 1 || res.flushCount.Load() != 1 {
		t.Fatalf("expected OnNetworkChange to call CloseIdleConnections(1) and FlushCache(1), got idle=%d flush=%d", res.idleCount.Load(), res.flushCount.Load())
	}

	// Verify a fresh dial immediately succeeds after OnNetworkChange.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	conn, err := ps.dialOutbound(context.Background(), ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("new dialOutbound after OnNetworkChange failed: %v", err)
	}
	_ = conn.Close()

	// Verify OnSleep cancels dial epoch and closes idle connections, while OnWake also flushes cache.
	sleepCtx, sleepCancel := ps.withDialEpoch(context.Background())
	defer sleepCancel()
	ps.OnSleep()
	select {
	case <-sleepCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("OnSleep did not cancel active dial epoch context")
	}
	if res.idleCount.Load() != 2 || res.flushCount.Load() != 1 {
		t.Fatalf("expected OnSleep to call CloseIdleConnections without FlushCache, got idle=%d flush=%d", res.idleCount.Load(), res.flushCount.Load())
	}

	wakeCtx, wakeCancel := ps.withDialEpoch(context.Background())
	defer wakeCancel()
	ps.OnWake()
	select {
	case <-wakeCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("OnWake did not cancel active dial epoch context")
	}
	if res.idleCount.Load() != 3 || res.flushCount.Load() != 2 {
		t.Fatalf("expected OnWake to call CloseIdleConnections and FlushCache, got idle=%d flush=%d", res.idleCount.Load(), res.flushCount.Load())
	}

	// Verify the proxy HTTP listener remained bound and serving throughout.
	resp, err := http.Get("http://" + ps.listener.Addr().String() + "/pac/test")
	if err != nil {
		t.Fatalf("proxy listener should remain bound after quiesce hooks: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /pac/test, got %d", resp.StatusCode)
	}
}

func TestProxyServer_ConcurrentQuiesceHooks(t *testing.T) {
	res := &quiesceTrackingResolver{}
	ps := NewProxyServer(&config.Config{}, rules.NewRules(), &mockCertificateManager{}, res)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				ctx, cancel := ps.withDialEpoch(context.Background())
				_ = ctx.Err()
				cancel()
			}
		}()
	}
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				ps.OnSleep()
				ps.OnWake()
				ps.OnNetworkChange()
			}
		}()
	}
	wg.Wait()
}

func TestProxyServer_QuiesceHooks_CloseActiveTunnelsAndAcceptNewConnections(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()

	var upClosedMu sync.Mutex
	var upClosedCh chan struct{}
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() {
					_ = conn.Close()
					upClosedMu.Lock()
					ch := upClosedCh
					upClosedMu.Unlock()
					if ch != nil {
						select {
						case ch <- struct{}{}:
						default:
						}
					}
				}()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	cfg := &config.Config{
		Server: config.ServerConfig{
			Address: "127.0.0.1",
			Port:    0,
			PACHost: "127.0.0.1",
		},
		Timeout: config.TimeoutConfig{Dial: 5},
	}
	ps := NewProxyServer(cfg, rules.NewRules(), &mockCertificateManager{}, &quiesceTrackingResolver{})
	ps.SetIdleTimeout(5 * time.Minute)
	if err := ps.Listen(); err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	go func() { _ = ps.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ps.Shutdown(ctx)
	}()

	openTunnel := func(t *testing.T) (net.Conn, *bufio.Reader) {
		t.Helper()
		c, err := net.DialTimeout("tcp", ps.listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upLn.Addr().String(), upLn.Addr().String()); err != nil {
			_ = c.Close()
			t.Fatalf("write CONNECT: %v", err)
		}
		br := bufio.NewReader(c)
		statusLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "200") {
			_ = c.Close()
			t.Fatalf("unexpected CONNECT response %q (err=%v)", statusLine, err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				_ = c.Close()
				t.Fatalf("read CONNECT headers: %v", err)
			}
			if line == "\r\n" {
				break
			}
		}
		if _, err := c.Write([]byte("ping")); err != nil {
			_ = c.Close()
			t.Fatalf("write tunnel ping: %v", err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
			_ = c.Close()
			t.Fatalf("read tunnel echo: got %q err=%v", string(buf), err)
		}
		return c, br
	}

	hooks := []struct {
		name string
		fn   func()
	}{
		{"OnSleep", ps.OnSleep},
		{"OnWake", ps.OnWake},
		{"OnNetworkChange", ps.OnNetworkChange},
	}

	for _, h := range hooks {
		t.Run(h.name, func(t *testing.T) {
			closed := make(chan struct{}, 1)
			upClosedMu.Lock()
			upClosedCh = closed
			upClosedMu.Unlock()

			clientConn, br := openTunnel(t)
			defer clientConn.Close()

			ps.mu.Lock()
			trackedBefore := len(ps.hijackedConns)
			ps.mu.Unlock()
			if trackedBefore != 1 {
				t.Fatalf("expected 1 tracked hijacked conn before %s, got %d", h.name, trackedBefore)
			}

			h.fn()

			// Client side must see EOF/close immediately (not wait for 5m idle timeout).
			_ = clientConn.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := br.Read(make([]byte, 1)); err == nil {
				t.Fatalf("expected client tunnel conn to be closed by %s", h.name)
			}

			// Upstream side must also be closed as tunnelWithIdle tears down both ends.
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Fatalf("upstream tunnel conn was not closed promptly by %s", h.name)
			}

			// All tunnelWithIdle goroutines and hijackedWG tracking must release cleanly.
			wgDone := make(chan struct{})
			go func() {
				ps.hijackedWG.Wait()
				close(wgDone)
			}()
			select {
			case <-wgDone:
			case <-time.After(time.Second):
				t.Fatalf("hijackedWG did not drain promptly after %s", h.name)
			}

			ps.mu.Lock()
			trackedAfter := len(ps.hijackedConns)
			shuttingDown := ps.shuttingDown
			ps.mu.Unlock()
			if trackedAfter != 0 {
				t.Fatalf("expected 0 tracked hijacked conns after %s, got %d", h.name, trackedAfter)
			}
			if shuttingDown {
				t.Fatalf("%s must not set shuttingDown", h.name)
			}
		})
	}

	// Subsequent CONNECT tunnel on the same listener must succeed after all lifecycle hooks.
	upClosedMu.Lock()
	upClosedCh = nil
	upClosedMu.Unlock()
	nextConn, _ := openTunnel(t)
	_ = nextConn.Close()
}

type githubQuiesceFixture struct {
	ps        *ProxyServer
	mitmRoots *x509.CertPool
	upLn      net.Listener
	handlerMu sync.Mutex
	upHandler func(conn net.Conn)
}

func newGitHubQuiesceFixture(t *testing.T) *githubQuiesceFixture {
	t.Helper()

	tmpDir := t.TempDir()
	certMgr, err := cert.NewCertificateManager(filepath.Join(tmpDir, "root.crt"), filepath.Join(tmpDir, "root.key"))
	if err != nil {
		t.Fatalf("NewCertificateManager: %v", err)
	}
	t.Cleanup(func() { _ = certMgr.Close() })

	caCert, caPriv, err := generateCA()
	if err != nil {
		t.Fatalf("generateCA: %v", err)
	}
	leaf, leafPriv, err := generateLeaf(caCert, caPriv)
	if err != nil {
		t.Fatalf("generateLeaf: %v", err)
	}
	upstreamCert := tls.Certificate{
		Certificate: [][]byte{leaf.Raw, caCert.Raw},
		PrivateKey:  leafPriv,
	}

	upLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{upstreamCert},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = upLn.Close() })

	fix := &githubQuiesceFixture{upLn: upLn}
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				fix.handlerMu.Lock()
				h := fix.upHandler
				fix.handlerMu.Unlock()
				if h != nil {
					h(tc)
				}
			}(c)
		}
	}()

	cfg := &config.Config{
		CheckHostname: "off",
		Server: config.ServerConfig{
			Address:    "127.0.0.1",
			Port:       0,
			PACHost:    "127.0.0.1",
			BufferSize: 16384,
		},
		Timeout: config.TimeoutConfig{Dial: 5},
		Limit:   config.LimitConfig{MaxConns: 1},
	}
	ps := NewProxyServer(cfg, rules.NewRules(), certMgr, &quiesceTrackingResolver{})
	ps.SetIdleTimeout(5 * time.Minute)
	ps.dialOutboundOverride = func(ctx context.Context, _ string, timeout time.Duration) (net.Conn, error) {
		var d net.Dialer
		d.Timeout = timeout
		return d.DialContext(ctx, "tcp", upLn.Addr().String())
	}
	if err := ps.Listen(); err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	go func() { _ = ps.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ps.Shutdown(ctx)
	})

	mitmRoots := x509.NewCertPool()
	mitmRoots.AppendCertsFromPEM(certMgr.GetRootCACertPEM())

	fix.ps = ps
	fix.mitmRoots = mitmRoots
	return fix
}

func (f *githubQuiesceFixture) setUpstreamHandler(h func(conn net.Conn)) {
	f.handlerMu.Lock()
	f.upHandler = h
	f.handlerMu.Unlock()
}

func (f *githubQuiesceFixture) openGitHubConn(t *testing.T) *tls.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", f.ps.listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	if _, err := io.WriteString(raw, "CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n"); err != nil {
		_ = raw.Close()
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(raw)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		_ = raw.Close()
		t.Fatalf("unexpected CONNECT response %q (err=%v)", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = raw.Close()
			t.Fatalf("read CONNECT headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	tc := tls.Client(raw, &tls.Config{
		ServerName: "github.com",
		RootCAs:    f.mitmRoots,
		NextProtos: []string{"http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		_ = tc.Close()
		t.Fatalf("client MITM handshake: %v", err)
	}
	return tc
}

func assertQuiesceDrained(t *testing.T, ps *ProxyServer, hookName string) {
	t.Helper()

	wgDone := make(chan struct{})
	go func() {
		ps.hijackedWG.Wait()
		close(wgDone)
	}()
	select {
	case <-wgDone:
	case <-time.After(time.Second):
		t.Fatalf("hijackedWG did not drain promptly after %s", hookName)
	}

	ps.mu.Lock()
	tracked := len(ps.hijackedConns)
	shuttingDown := ps.shuttingDown
	ps.mu.Unlock()
	if tracked != 0 {
		t.Fatalf("expected 0 tracked hijacked conns after %s, got %d", hookName, tracked)
	}
	if shuttingDown {
		t.Fatalf("%s must not set shuttingDown", hookName)
	}
	if active := ps.activeConns.Load(); active != 0 {
		t.Fatalf("expected 0 activeConns after %s, got %d", hookName, active)
	}
	if ps.semaphore != nil {
		deadline := time.Now().Add(time.Second)
		for len(ps.semaphore) != 0 {
			if time.Now().After(deadline) {
				t.Fatalf("expected semaphore to drain after %s, got %d in use", hookName, len(ps.semaphore))
			}
			time.Sleep(time.Millisecond)
		}
	}
}

func TestProxyServer_QuiesceHooks_CloseGitHubH1Upstream(t *testing.T) {
	fix := newGitHubQuiesceFixture(t)
	ps := fix.ps

	hooks := []struct {
		name string
		fn   func()
	}{
		{"OnSleep", ps.OnSleep},
		{"OnWake", ps.OnWake},
		{"OnNetworkChange", ps.OnNetworkChange},
	}

	for _, h := range hooks {
		t.Run(h.name+"/StalledReadResponse", func(t *testing.T) {
			reqSeen := make(chan struct{})
			remoteClosed := make(chan struct{})
			fix.setUpstreamHandler(func(conn net.Conn) {
				defer close(remoteClosed)
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_ = req.Body.Close()
				close(reqSeen)
				// Stall without sending response headers; wait for proxy to close remote.
				_, _ = io.Copy(io.Discard, br)
			})

			clientConn := fix.openGitHubConn(t)
			defer clientConn.Close()

			if _, err := io.WriteString(clientConn, "GET /owner/repo HTTP/1.1\r\nHost: github.com\r\n\r\n"); err != nil {
				t.Fatalf("write request: %v", err)
			}
			select {
			case <-reqSeen:
			case <-time.After(time.Second):
				t.Fatal("upstream did not receive request")
			}

			h.fn()

			select {
			case <-remoteClosed:
			case <-time.After(time.Second):
				t.Fatalf("upstream remote socket was not closed promptly by %s during ReadResponse", h.name)
			}
			assertQuiesceDrained(t, ps, h.name)
		})

		t.Run(h.name+"/StalledRespWrite", func(t *testing.T) {
			remoteClosed := make(chan struct{})
			fix.setUpstreamHandler(func(conn net.Conn) {
				defer close(remoteClosed)
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_ = req.Body.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
				// Stall mid-stream while serveGitHubH1 blocks in resp.Write.
				_, _ = io.Copy(io.Discard, br)
			})

			clientConn := fix.openGitHubConn(t)
			defer clientConn.Close()

			if _, err := io.WriteString(clientConn, "GET /owner/repo HTTP/1.1\r\nHost: github.com\r\n\r\n"); err != nil {
				t.Fatalf("write request: %v", err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(clientConn), nil)
			if err != nil {
				t.Fatalf("read response headers: %v", err)
			}
			buf := make([]byte, 5)
			if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != "hello" {
				t.Fatalf("read first chunk = (%q, %v), want (hello, nil)", string(buf), err)
			}

			h.fn()

			select {
			case <-remoteClosed:
			case <-time.After(time.Second):
				t.Fatalf("upstream remote socket was not closed promptly by %s during resp.Write", h.name)
			}
			_ = resp.Body.Close()
			assertQuiesceDrained(t, ps, h.name)
		})

		t.Run(h.name+"/StalledRedirectDrainNoFollowUpDial", func(t *testing.T) {
			origDial := dialInternUpstream
			t.Cleanup(func() { dialInternUpstream = origDial })

			var internDials atomic.Int32
			dialInternUpstream = func(_ *ProxyServer, _ context.Context, _, _ string) (net.Conn, error) {
				internDials.Add(1)
				return nil, errors.New("unexpected follow-up intern dial after quiesce")
			}

			redirectSent := make(chan struct{})
			remoteClosed := make(chan struct{})
			fix.setUpstreamHandler(func(conn net.Conn) {
				defer close(remoteClosed)
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_ = req.Body.Close()
				// Send 302 with incomplete body so githubRoundTrip blocks in redirect drain io.Copy.
				_, _ = io.WriteString(conn, "HTTP/1.1 302 Found\r\nLocation: https://codeload.github.com/owner/repo/tar.gz/refs/tags/v1.0\r\nContent-Length: 1024\r\n\r\npartial")
				close(redirectSent)
				_, _ = io.Copy(io.Discard, br)
			})

			clientConn := fix.openGitHubConn(t)
			defer clientConn.Close()

			if _, err := io.WriteString(clientConn, "GET /owner/repo/archive/v1.0.tar.gz HTTP/1.1\r\nHost: github.com\r\n\r\n"); err != nil {
				t.Fatalf("write request: %v", err)
			}
			select {
			case <-redirectSent:
			case <-time.After(time.Second):
				t.Fatal("upstream did not send redirect")
			}
			// Wait briefly for githubRoundTrip to enter io.Copy(io.Discard, resp.Body).
			time.Sleep(20 * time.Millisecond)

			h.fn()

			select {
			case <-remoteClosed:
			case <-time.After(time.Second):
				t.Fatalf("upstream remote socket was not closed promptly by %s during redirect drain", h.name)
			}
			assertQuiesceDrained(t, ps, h.name)
			if got := internDials.Load(); got != 0 {
				t.Fatalf("expected 0 follow-up intern dials after %s, got %d", h.name, got)
			}
		})
	}

	// Verify a fresh GitHub request succeeds on the same proxy listener after quiesce.
	fix.setUpstreamHandler(func(conn net.Conn) {
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_ = req.Body.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	})
	nextConn := fix.openGitHubConn(t)
	defer nextConn.Close()
	if _, err := io.WriteString(nextConn, "GET /owner/repo HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write post-quiesce request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(nextConn), nil)
	if err != nil {
		t.Fatalf("read post-quiesce response: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || string(body) != "ok" {
		t.Fatalf("post-quiesce body = (%q, %v), want (ok, nil)", string(body), err)
	}
}

type closeNotifyConn struct {
	net.Conn
	closeOnce sync.Once
	closed    chan struct{}
}

func (c *closeNotifyConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func TestProxyServer_QuiesceHooks_CloseFetchInternUpstream(t *testing.T) {
	fix := newGitHubQuiesceFixture(t)
	ps := fix.ps
	fix.setUpstreamHandler(func(conn net.Conn) {
		_, _ = io.Copy(io.Discard, conn)
	})

	hooks := []struct {
		name string
		fn   func()
	}{
		{"OnSleep", ps.OnSleep},
		{"OnWake", ps.OnWake},
		{"OnNetworkChange", ps.OnNetworkChange},
	}

	for _, h := range hooks {
		t.Run(h.name+"/StalledOutWrite", func(t *testing.T) {
			origDial := dialInternUpstream
			t.Cleanup(func() { dialInternUpstream = origDial })

			dialed := make(chan struct{})
			rcClosed := make(chan struct{})
			dialInternUpstream = func(_ *ProxyServer, _ context.Context, _, _ string) (net.Conn, error) {
				clientSide, serverSide := net.Pipe()
				t.Cleanup(func() { _ = serverSide.Close() })
				close(dialed)
				// Never read from serverSide so unbuffered net.Pipe blocks out.Write(idleRC).
				return &closeNotifyConn{Conn: clientSide, closed: rcClosed}, nil
			}

			clientConn := fix.openGitHubConn(t)
			defer clientConn.Close()

			if _, err := io.WriteString(clientConn, "GET /owner/repo/tar.gz/refs/tags/v1.0 HTTP/1.1\r\nHost: github.com\r\n\r\n"); err != nil {
				t.Fatalf("write request: %v", err)
			}
			select {
			case <-dialed:
			case <-time.After(time.Second):
				t.Fatal("intern upstream was not dialed")
			}
			// Allow fetchIntern to enter out.Write(idleRC).
			time.Sleep(20 * time.Millisecond)

			h.fn()

			select {
			case <-rcClosed:
			case <-time.After(time.Second):
				t.Fatalf("fetchIntern rc was not closed promptly by %s during out.Write", h.name)
			}
			assertQuiesceDrained(t, ps, h.name)
		})

		t.Run(h.name+"/StalledReadResponse", func(t *testing.T) {
			origDial := dialInternUpstream
			t.Cleanup(func() { dialInternUpstream = origDial })

			reqSeen := make(chan struct{})
			rcClosed := make(chan struct{})
			dialInternUpstream = func(_ *ProxyServer, _ context.Context, _, _ string) (net.Conn, error) {
				clientSide, serverSide := net.Pipe()
				go func() {
					defer serverSide.Close()
					defer close(rcClosed)
					br := bufio.NewReader(serverSide)
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					_ = req.Body.Close()
					close(reqSeen)
					// Stall without headers while fetchIntern blocks in http.ReadResponse.
					_, _ = io.Copy(io.Discard, br)
				}()
				return clientSide, nil
			}

			clientConn := fix.openGitHubConn(t)
			defer clientConn.Close()

			if _, err := io.WriteString(clientConn, "GET /owner/repo/tar.gz/refs/tags/v1.0 HTTP/1.1\r\nHost: github.com\r\n\r\n"); err != nil {
				t.Fatalf("write request: %v", err)
			}
			select {
			case <-reqSeen:
			case <-time.After(time.Second):
				t.Fatal("intern upstream did not receive request")
			}

			h.fn()

			select {
			case <-rcClosed:
			case <-time.After(time.Second):
				t.Fatalf("fetchIntern rc was not closed promptly by %s during ReadResponse", h.name)
			}
			assertQuiesceDrained(t, ps, h.name)
		})

		t.Run(h.name+"/StalledConnBodyStreaming", func(t *testing.T) {
			origDial := dialInternUpstream
			t.Cleanup(func() { dialInternUpstream = origDial })

			rcClosed := make(chan struct{})
			dialInternUpstream = func(_ *ProxyServer, _ context.Context, _, _ string) (net.Conn, error) {
				clientSide, serverSide := net.Pipe()
				go func() {
					defer serverSide.Close()
					defer close(rcClosed)
					br := bufio.NewReader(serverSide)
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					_ = req.Body.Close()
					_, _ = io.WriteString(serverSide, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nchunk\r\n")
					// Stall mid-stream while connBody is streaming to client.
					_, _ = io.Copy(io.Discard, br)
				}()
				return clientSide, nil
			}

			clientConn := fix.openGitHubConn(t)
			defer clientConn.Close()

			if _, err := io.WriteString(clientConn, "GET /owner/repo/tar.gz/refs/tags/v1.0 HTTP/1.1\r\nHost: github.com\r\n\r\n"); err != nil {
				t.Fatalf("write request: %v", err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(clientConn), nil)
			if err != nil {
				t.Fatalf("read response headers: %v", err)
			}
			buf := make([]byte, 5)
			if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != "chunk" {
				t.Fatalf("read first chunk = (%q, %v), want (chunk, nil)", string(buf), err)
			}

			h.fn()

			select {
			case <-rcClosed:
			case <-time.After(time.Second):
				t.Fatalf("fetchIntern rc was not closed promptly by %s during connBody streaming", h.name)
			}
			_ = resp.Body.Close()
			assertQuiesceDrained(t, ps, h.name)
		})

		t.Run(h.name+"/StalledRedirectDrainNoFollowUpDial", func(t *testing.T) {
			origDial := dialInternUpstream
			t.Cleanup(func() { dialInternUpstream = origDial })

			var dialCount atomic.Int32
			redirectSent := make(chan struct{})
			rcClosed := make(chan struct{})
			dialInternUpstream = func(_ *ProxyServer, _ context.Context, _, _ string) (net.Conn, error) {
				if dialCount.Add(1) > 1 {
					return nil, errors.New("unexpected follow-up redirect dial after quiesce")
				}
				clientSide, serverSide := net.Pipe()
				go func() {
					defer serverSide.Close()
					defer close(rcClosed)
					br := bufio.NewReader(serverSide)
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					_ = req.Body.Close()
					_, _ = io.WriteString(serverSide, "HTTP/1.1 302 Found\r\nLocation: https://objects.githubusercontent.com/blob/1\r\nContent-Length: 1024\r\n\r\npartial")
					close(redirectSent)
					_, _ = io.Copy(io.Discard, br)
				}()
				return clientSide, nil
			}

			clientConn := fix.openGitHubConn(t)
			defer clientConn.Close()

			if _, err := io.WriteString(clientConn, "GET /owner/repo/tar.gz/refs/tags/v1.0 HTTP/1.1\r\nHost: github.com\r\n\r\n"); err != nil {
				t.Fatalf("write request: %v", err)
			}
			select {
			case <-redirectSent:
			case <-time.After(time.Second):
				t.Fatal("intern upstream did not send redirect")
			}
			// Wait briefly for fetchIntern to enter redirect body drain.
			time.Sleep(20 * time.Millisecond)

			h.fn()

			select {
			case <-rcClosed:
			case <-time.After(time.Second):
				t.Fatalf("fetchIntern rc was not closed promptly by %s during redirect drain", h.name)
			}
			assertQuiesceDrained(t, ps, h.name)
			if got := dialCount.Load(); got != 1 {
				t.Fatalf("expected exactly 1 intern dial (no follow-up redirect) after %s, got %d", h.name, got)
			}
		})
	}
}

func TestProxyServer_OnReload_PreservesActiveGitHubTransfers(t *testing.T) {
	fix := newGitHubQuiesceFixture(t)
	ps := fix.ps

	t.Run("ServeGitHubH1", func(t *testing.T) {
		release := make(chan struct{})
		fix.setUpstreamHandler(func(conn net.Conn) {
			br := bufio.NewReader(conn)
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			_ = req.Body.Close()
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nbefore\r\n")
			<-release
			_, _ = io.WriteString(conn, "5\r\nafter\r\n0\r\n\r\n")
		})

		clientConn := fix.openGitHubConn(t)
		defer clientConn.Close()

		if _, err := io.WriteString(clientConn, "GET /owner/repo HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatalf("write request: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(clientConn), nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		first := make([]byte, 6)
		if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "before" {
			t.Fatalf("read first chunk = (%q, %v), want (before, nil)", string(first), err)
		}

		ps.OnReload()
		close(release)

		rest, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(rest) != "after" {
			t.Fatalf("active serveGitHubH1 transfer aborted across OnReload: got (%q, %v), want (after, nil)", string(rest), err)
		}
		assertQuiesceDrained(t, ps, "OnReload/ServeGitHubH1")
	})

	t.Run("FetchInternStreaming", func(t *testing.T) {
		origDial := dialInternUpstream
		t.Cleanup(func() { dialInternUpstream = origDial })

		fix.setUpstreamHandler(func(conn net.Conn) {
			_, _ = io.Copy(io.Discard, conn)
		})

		release := make(chan struct{})
		dialInternUpstream = func(_ *ProxyServer, _ context.Context, _, _ string) (net.Conn, error) {
			clientSide, serverSide := net.Pipe()
			go func() {
				defer serverSide.Close()
				br := bufio.NewReader(serverSide)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_ = req.Body.Close()
				_, _ = io.WriteString(serverSide, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nbefore\r\n")
				<-release
				_, _ = io.WriteString(serverSide, "5\r\nafter\r\n0\r\n\r\n")
			}()
			return clientSide, nil
		}

		clientConn := fix.openGitHubConn(t)
		defer clientConn.Close()

		if _, err := io.WriteString(clientConn, "GET /owner/repo/tar.gz/refs/tags/v1.0 HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatalf("write request: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(clientConn), nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		first := make([]byte, 6)
		if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "before" {
			t.Fatalf("read first chunk = (%q, %v), want (before, nil)", string(first), err)
		}

		ps.OnReload()
		close(release)

		rest, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(rest) != "after" {
			t.Fatalf("active fetchIntern transfer aborted across OnReload: got (%q, %v), want (after, nil)", string(rest), err)
		}
		assertQuiesceDrained(t, ps, "OnReload/FetchInternStreaming")
	})
}

func TestProxyServer_QuiesceEpoch_ConcurrentAndShutdown(t *testing.T) {
	ps := NewProxyServer(&config.Config{}, rules.NewRules(), &mockCertificateManager{}, &quiesceTrackingResolver{})

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				ctx, cancel := ps.withQuiesceEpoch(context.Background())
				_ = ctx.Err()
				cancel()
			}
		}()
	}
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				ps.OnSleep()
				ps.OnWake()
				ps.OnNetworkChange()
				ps.OnReload()
			}
		}()
	}
	wg.Wait()

	// Shutdown must automatically cancel quiesce-derived contexts via serverContext().
	qCtx, cancel := ps.withQuiesceEpoch(context.Background())
	defer cancel()
	if qCtx.Err() != nil {
		t.Fatalf("expected active quiesce context before Shutdown, got %v", qCtx.Err())
	}
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), time.Second)
	defer shutdownCancel()
	if err := ps.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	select {
	case <-qCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("Shutdown did not cancel quiesce-derived context")
	}
}

func TestProxyServer_HandleTransparentConn_QuiesceClosesGitHubUpstream(t *testing.T) {
	fix := newGitHubQuiesceFixture(t)
	ps := fix.ps

	reqSeen := make(chan struct{})
	remoteClosed := make(chan struct{})
	fix.setUpstreamHandler(func(conn net.Conn) {
		defer close(remoteClosed)
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_ = req.Body.Close()
		close(reqSeen)
		_, _ = io.Copy(io.Discard, br)
	})

	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		ps.HandleTransparentConn(serverSide, "140.82.121.4", "443", "10.0.0.2:55000", 0)
	}()

	tc := tls.Client(clientSide, &tls.Config{
		ServerName: "github.com",
		RootCAs:    fix.mitmRoots,
		NextProtos: []string{"http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("transparent MITM handshake: %v", err)
	}
	if _, err := io.WriteString(tc, "GET /owner/repo HTTP/1.1\r\nHost: github.com\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	select {
	case <-reqSeen:
	case <-time.After(time.Second):
		t.Fatal("upstream did not receive transparent request")
	}

	ps.OnNetworkChange()

	select {
	case <-remoteClosed:
	case <-time.After(time.Second):
		t.Fatal("transparent GitHub upstream was not closed promptly by OnNetworkChange")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("HandleTransparentConn did not exit promptly after OnNetworkChange")
	}
	assertQuiesceDrained(t, ps, "HandleTransparentConn/OnNetworkChange")
}

func TestProxyServer_OnLightSleep_DrainsIdleDNSWithoutDisruptingActiveTraffic(t *testing.T) {
	// Nil receiver must be a safe no-op.
	(*ProxyServer)(nil).OnLightSleep()

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()

	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	res := &quiesceTrackingResolver{}
	cfg := &config.Config{
		Server: config.ServerConfig{
			Address: "127.0.0.1",
			Port:    0,
			PACHost: "127.0.0.1",
		},
		Timeout: config.TimeoutConfig{Dial: 5},
	}
	ps := NewProxyServer(cfg, rules.NewRules(), &mockCertificateManager{}, res)
	ps.SetIdleTimeout(5 * time.Minute)
	if err := ps.Listen(); err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	go func() { _ = ps.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ps.Shutdown(ctx)
	}()

	conn, err := net.DialTimeout("tcp", ps.listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	target := upLn.Addr().String()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 Connection Established, got %d", resp.StatusCode)
	}

	dialCtx, dialCancel := ps.withDialEpoch(context.Background())
	defer dialCancel()
	quiesceCtx, quiesceCancel := ps.withQuiesceEpoch(context.Background())
	defer quiesceCancel()

	ps.OnLightSleep()

	if res.idleCount.Load() != 1 || res.flushCount.Load() != 0 {
		t.Fatalf("after OnLightSleep: idle=%d flush=%d, want 1 and 0", res.idleCount.Load(), res.flushCount.Load())
	}
	if err := dialCtx.Err(); err != nil {
		t.Fatalf("OnLightSleep must not cancel dial epoch, got %v", err)
	}
	if err := quiesceCtx.Err(); err != nil {
		t.Fatalf("OnLightSleep must not cancel quiesce epoch, got %v", err)
	}

	// Active hijacked tunnel must remain open and pass data cleanly.
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	const payload = "ping-through-light-doze\n"
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("write after OnLightSleep failed: %v", err)
	}
	got, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read after OnLightSleep failed: %v", err)
	}
	if got != payload {
		t.Fatalf("echo mismatch after OnLightSleep: got %q, want %q", got, payload)
	}
}
