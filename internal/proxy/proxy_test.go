package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/cert"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/rules"
)

// TestTunnel 测试基本的双向隧道功能
func TestTunnel(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	ps := &ProxyServer{
		Config: &config.Config{
			Server: config.ServerConfig{
				BufferSize: 65536, // default 64KB
			},
		},
	}

	done := make(chan struct{})
	go func() {
		ps.tunnel(c1, c2)
		close(done)
	}()

	// 发送测试数据
	msg1 := []byte("hello from c1 to c2")
	msg2 := []byte("hello from c2 to c1")

	if _, err := c1.Write(msg1); err != nil {
		t.Fatalf("c1 write failed: %v", err)
	}
	if _, err := c2.Write(msg2); err != nil {
		t.Fatalf("c2 write failed: %v", err)
	}

	// 验证双向接收
	c2Recv := make([]byte, len(msg1))
	n, err := c2.Read(c2Recv)
	if err != nil && err != io.EOF {
		t.Fatalf("c2 read failed: %v", err)
	}
	if n != len(msg1) {
		t.Fatalf("c2 received %d bytes, want %d", n, len(msg1))
	}
	if string(c2Recv[:n]) != string(msg1) {
		t.Fatalf("c2 received %q, want %q", c2Recv[:n], msg1)
	}

	c1Recv := make([]byte, len(msg2))
	n, err = c1.Read(c1Recv)
	if err != nil && err != io.EOF {
		t.Fatalf("c1 read failed: %v", err)
	}
	if n != len(msg2) {
		t.Fatalf("c1 received %d bytes, want %d", n, len(msg2))
	}
	if string(c1Recv[:n]) != string(msg2) {
		t.Fatalf("c1 received %q, want %q", c1Recv[:n], msg2)
	}

	// 关闭一侧，确认 tunnel 正确退出
	c1.Close()
	select {
	case <-done:
		// tunnel 正常退出
	case <-time.After(5 * time.Second):
		t.Fatal("tunnel did not exit within 5 seconds after closing c1")
	}
}

// TestTunnel_SingleSideClose 测试一侧关闭时隧道的行为
func TestTunnel_SingleSideClose(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	ps := &ProxyServer{
		Config: &config.Config{
			Server: config.ServerConfig{
				BufferSize: 65536,
			},
		},
	}

	done := make(chan struct{})
	go func() {
		ps.tunnel(c1, c2)
		close(done)
	}()

	// 只从一侧写入数据，然后关闭该侧
	_, _ = c1.Write([]byte("test data"))
	time.Sleep(100 * time.Millisecond) // 给时间让数据传递

	// 关闭 c1，tunnel 应该退出
	c1.Close()

	select {
	case <-done:
		// success
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel did not exit after c1 close")
	}
}

// TestTunnel_GoroutineLeak 测试 tunnel 不会泄漏 goroutine
func TestTunnel_GoroutineLeak(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	ps := &ProxyServer{
		Config: &config.Config{
			Server: config.ServerConfig{
				BufferSize: 65536,
			},
		},
	}

	before := runtime.NumGoroutine()

	done := make(chan struct{})
	go func() {
		ps.tunnel(c1, c2)
		close(done)
	}()

	// 快速关闭一侧以触发退出
	c1.Close()
	<-done

	// 检查 goroutine 数量是否恢复
	after := runtime.NumGoroutine()
	if after > before+2 { // 允许少量临时增长
		t.Fatalf("possible goroutine leak: before=%d, after=%d", before, after)
	}
}

// mockCertificateManager is a test double for interfaces.CertificateManager.
type mockCertificateManager struct{}

func (m *mockCertificateManager) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return nil, nil
}
func (m *mockCertificateManager) GetRootCACertPEM() []byte {
	return []byte("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----")
}
func (m *mockCertificateManager) Close() error { return nil }

// TestHandleHTTP_CertDownload tests that the CERT endpoint returns the root CA PEM.
func TestHandleHTTP_CertDownload(t *testing.T) {
	ps := &ProxyServer{
		CA: &mockCertificateManager{},
	}

	req := httptest.NewRequest("GET", "/CERT/root.crt", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rr := httptest.NewRecorder()
	ps.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "BEGIN CERTIFICATE") {
		t.Error("response body does not contain certificate PEM")
	}
	ct := rr.Header().Get("Content-Type")
	if ct != "application/x-x509-ca-cert" {
		t.Errorf("Content-Type: got %q, want application/x-x509-ca-cert", ct)
	}
}

// TestHandleHTTP_Redirect tests that valid absolute HTTP proxy requests redirect
// to HTTPS while origin-form paths and non-HTTP schemes are rejected without redirect.
func TestHandleHTTP_Redirect(t *testing.T) {
	ps := &ProxyServer{
		Config: &config.Config{
			Server: config.ServerConfig{
				Port: 7654,
			},
		},
		CA: &mockCertificateManager{},
	}

	tests := []struct {
		name     string
		target   string
		wantCode int
		wantLoc  string
	}{
		{
			name:     "absolute http proxy request",
			target:   "http://example.com/foo",
			wantCode: http.StatusMovedPermanently,
			wantLoc:  "https://example.com/foo",
		},
		{
			name:     "absolute http proxy request with query",
			target:   "http://example.com/foo?bar=1&baz=2",
			wantCode: http.StatusMovedPermanently,
			wantLoc:  "https://example.com/foo?bar=1&baz=2",
		},
		{
			name:     "absolute http proxy request with pac path upgrades instead of serving local pac",
			target:   "http://example.com/pac/",
			wantCode: http.StatusMovedPermanently,
			wantLoc:  "https://example.com/pac/",
		},
		{
			name:     "absolute http proxy request with cert path upgrades instead of serving local cert",
			target:   "http://example.com/CERT/root.crt",
			wantCode: http.StatusMovedPermanently,
			wantLoc:  "https://example.com/CERT/root.crt",
		},
		{
			name:     "origin-form open redirect attempt",
			target:   "/example.com/open-redirect-marker",
			wantCode: http.StatusNotFound,
			wantLoc:  "",
		},
		{
			name:     "scheme-relative double-slash path",
			target:   "//example.com/path",
			wantCode: http.StatusNotFound,
			wantLoc:  "",
		},
		{
			name:     "scheme-relative double-slash pac path",
			target:   "//example.com/pac/",
			wantCode: http.StatusNotFound,
			wantLoc:  "",
		},
		{
			name:     "origin-form unknown path",
			target:   "/favicon.ico",
			wantCode: http.StatusNotFound,
			wantLoc:  "",
		},
		{
			name:     "non-http absolute scheme",
			target:   "ftp://example.com/file",
			wantCode: http.StatusNotFound,
			wantLoc:  "",
		},
		{
			name:     "absolute http url without host",
			target:   "http:///example.com/foo",
			wantCode: http.StatusNotFound,
			wantLoc:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.target, nil)
			rr := httptest.NewRecorder()
			ps.ServeHTTP(rr, req)

			if rr.Code != tt.wantCode {
				t.Fatalf("status: got %d, want %d", rr.Code, tt.wantCode)
			}
			loc := rr.Header().Get("Location")
			if loc != tt.wantLoc {
				t.Fatalf("Location: got %q, want %q", loc, tt.wantLoc)
			}
		})
	}
}

// TestShouldIntercept tests the logic of deciding whether to MITM.
func TestShouldIntercept(t *testing.T) {
	// Helper to create ProxyServer with given settings. Fresh rules per case:
	// a shared instance would leak entries across subtests.
	makePS := func(checkHostname string, hasAlter, hasVerifyOff bool) *ProxyServer {
		rls := rules.NewRules()
		if hasAlter {
			rls.AlterHostname["example.com"] = "fake.com"
		}
		if hasVerifyOff {
			rls.CertVerify["example.com"] = false
		}
		ps := &ProxyServer{
			Config: &config.Config{CheckHostname: checkHostname},
		}
		ps.SwapRules(rls)
		return ps
	}

	tests := []struct {
		name          string
		host          string
		port          string
		checkHostname string
		hasAlter      bool
		hasVerifyOff  bool
		want          bool
	}{
		// Port not 443 -> never intercept
		{"port 80", "example.com", "80", "loose", false, false, false},
		// Port 443, no rules at all -> pass through with the original
		// certificate, whatever the global verification setting says
		{"no rules, verif enabled", "example.com", "443", "loose", false, false, false},
		{"no rules, verif disabled", "example.com", "443", "off", false, false, false},
		// Port 443, alter rule present -> intercept (any global setting)
		{"alter rule, verif enabled", "example.com", "443", "loose", true, false, true},
		{"alter rule, verif disabled", "example.com", "443", "off", true, false, true},
		// Per-host verify-off rule pins interception even without an alter rule
		{"per-host verify off", "example.com", "443", "loose", false, true, true},
		// Hook-owned host (github codeload fix) intercepts even rule-less
		{"hook host", "github.com", "443", "loose", false, false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ps := makePS(tt.checkHostname, tt.hasAlter, tt.hasVerifyOff)
			got := ps.shouldIntercept(tt.host, tt.port)
			if got != tt.want {
				t.Fatalf("shouldIntercept: got %v, want %v", got, tt.want)
			}
		})
	}
}

// TestDetermineSNI tests SNI determination based on rules.
func TestDetermineSNI(t *testing.T) {
	baseRules := rules.NewRules()
	ps := &ProxyServer{
		Config: &config.Config{},
	}
	ps.SwapRules(baseRules)

	// No rule -> returns original host
	if sn := ps.determineSNI("example.com", "example.com"); sn != "example.com" {
		t.Errorf("no rule: got %s, want example.com", sn)
	}

	// Alter rule to change SNI
	baseRules.AlterHostname["example.com"] = "changed.com"
	if sn := ps.determineSNI("example.com", "example.com"); sn != "changed.com" {
		t.Errorf("replacement: got %s, want changed.com", sn)
	}

	// Alter rule to empty string strips SNI -> returns empty string
	baseRules.AlterHostname["example.com"] = ""
	if sn := ps.determineSNI("example.com", "example.com"); sn != "" {
		t.Errorf("strip: got %q, want empty string", sn)
	}
}

// mockResolver is a test double for interfaces.Resolver.
type mockResolver struct {
	resolveFunc    func(ctx context.Context, host string, clientIP net.IP) (string, error)
	invalidateFunc func(host string)
}

func (m *mockResolver) Resolve(ctx context.Context, host string, clientIP net.IP) (string, error) {
	return m.resolveFunc(ctx, host, clientIP)
}

func (m *mockResolver) Invalidate(host string) {
	if m.invalidateFunc != nil {
		m.invalidateFunc(host)
	}
}

func (m *mockResolver) Close() error { return nil }

// TestDirectTunnel_DNSFailure tests that directTunnel handles DNS resolution failure gracefully.
func TestDirectTunnel_DNSFailure(t *testing.T) {
	mock := &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "", fmt.Errorf("DNS lookup failed")
		},
	}
	ps := &ProxyServer{
		Config:   &config.Config{},
		Resolver: mock,
	}
	c1, c2 := net.Pipe()
	// directTunnel should call c1.Close() and return without panicking.
	ps.directTunnel(context.Background(), c1, "example.com", "443")
	// c1 should be closed
	_, err := c1.Write([]byte("test"))
	if err == nil {
		t.Error("expected clientConn to be closed")
	}
	c2.Close()
}

// TestDirectTunnel_ConnectFailure tests that directTunnel handles connection failure gracefully.
func TestDirectTunnel_ConnectFailure(t *testing.T) {
	// Resolver returns an IP that will refuse connection (non-listening)
	mock := &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil // but we will dial a port that is not listening
		},
	}
	ps := &ProxyServer{
		Config: &config.Config{
			Timeout: config.TimeoutConfig{Dial: 1},
		},
		Resolver: mock,
	}
	c1, _ := net.Pipe()
	// Use a port that is unlikely to be listening
	ps.directTunnel(context.Background(), c1, "example.com", "9") // port 9 is typically unused
	// Should attempt dial, fail, close c1
	_, err := c1.Write([]byte("test"))
	if err == nil {
		t.Error("expected clientConn to be closed after dial failure")
	}
}

// TestConnectToRemote_DNSFailure tests that connectToRemote returns error when DNS resolution fails.
func TestConnectToRemote_DNSFailure(t *testing.T) {
	mock := &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "", fmt.Errorf("DNS resolution failed")
		},
	}
	ps := &ProxyServer{
		Config:   &config.Config{},
		Resolver: mock,
	}
	_, err := ps.connectToRemote(context.Background(), "example.com", "443", "192.168.1.1", "example.com", "example.com", []string{"http/1.1"})
	if err == nil {
		t.Fatal("expected DNS error")
	}
	if !strings.Contains(err.Error(), "DNS resolution failed") {
		t.Errorf("error %q doesn't contain DNS", err.Error())
	}
}

// TestConnectToRemote_DialFailure tests that connectToRemote returns error when dialing fails.
func TestConnectToRemote_DialFailure(t *testing.T) {
	mock := &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil // resolve to loopback but use an unused port
		},
	}
	ps := &ProxyServer{
		Config: &config.Config{
			Timeout: config.TimeoutConfig{Dial: 1},
		},
		Resolver: mock,
	}
	// Port 9 is typically unused and will cause connection refused.
	_, err := ps.connectToRemote(context.Background(), "example.com", "9", "192.168.1.1", "example.com", "example.com", []string{"http/1.1"})
	if err == nil {
		t.Fatal("expected dial failure")
	}
	if !strings.Contains(err.Error(), "dial failed") {
		t.Errorf("error %q doesn't indicate dial failure", err.Error())
	}
}

// TestConnectToRemote_TLSFailure tests that connectToRemote returns error when TLS handshake fails.
func TestConnectToRemote_TLSFailure(t *testing.T) {
	// Start a raw TCP listener that accepts and immediately closes.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	go func() {
		conn, _ := ln.Accept()
		if conn != nil {
			conn.Close()
		}
	}()

	mock := &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil
		},
	}
	ps := &ProxyServer{
		Config: &config.Config{
			Timeout: config.TimeoutConfig{Dial: 5},
		},
		Resolver: mock,
	}

	_, err = ps.connectToRemote(context.Background(), "example.com", port, "192.168.1.1", "example.com", "example.com", []string{"http/1.1"})
	if err == nil {
		t.Fatal("expected TLS handshake failure")
	}
}

// nonHijacker is a http.ResponseWriter that does NOT implement Hijacker.
type nonHijacker struct{}

func (n *nonHijacker) Header() http.Header {
	return http.Header{}
}

// TestProxy_HTTPS_CONNECT is an integration test that performs a full HTTPS CONNECT through the proxy.
func TestProxy_HTTPS_CONNECT(t *testing.T) {
	// Setup CA
	tmpDir := t.TempDir()
	caCertPath := filepath.Join(tmpDir, "root.crt")
	caKeyPath := filepath.Join(tmpDir, "root.key")
	certMgr, err := cert.NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("NewCertManager failed: %v", err)
	}
	defer certMgr.Close()

	// Create rules: map target.example to 127.0.0.1 (loopback) and give it an
	// SNI-rewrite (to itself) so shouldIntercept picks the MITM path — MITM
	// selection is rule-driven, never keyed on CheckHostname.
	sharedRules := rules.NewRules()
	sharedRules.Hosts["target.example"] = "127.0.0.1"
	sharedRules.AlterHostname["target.example"] = "target.example"
	cfgRules := sharedRules

	// Proxy configuration: port 0 lets the kernel pick a free port (Listen()
	// writes the real port back into cfg.Server.Port), which avoids bind races
	// across repeated/parallel runs.
	cfg := &config.Config{
		CheckHostname: "off",
		Server: config.ServerConfig{
			Address:    "127.0.0.1",
			Port:       0,
			BufferSize: 65536,
		},
	}

	// Create resolver and proxy server
	resolver := dns.NewResolver(cfg, cfgRules)
	srv := NewProxyServer(cfg, cfgRules, certMgr, resolver)

	// Listen is non-blocking: bind first so the assigned port is visible
	// before Serve starts accepting. Doing both in a goroutine races the
	// Port write against the read below under -race.
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() {
		if err := srv.Serve(); err != nil && !strings.Contains(err.Error(), "Server closed") {
			t.Errorf("Proxy server error: %v", err)
		}
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	proxyPort := cfg.Server.Port
	if proxyPort == 0 {
		t.Fatal("proxy did not start on a port")
	}
	t.Logf("Proxy listening on port %d", proxyPort)

	// Start a test HTTPS server that will be the upstream
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	defer ts.Close()

	tsURL, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	upstreamPort := tsURL.Port()
	targetHost := "target.example"

	// HTTP client using the proxy, skipping TLS verification of the proxy's cert
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPort))
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		},
	}

	reqURL := fmt.Sprintf("https://%s:%s/", targetHost, upstreamPort)
	t.Logf("Requesting %s", reqURL)
	resp, err := client.Get(reqURL)
	if err != nil {
		t.Fatalf("HTTP request through proxy failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected HTTP status: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading response body: %v", err)
	}
	if string(body) != "OK" {
		t.Errorf("unexpected response body: %s", body)
	}
}

// TestConnect_CertRejectEvent drives a full MITM CONNECT with a "pinning"
// client — one that aborts the handshake after receiving our leaf cert — and
// asserts the OnClientCertReject callback fires with the uid and src from
// X-Snirect-Uid / X-Snirect-Src only when a valid X-Snirect-Token is supplied.
// Requests with a missing or wrong token must be rejected without firing the
// callback, and an authenticated flow without attribution headers must stay
// silent.
func TestConnect_CertRejectEvent(t *testing.T) {
	tmpDir := t.TempDir()
	certMgr, err := cert.NewCertificateManager(filepath.Join(tmpDir, "root.crt"), filepath.Join(tmpDir, "root.key"))
	if err != nil {
		t.Fatalf("NewCertManager failed: %v", err)
	}
	defer certMgr.Close()

	sharedRules := rules.NewRules()
	sharedRules.Hosts["target.example"] = "127.0.0.1"
	sharedRules.AlterHostname["target.example"] = "target.example"

	cfg := &config.Config{
		CheckHostname: "off",
		Server: config.ServerConfig{
			Address:    "127.0.0.1",
			Port:       0,
			BufferSize: 65536,
		},
	}
	resolver := dns.NewResolver(cfg, sharedRules)
	srv := NewProxyServer(cfg, sharedRules, certMgr, resolver)
	const sessionToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	srv.SetInternalAuthToken(sessionToken)

	events := make(chan struct {
		uid  int
		src  string
		host string
	}, 4)
	srv.OnClientCertReject = func(uid int, src, host, reason string) {
		events <- struct {
			uid  int
			src  string
			host string
		}{uid, src, host}
	}

	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go srv.Serve()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	// Upstream must sit on 443 for shouldIntercept to route the CONNECT into
	// MITM (port != 443 is always a direct tunnel). Binding 443 needs
	// CAP_NET_BIND_SERVICE — run the suite under `unshare -Urn` where that
	// capability exists; otherwise skip rather than fake the path.
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	_ = ts.Listener.Close()
	ln443, err := net.Listen("tcp", "127.0.0.1:443")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:443 (needs CAP_NET_BIND_SERVICE, try `unshare -Urn go test`): %v", err)
	}
	ts.Listener = ln443
	ts.StartTLS()
	defer ts.Close()

	// pinnedClient performs a CONNECT through the proxy and, if accepted with
	// 200, runs the client side of the TLS handshake with a
	// VerifyPeerCertificate that always fails — the signature of a
	// certificate-pinning app. Returns the CONNECT response head and TLS error.
	pinnedClient := func(token, uid, src string) (string, error) {
		conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.Server.Port))
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()
		req := "CONNECT target.example:443 HTTP/1.1\r\nHost: target.example:443\r\n"
		if token != "" {
			req += "X-Snirect-Token: " + token + "\r\n"
		}
		if uid != "" {
			req += "X-Snirect-Uid: " + uid + "\r\n"
		}
		if src != "" {
			req += "X-Snirect-Src: " + src + "\r\n"
		}
		req += "\r\n"
		if _, err := conn.Write([]byte(req)); err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}
		// Drain the CONNECT response without over-reading (byte-at-a-time so
		// the buffered reader can't swallow the first TLS bytes).
		head := make([]byte, 0, 128)
		one := make([]byte, 1)
		for !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
			if _, err := io.ReadFull(conn, one); err != nil {
				t.Fatalf("read CONNECT response: %v", err)
			}
			head = append(head, one[0])
		}
		headStr := string(head)
		if !strings.Contains(headStr, "200") {
			return headStr, nil
		}
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: "target.example",
			VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
				return errors.New("pinning: leaf cert not trusted by app")
			},
		})
		return headStr, tlsConn.Handshake()
	}

	// 1. Missing token with spoofed attribution headers: must be rejected (403)
	//    and must not fire OnClientCertReject.
	head, _ := pinnedClient("", "10123", "10.0.0.2:54321")
	if !strings.Contains(head, "403") {
		t.Fatalf("missing token: expected 403 response, got %q", head)
	}
	select {
	case ev := <-events:
		t.Fatalf("unexpected cert-reject event for unauthenticated flow: %+v", ev)
	case <-time.After(300 * time.Millisecond):
	}

	// 2. Wrong token with spoofed attribution headers: must be rejected (403)
	//    and must not fire OnClientCertReject.
	wrongToken := "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	head, _ = pinnedClient(wrongToken, "10123", "10.0.0.2:54321")
	if !strings.Contains(head, "403") {
		t.Fatalf("wrong token: expected 403 response, got %q", head)
	}
	select {
	case ev := <-events:
		t.Fatalf("unexpected cert-reject event for wrong-token flow: %+v", ev)
	case <-time.After(300 * time.Millisecond):
	}

	// 3. Valid token with attribution headers: CONNECT succeeds, pinned client
	//    aborts TLS, and OnClientCertReject fires with uid and src.
	head, hsErr := pinnedClient(sessionToken, "10123", "10.0.0.2:54321")
	if !strings.Contains(head, "200") {
		t.Fatalf("valid token: expected 200 response, got %q", head)
	}
	if hsErr == nil {
		t.Fatal("expected pinned client handshake to fail")
	}

	select {
	case ev := <-events:
		if ev.uid != 10123 {
			t.Errorf("event uid: got %d, want 10123", ev.uid)
		}
		if ev.host != "target.example" {
			t.Errorf("event host: got %q", ev.host)
		}
		if ev.src != "10.0.0.2:54321" {
			t.Errorf("event src: got %q, want 10.0.0.2:54321", ev.src)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnClientCertReject did not fire for an authenticated pinned client with uid")
	}

	// 4. Authenticated anonymous flow (no uid/src): handshake fails the same
	//    way but no event fires.
	head, hsErr = pinnedClient(sessionToken, "", "")
	if !strings.Contains(head, "200") {
		t.Fatalf("authenticated anonymous flow: expected 200 response, got %q", head)
	}
	if hsErr == nil {
		t.Fatal("expected pinned client handshake to fail")
	}
	select {
	case ev := <-events:
		t.Fatalf("unexpected cert-reject event for header-less flow: %+v", ev)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestHandleConnect_InternalAuthToken(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	ps := &ProxyServer{}
	ps.SetInternalAuthToken(token)

	cases := []struct {
		name      string
		hdrToken  string
		wantValid bool
	}{
		{name: "missing", hdrToken: "", wantValid: false},
		{name: "wrong_same_len", hdrToken: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", wantValid: false},
		{name: "wrong_short", hdrToken: "012345", wantValid: false},
		{name: "valid", hdrToken: token, wantValid: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodConnect, "https://target.example:443", nil)
			req.Host = "target.example:443"
			req.Header.Set("X-Snirect-Uid", "10123")
			req.Header.Set("X-Snirect-Src", "10.0.0.2:54321")
			if tc.hdrToken != "" {
				req.Header.Set("X-Snirect-Token", tc.hdrToken)
			}

			if got := ps.hasValidInternalAuth(req); got != tc.wantValid {
				t.Fatalf("hasValidInternalAuth() = %v, want %v", got, tc.wantValid)
			}

			rr := httptest.NewRecorder()
			ps.ServeHTTP(rr, req)
			if !tc.wantValid {
				if rr.Code != http.StatusForbidden {
					t.Fatalf("status = %d, want %d", rr.Code, http.StatusForbidden)
				}
			} else if rr.Code == http.StatusForbidden {
				t.Fatalf("valid token unexpectedly rejected with 403")
			}
		})
	}

	// Desktop mode (unset token) must allow CONNECT without X-Snirect-Token.
	desktopPS := &ProxyServer{}
	req := httptest.NewRequest(http.MethodConnect, "https://target.example:443", nil)
	req.Host = "target.example:443"
	if !desktopPS.hasValidInternalAuth(req) {
		t.Fatal("desktop mode (empty token) should allow CONNECT")
	}
	rr := httptest.NewRecorder()
	desktopPS.ServeHTTP(rr, req)
	if rr.Code == http.StatusForbidden {
		t.Fatal("desktop mode unexpectedly returned 403")
	}
}
func (n *nonHijacker) Write([]byte) (int, error) { return 0, nil }
func (n *nonHijacker) WriteHeader(int)           {}

// TestHijackConnection_Error tests that hijackConnection returns an error when the ResponseWriter is not a Hijacker.
func TestHijackConnection_Error(t *testing.T) {
	ps := &ProxyServer{}
	w := &nonHijacker{}
	_, err := ps.hijackConnection(w)
	if err == nil {
		t.Error("expected error from non-hijack writer")
	}
}

// TestHandleHTTP_PAC_WithFile tests the PAC endpoint when a custom pac file exists in the config directory.
func TestHandleHTTP_PAC_WithFile(t *testing.T) {
	appDir := filepath.Join(t.TempDir(), "snirect")
	config.SetAppDataDirForTest(t, appDir)
	if err := os.MkdirAll(appDir, 0700); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	// Write a custom PAC file
	pacPath := filepath.Join(appDir, "pac")
	pacContent := "function FindProxyForURL(url, host) { return \"PROXY custom.com:9999\"; }"
	if err := os.WriteFile(pacPath, []byte(pacContent), 0644); err != nil {
		t.Fatalf("write pac failed: %v", err)
	}

	ps := &ProxyServer{
		Config: &config.Config{
			Server: config.ServerConfig{
				PACHost: "custom.com",
				Port:    9999,
			},
		},
		CA: &mockCertificateManager{},
	}

	req := httptest.NewRequest("GET", "/pac/anything", nil)
	rr := httptest.NewRecorder()
	ps.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "PROXY custom.com:9999") {
		t.Errorf("PAC content unexpected: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Header().Get("Content-Type"), "application/x-ns-proxy-autoconfig") {
		t.Errorf("Content-Type: got %q, want application/x-ns-proxy-autoconfig", rr.Header().Get("Content-Type"))
	}
}

func TestUpstreamTLSResumption_VerifiesAndIsolates(t *testing.T) {
	now := time.Now()
	leaf, caCert, pool, err := generateChain(now.Add(24*time.Hour), true, "alpha.example")
	if err != nil {
		t.Fatalf("generateChain: %v", err)
	}
	// Build a second key/cert so we can construct a tls.Certificate for the upstream listener.
	caCert2, caPriv2, err := generateCA()
	if err != nil {
		t.Fatalf("generateCA: %v", err)
	}
	leaf2, leafPriv2, err := generateLeaf(caCert2, caPriv2)
	if err != nil {
		t.Fatalf("generateLeaf: %v", err)
	}
	_ = leaf
	_ = caCert
	_ = pool

	upstreamCert := tls.Certificate{
		Certificate: [][]byte{leaf2.Raw, caCert2.Raw},
		PrivateKey:  leafPriv2,
	}
	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{upstreamCert},
		NextProtos:   []string{"http/1.1"},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err == nil {
					_, _ = tc.Write([]byte("ok"))
				}
			}(c)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	rls := rules.NewRules()
	ps := NewProxyServer(&config.Config{
		Timeout: config.TimeoutConfig{Dial: 5},
	}, rls, nil, &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil
		},
	})

	// 1. First connection to leaf.example.com (full handshake)
	c1, err := ps.connectToRemote(context.Background(), "leaf.example.com", port, "127.0.0.1:1000", "leaf.example.com", "shared-sni.example", []string{"http/1.1"})
	if err != nil {
		t.Fatalf("connect 1: %v", err)
	}
	buf := make([]byte, 2)
	_, _ = io.ReadFull(c1, buf)
	c1.Close()
	if c1.ConnectionState().DidResume {
		t.Fatal("first handshake should not resume")
	}

	// 2. Second connection to same host + remoteAddr -> must resume, keep PeerCertificates, and still go through verifyConnCert.
	c2, err := ps.connectToRemote(context.Background(), "leaf.example.com", port, "127.0.0.1:1000", "leaf.example.com", "shared-sni.example", []string{"http/1.1"})
	if err != nil {
		t.Fatalf("connect 2: %v", err)
	}
	_, _ = io.ReadFull(c2, buf)
	st2 := c2.ConnectionState()
	c2.Close()
	if !st2.DidResume {
		t.Fatal("second handshake to same host+remoteAddr should resume")
	}
	if len(st2.PeerCertificates) == 0 {
		t.Fatal("resumed session missing PeerCertificates")
	}

	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(caCert2)
	strictPolicy := rules.CertPolicy{Enabled: true, Strict: true}
	if !verifyConnCert(c2, "leaf.example.com", "", strictPolicy, false, upstreamPool) {
		t.Fatal("resumed session with matching hostname should pass verifyConnCert")
	}
	if verifyConnCert(c2, "wrong.example.com", "", strictPolicy, false, upstreamPool) {
		t.Fatal("resumed session with wrong hostname must still be rejected by verifyConnCert")
	}

	// 3. Different host sharing identical remoteAddr and targetSNI must NOT reuse leaf.example.com's session.
	c3, err := ps.connectToRemote(context.Background(), "isolated.example.com", port, "127.0.0.1:1000", "isolated.example.com", "shared-sni.example", []string{"http/1.1"})
	if err != nil {
		t.Fatalf("connect 3: %v", err)
	}
	_, _ = io.ReadFull(c3, buf)
	st3 := c3.ConnectionState()
	c3.Close()
	if st3.DidResume {
		t.Fatal("distinct host sharing targetSNI+remoteAddr must not hit cached session")
	}

	// 4. Transparent/TUN mode (host is bare IP): distinct clientSNI with identical host+remoteAddr+targetSNI must NOT collide.
	c4, err := ps.connectToRemote(context.Background(), "127.0.0.1", port, "127.0.0.1:1000", "origin-a.example", "", []string{"http/1.1"})
	if err != nil {
		t.Fatalf("connect 4: %v", err)
	}
	_, _ = io.ReadFull(c4, buf)
	c4.Close()
	c5, err := ps.connectToRemote(context.Background(), "127.0.0.1", port, "127.0.0.1:1000", "origin-b.example", "", []string{"http/1.1"})
	if err != nil {
		t.Fatalf("connect 5: %v", err)
	}
	_, _ = io.ReadFull(c5, buf)
	st5 := c5.ConnectionState()
	c5.Close()
	if st5.DidResume {
		t.Fatal("distinct clientSNI in transparent mode must not hit cached session")
	}
}

func TestClientTLSResumption(t *testing.T) {
	tmpDir := t.TempDir()
	certMgr, err := cert.NewCertificateManager(filepath.Join(tmpDir, "root.crt"), filepath.Join(tmpDir, "root.key"))
	if err != nil {
		t.Fatalf("NewCertificateManager: %v", err)
	}
	defer certMgr.Close()

	sharedRules := rules.NewRules()
	sharedRules.Hosts["target.example"] = "127.0.0.1"
	sharedRules.AlterHostname["target.example"] = "target.example"

	cfg := &config.Config{
		CheckHostname: "off",
		Server: config.ServerConfig{
			Address:    "127.0.0.1",
			Port:       0,
			BufferSize: 65536,
		},
		Timeout: config.TimeoutConfig{Dial: 5},
	}
	resolver := dns.NewResolver(cfg, sharedRules)
	srv := NewProxyServer(cfg, sharedRules, certMgr, resolver)
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go srv.Serve()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	defer ts.Close()
	tsURL, _ := url.Parse(ts.URL)
	upstreamPort := tsURL.Port()

	clientCache := tls.NewLRUClientSessionCache(16)
	dialThroughProxy := func() bool {
		conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.Server.Port))
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()
		req := fmt.Sprintf("CONNECT target.example:%s HTTP/1.1\r\nHost: target.example:%s\r\n\r\n", upstreamPort, upstreamPort)
		if _, err := conn.Write([]byte(req)); err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}
		head := make([]byte, 0, 128)
		one := make([]byte, 1)
		for !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
			if _, err := io.ReadFull(conn, one); err != nil {
				t.Fatalf("read CONNECT resp: %v", err)
			}
			head = append(head, one[0])
		}
		tc := tls.Client(conn, &tls.Config{
			ServerName:         "target.example",
			InsecureSkipVerify: true,
			ClientSessionCache: clientCache,
		})
		if err := tc.Handshake(); err != nil {
			t.Fatalf("client handshake: %v", err)
		}
		_, _ = tc.Write([]byte("GET / HTTP/1.1\r\nHost: target.example\r\nConnection: close\r\n\r\n"))
		_, _ = io.ReadAll(tc)
		return tc.ConnectionState().DidResume
	}

	if dialThroughProxy() {
		t.Fatal("first client connection should not resume")
	}
	if !dialThroughProxy() {
		t.Fatal("second client connection should resume via shared SessionTicketKeys")
	}
}

func TestTunnel_UnidirectionalActivePastIdle(t *testing.T) {
	c1Client, c1Proxy := net.Pipe()
	c2Proxy, c2Server := net.Pipe()
	defer c1Client.Close()
	defer c2Server.Close()

	ps := &ProxyServer{
		Config: &config.Config{
			Server: config.ServerConfig{BufferSize: 65536},
		},
	}

	const idle = 120 * time.Millisecond
	done := make(chan struct{})
	go func() {
		ps.tunnelWithIdle(c1Proxy, c2Proxy, idle)
		close(done)
	}()

	// Stream continuously in one direction for ~280ms (> 2x idle) while reverse direction is completely silent.
	readDone := make(chan int, 1)
	go func() {
		buf := make([]byte, 64)
		total := 0
		for {
			n, err := c2Server.Read(buf)
			total += n
			if err != nil {
				readDone <- total
				return
			}
		}
	}()

	const ticks = 9
	for i := 0; i < ticks; i++ {
		if _, err := c1Client.Write([]byte("ping")); err != nil {
			t.Fatalf("write failed at tick %d (premature idle teardown?): %v", i, err)
		}
		time.Sleep(30 * time.Millisecond)
	}

	// Now go silent; tunnel should exit due to idle timeout shortly after ~120ms.
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel did not exit after both sides went idle")
	}

	got := <-readDone
	if got != ticks*4 {
		t.Fatalf("received %d bytes, want %d", got, ticks*4)
	}
}

func TestProxyServer_ShutdownInterruptsHijackedTunnel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer ln.Close()
	_, upstreamPort, _ := net.SplitHostPort(ln.Addr().String())

	upstreamAccepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			upstreamAccepted <- c
		}
	}()

	cfg := &config.Config{
		Server:  config.ServerConfig{Address: "127.0.0.1", Port: 0, BufferSize: 65536},
		Timeout: config.TimeoutConfig{Dial: 5},
	}
	srv := NewProxyServer(cfg, rules.NewRules(), &mockCertificateManager{}, &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil
		},
	})
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go srv.Serve()

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.Server.Port))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	req := fmt.Sprintf("CONNECT direct.example:%s HTTP/1.1\r\nHost: direct.example:%s\r\n\r\n", upstreamPort, upstreamPort)
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	head := make([]byte, 0, 64)
	one := make([]byte, 1)
	for !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
		if _, err := io.ReadFull(conn, one); err != nil {
			t.Fatalf("read CONNECT resp: %v", err)
		}
		head = append(head, one[0])
	}

	up := <-upstreamAccepted
	defer up.Close()

	// Shutdown must close active hijacked tunnel and return promptly.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(one); err == nil {
		t.Fatal("expected hijacked client connection to be closed by Shutdown")
	}
}

func TestDirectTunnel_InvalidatesDNSOnDialFailure(t *testing.T) {
	var invalidated string
	mock := &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil
		},
		invalidateFunc: func(host string) {
			invalidated = host
		},
	}
	ps := NewProxyServer(&config.Config{
		Timeout: config.TimeoutConfig{Dial: 1},
	}, rules.NewRules(), nil, mock)
	c1, c2 := net.Pipe()
	defer c2.Close()

	ps.directTunnel(context.Background(), c1, "bad.example", "9")
	if invalidated != "bad.example" {
		t.Fatalf("expected DNS invalidation for bad.example, got %q", invalidated)
	}
}

func TestShutdownWhileSemaphoreSaturated(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upstream listen: %v", err)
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
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	srv := NewProxyServer(&config.Config{
		Timeout: config.TimeoutConfig{Dial: 2},
	}, rules.NewRules(), nil, &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil
		},
	})
	srv.semaphore = make(chan struct{}, 1)
	srv.server = &http.Server{Handler: srv}

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.server.Serve(proxyLn)
	}()

	// 1. Saturate MaxConns=1 with an active CONNECT tunnel.
	c1, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	defer c1.Close()
	_, _ = fmt.Fprintf(c1, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upLn.Addr().String(), upLn.Addr().String())
	br1 := bufio.NewReader(c1)
	line1, err := br1.ReadString('\n')
	if err != nil || !strings.Contains(line1, "200") {
		t.Fatalf("connect 1 expected 200, got %q (err=%v)", line1, err)
	}
	for {
		l, err := br1.ReadString('\n')
		if err != nil || l == "\r\n" {
			break
		}
	}

	// 2. Second CONNECT blocks on semaphore; cancelling its context must return 503 cleanly.
	reqCtx, reqCancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodConnect, "http://"+upLn.Addr().String(), nil)
	req.Host = upLn.Addr().String()
	rec := httptest.NewRecorder()
	done2 := make(chan struct{})
	go func() {
		srv.ServeHTTP(rec, req)
		close(done2)
	}()
	time.Sleep(20 * time.Millisecond)
	reqCancel()
	select {
	case <-done2:
	case <-time.After(time.Second):
		t.Fatal("blocked handleConnect did not abort on request context cancellation")
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on cancelled semaphore wait, got %d", rec.Code)
	}

	// 3. Shutdown must close hijacked tunnel first and return without deadlocking.
	sdCtx, sdCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer sdCancel()
	if err := srv.Shutdown(sdCtx); err != nil {
		t.Fatalf("Shutdown deadlocked or failed: %v", err)
	}
	<-serveErr
}

func TestHandleTransparentConn_DirectTunnelAndSNIPeek(t *testing.T) {
	// Upstream TLS server for a non-intercepted SNI: must receive the client's
	// untouched ClientHello and complete TLS directly (client sees upstream cert).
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
	var gotUpstreamSNI string
	upLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{upstreamCert},
		NextProtos:   []string{"http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			gotUpstreamSNI = hello.ServerName
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer upLn.Close()
	go func() {
		c, err := upLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		tc := c.(*tls.Conn)
		if err := tc.Handshake(); err == nil {
			_, _ = tc.Write([]byte("DIRECT-OK"))
		}
	}()

	rls := rules.NewRules()
	// No rule for direct.example -> bare IP :443 peeks SNI and direct-tunnels.
	cfg := &config.Config{
		Timeout: config.TimeoutConfig{Dial: 5},
		Server:  config.ServerConfig{BufferSize: 16384},
	}
	srv := NewProxyServer(cfg, rls, &mockCertificateManager{}, &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return host, nil
		},
	})
	srv.dialOutboundOverride = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", upLn.Addr().String(), timeout)
	}

	clientSide, serverSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleTransparentConn(serverSide, "1.2.3.4", "443", "10.0.0.1:40000", 0)
	}()

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	tc := tls.Client(clientSide, &tls.Config{
		ServerName: "leaf.example.com",
		RootCAs:    roots,
		NextProtos: []string{"http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("direct tunnel TLS handshake failed: %v", err)
	}
	body, err := io.ReadAll(tc)
	if err != nil {
		t.Fatalf("read direct body: %v", err)
	}
	_ = tc.Close()
	<-done

	if string(body) != "DIRECT-OK" {
		t.Fatalf("direct body = %q, want %q", string(body), "DIRECT-OK")
	}
	if gotUpstreamSNI != "leaf.example.com" {
		t.Fatalf("upstream saw SNI %q, want %q", gotUpstreamSNI, "leaf.example.com")
	}
}

func TestHandleTransparentConn_MITM_SNIRewrite_ALPN_And_CertReject(t *testing.T) {
	tmpDir := t.TempDir()
	certMgr, err := cert.NewCertificateManager(filepath.Join(tmpDir, "root.crt"), filepath.Join(tmpDir, "root.key"))
	if err != nil {
		t.Fatalf("NewCertificateManager: %v", err)
	}
	defer certMgr.Close()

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

	seenSNIs := make(chan string, 4)
	upLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{upstreamCert},
		NextProtos:   []string{"h2", "http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			seenSNIs <- hello.ServerName
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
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
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err == nil {
					_, _ = tc.Write([]byte("MITM-OK:" + tc.ConnectionState().NegotiatedProtocol))
				}
			}(c)
		}
	}()

	rls := rules.NewRules()
	rls.AlterHostname["target.example"] = "rewritten.example"
	cfg := &config.Config{
		CheckHostname: "off",
		Timeout:       config.TimeoutConfig{Dial: 5},
		Server:        config.ServerConfig{BufferSize: 16384},
	}
	srv := NewProxyServer(cfg, rls, certMgr, &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return host, nil
		},
	})
	srv.dialOutboundOverride = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", upLn.Addr().String(), timeout)
	}

	rejectEvents := make(chan struct {
		uid    int
		src    string
		host   string
		reason string
	}, 2)
	srv.OnClientCertReject = func(uid int, src, host, reason string) {
		rejectEvents <- struct {
			uid    int
			src    string
			host   string
			reason string
		}{uid, src, host, reason}
	}

	// 1. MITM with bare-IP :443, SNI rewrite, and h2 ALPN negotiation.
	mitmRoots := x509.NewCertPool()
	mitmRoots.AppendCertsFromPEM(certMgr.GetRootCACertPEM())

	client1, server1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		srv.HandleTransparentConn(server1, "20.205.243.168", "443", "10.0.0.1:41001", 10123)
	}()

	tc1 := tls.Client(client1, &tls.Config{
		ServerName: "target.example",
		RootCAs:    mitmRoots,
		NextProtos: []string{"h2", "http/1.1"},
	})
	if err := tc1.Handshake(); err != nil {
		t.Fatalf("MITM TLS handshake failed: %v", err)
	}
	if proto := tc1.ConnectionState().NegotiatedProtocol; proto != "h2" {
		t.Fatalf("negotiated ALPN = %q, want %q", proto, "h2")
	}
	body1, err := io.ReadAll(tc1)
	if err != nil {
		t.Fatalf("read MITM body: %v", err)
	}
	_ = tc1.Close()
	<-done1

	if string(body1) != "MITM-OK:h2" {
		t.Fatalf("MITM body = %q, want %q", string(body1), "MITM-OK:h2")
	}
	if sni := <-seenSNIs; sni != "rewritten.example" {
		t.Fatalf("upstream saw SNI %q, want %q", sni, "rewritten.example")
	}

	// 2. Pinning client rejects our leaf cert -> OnClientCertReject fires with uid, src, host.
	client2, server2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		srv.HandleTransparentConn(server2, "20.205.243.168", "443", "10.0.0.1:41002", 10456)
	}()

	tc2 := tls.Client(client2, &tls.Config{
		ServerName: "target.example",
		VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			return errors.New("pinning: untrusted leaf")
		},
	})
	if err := tc2.Handshake(); err == nil {
		t.Fatal("expected pinning client handshake to fail")
	}
	_ = tc2.Close()
	<-done2
	<-seenSNIs

	select {
	case ev := <-rejectEvents:
		if ev.uid != 10456 || ev.src != "10.0.0.1:41002" || ev.host != "20.205.243.168" || ev.reason == "" {
			t.Fatalf("unexpected OnClientCertReject event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnClientCertReject did not fire for transparent pinning client")
	}
}

func TestHandleTransparentConn_ShutdownAndSemaphore(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upstream listen: %v", err)
	}
	defer upLn.Close()
	upAccepted := make(chan net.Conn, 1)
	go func() {
		c, err := upLn.Accept()
		if err == nil {
			upAccepted <- c
		}
	}()

	cfg := &config.Config{
		Limit:   config.LimitConfig{MaxConns: 1},
		Timeout: config.TimeoutConfig{Dial: 5},
		Server:  config.ServerConfig{BufferSize: 16384},
	}
	srv := NewProxyServer(cfg, rules.NewRules(), &mockCertificateManager{}, &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil
		},
	})
	_, upPort, _ := net.SplitHostPort(upLn.Addr().String())

	// 1. First transparent flow holds the single semaphore slot (no Listen/Serve).
	c1Client, c1Proxy := net.Pipe()
	defer c1Client.Close()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		srv.HandleTransparentConn(c1Proxy, "127.0.0.1", upPort, "10.0.0.1:50001", 0)
	}()
	upConn := <-upAccepted
	defer upConn.Close()

	// 2. Second transparent flow blocks on semaphore.
	c2Client, c2Proxy := net.Pipe()
	defer c2Client.Close()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		srv.HandleTransparentConn(c2Proxy, "127.0.0.1", upPort, "10.0.0.1:50002", 0)
	}()
	time.Sleep(20 * time.Millisecond)

	// 3. Shutdown must cancel ctx (unblocking c2), close active c1, and drain cleanly.
	sdCtx, sdCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer sdCancel()
	if err := srv.Shutdown(sdCtx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}

	select {
	case <-done1:
	case <-time.After(time.Second):
		t.Fatal("active transparent flow did not exit on Shutdown")
	}
	select {
	case <-done2:
	case <-time.After(time.Second):
		t.Fatal("semaphore-blocked transparent flow did not exit on Shutdown")
	}
}

func TestHandleHTTP_PAC_DynamicFromRules(t *testing.T) {
	config.SetAppDataDirForTest(t, t.TempDir())

	r, err := rules.LoadRules()
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	ps := &ProxyServer{
		Config: &config.Config{
			Server: config.ServerConfig{
				PACHost: "127.0.0.1",
				Port:    7654,
			},
		},
		CA: &mockCertificateManager{},
	}
	ps.SwapRules(r)

	req := httptest.NewRequest("GET", "/pac/?t=1", nil)
	rr := httptest.NewRecorder()
	ps.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rr.Code)
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := rr.Header().Get("Content-Type"); !strings.Contains(got, "application/x-ns-proxy-autoconfig") {
		t.Errorf("Content-Type = %q, want application/x-ns-proxy-autoconfig", got)
	}

	body := rr.Body.String()
	for _, want := range []string{`"bsky.app": 1`, `"twitter.com": 1`, `"x.com": 1`, `"docker.io": 1`, `PROXY 127.0.0.1:7654`} {
		if !strings.Contains(body, want) {
			t.Errorf("dynamic PAC missing %q", want)
		}
	}
	for _, bad := range []string{`"*`, `"co.jp": 1`, `"co.uk": 1`, `"co.nz": 1`, `"com.tw": 1`} {
		if strings.Contains(body, bad) {
			t.Errorf("dynamic PAC unexpectedly contains %q", bad)
		}
	}

	// Second request hits the cache and returns identical output.
	rr2 := httptest.NewRecorder()
	ps.ServeHTTP(rr2, httptest.NewRequest("GET", "/pac/?t=2", nil))
	if rr2.Body.String() != body {
		t.Fatal("cached PAC response differed from first response")
	}
	if !ps.pacCached {
		t.Fatal("expected PAC cache to be populated")
	}
}

func TestHandleHTTP_PAC_IgnoresUntouchedLegacyFile(t *testing.T) {
	appDir := filepath.Join(t.TempDir(), "snirect")
	config.SetAppDataDirForTest(t, appDir)
	if err := os.MkdirAll(appDir, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// Exact untouched legacy DefaultPAC written by earlier versions.
	legacyPAC := `var domains = {
  "*audiomack.com": 1,
  "*google*": 1,
  "*google.com": 1,
  "*nicovideo.jp": 1,
  "*twitch.tv": 1,
  "android.com": 1,
  "apkmirror.com": 1,
  "archive.org": 1,
  "archiveofourown.org": 1,
  "audiomack.com": 1,
  "bamgrid.com": 1,
  "bbc.com": 1,
  "behance.net": 1,
  "bilibili.tv": 1,
  "blogger.com": 1,
  "cdn-telegram.org": 1,
  "character.ai": 1,
  "claude.ai": 1,
  "co.jp": 1,
  "co.nz": 1,
  "co.uk": 1,
  "com.tw": 1,
  "dailymotion.com": 1,
  "discord.com": 1,
  "discord.gg": 1,
  "discordapp.com": 1,
  "discordapp.net": 1,
  "disneyplus.com": 1,
  "docker.com": 1,
  "dropbox.com": 1,
  "duckduckgo.com": 1,
  "e-hentai.org": 1,
  "ecosia.org": 1,
  "ehgt.org": 1,
  "ehtracker.org": 1,
  "ehwiki.org": 1,
  "etsy.com": 1,
  "exhentai.org": 1,
  "eyny.com": 1,
  "f-droid.org": 1,
  "facebook.com": 1,
  "fanbox.cc": 1,
  "fbcdn.net": 1,
  "fdroid.org": 1,
  "flickr.com": 1,
  "gelbooru.com": 1,
  "ggpht.com": 1,
  "github.com": 1,
  "githubusercontent.com": 1,
  "google.com": 1,
  "googlevideo.com": 1,
  "gravatar.com": 1,
  "greasyfork.org": 1,
  "gstatic.com": 1,
  "hentaiverse.org": 1,
  "huggingface.co": 1,
  "ig.me": 1,
  "imgur.com": 1,
  "instagr.am": 1,
  "instagram.com": 1,
  "itch.io": 1,
  "jsdelivr.net": 1,
  "live.com": 1,
  "lumalabs.ai": 1,
  "mediawiki.org": 1,
  "mega.io": 1,
  "mega.nz": 1,
  "mit.edu": 1,
  "netflix.com": 1,
  "nicovideo.jp": 1,
  "nyaa.si": 1,
  "nyt.com": 1,
  "nytimes.com": 1,
  "ok.ru": 1,
  "okx.com": 1,
  "patreon.com": 1,
  "patreonusercontent.com": 1,
  "pinimg.com": 1,
  "pinterest.com": 1,
  "pixeldrain.com": 1,
  "pixiv.net": 1,
  "pornhub.com": 1,
  "prismic.io": 1,
  "proton.me": 1,
  "pximg.net": 1,
  "quora.com": 1,
  "redd.it": 1,
  "reddit.com": 1,
  "redditmedia.com": 1,
  "redditstatic.com": 1,
  "rfi.fr": 1,
  "rumble.com": 1,
  "rutube.ru": 1,
  "spotify.com": 1,
  "startpage.com": 1,
  "steamcommunity.com": 1,
  "steampowered.com": 1,
  "t.me": 1,
  "telegram.me": 1,
  "telegram.org": 1,
  "telesco.pe": 1,
  "tg.dev": 1,
  "thetvdb.com": 1,
  "tumblr.com": 1,
  "twitch.tv": 1,
  "v2ex.com": 1,
  "vercel.app": 1,
  "vimeo.com": 1,
  "vrchat.com": 1,
  "w.wiki": 1,
  "whatsapp.com": 1,
  "whatsapp.net": 1,
  "wikibooks.org": 1,
  "wikidata.org": 1,
  "wikifunctions.org": 1,
  "wikimedia.org": 1,
  "wikinews.org": 1,
  "wikipedia.org": 1,
  "wikiquote.org": 1,
  "wikisource.org": 1,
  "wikiversity.org": 1,
  "wikivoyage.org": 1,
  "wiktionary.org": 1,
  "xhamster.com": 1,
  "xhamster42.desi": 1,
  "xnxx.com": 1,
  "xvideos.com": 1,
  "yahoo.com": 1,
  "yimg.com": 1,
  "youtu.be": 1,
  "youtube-nocookie.com": 1,
  "youtube.com": 1,
  "ytimg.com": 1,
  "z-lib.help": 1,
  "z-library.sk": 1,
};

var shexps = {
  "*://*.bbc.co.uk/*": 1,
  "*://*.bbci.co.uk/*": 1,
  "*://*.japantimes.co.jp/*": 1,
  "*://search.yahoo.co.jp/*": 1,
  "*://*.cna.com.tw/*": 1,
  "*://media.discordapp.net/*": 1,
  "*://i.pximg.net/*": 1,
  "*://*.pixivsketch.net/*": 1,
  "*://*.githubassets.com/*": 1,
  "*://*.githubusercontent.com/*": 1,
  "*://*.redditstatic.com/*": 1
};

var proxy = "PROXY {{host}}:{{port}};";
var direct = 'DIRECT;';
var hasOwnProperty = Object.hasOwnProperty;

function shExpMatchs(str, shexps) {
    for (shexp in shexps) {
        if (shExpMatch(str, shexp)) return true;
    }
    return false;
}

function FindProxyForURL(url, host) {
    var suffix;
    var pos = host.lastIndexOf('.');
    pos = host.lastIndexOf('.', pos - 1);
    while(1) {
        if (pos <= 0) {
            if (hasOwnProperty.call(domains, host)) return proxy;
            if (shExpMatchs(url, shexps)) return proxy;
            return direct;
        }
        suffix = host.substring(pos + 1);
        if (hasOwnProperty.call(domains, suffix)) return proxy;
        pos = host.lastIndexOf('.', pos - 1);
    }
}`
	if err := os.WriteFile(filepath.Join(appDir, "pac"), []byte(legacyPAC), 0644); err != nil {
		t.Fatalf("write legacy pac: %v", err)
	}

	r, err := rules.LoadRules()
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	ps := &ProxyServer{
		Config: &config.Config{
			Server: config.ServerConfig{PACHost: "127.0.0.1", Port: 7654},
		},
		CA: &mockCertificateManager{},
	}
	ps.SwapRules(r)

	rr := httptest.NewRecorder()
	ps.ServeHTTP(rr, httptest.NewRequest("GET", "/pac/", nil))

	body := rr.Body.String()
	if !strings.Contains(body, `"bsky.app": 1`) || !strings.Contains(body, `"x.com": 1`) {
		t.Fatalf("expected dynamically generated PAC when untouched legacy pac exists, got:\n%s", body)
	}
	if strings.Contains(body, `"*google*"`) {
		t.Fatal("untouched legacy pac was served instead of dynamic PAC")
	}
}

func TestHandleHTTP_PAC_CustomOverridePrecedenceAndPlaceholders(t *testing.T) {
	appDir := filepath.Join(t.TempDir(), "snirect")
	config.SetAppDataDirForTest(t, appDir)
	if err := os.MkdirAll(appDir, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// Write both legacy pac and pac.custom; pac.custom must win.
	if err := os.WriteFile(filepath.Join(appDir, "pac"), []byte("legacy-custom"), 0644); err != nil {
		t.Fatalf("write legacy pac: %v", err)
	}
	customOverride := `function FindProxyForURL(url, host) { return "PROXY {{host}}:{{port}}"; }`
	if err := os.WriteFile(config.CustomPACPath(appDir), []byte(customOverride), 0644); err != nil {
		t.Fatalf("write pac.custom: %v", err)
	}

	r, err := rules.LoadRules()
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	ps := &ProxyServer{
		Config: &config.Config{
			Server: config.ServerConfig{PACHost: "192.168.1.50", Port: 8888},
		},
		CA: &mockCertificateManager{},
	}
	ps.SwapRules(r)

	rr := httptest.NewRecorder()
	ps.ServeHTTP(rr, httptest.NewRequest("GET", "/pac/", nil))

	want := `function FindProxyForURL(url, host) { return "PROXY 192.168.1.50:8888"; }`
	if rr.Body.String() != want {
		t.Fatalf("got %q, want %q", rr.Body.String(), want)
	}
}

func TestDialUpstream_RejectsSinkholeIP(t *testing.T) {
	for _, sinkhole := range []string{"0.0.0.0", "::"} {
		t.Run(sinkhole, func(t *testing.T) {
			var dialCount atomic.Int32
			var invalidated atomic.Bool
			mock := &mockResolver{
				resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
					return sinkhole, nil
				},
				invalidateFunc: func(host string) {
					invalidated.Store(true)
				},
			}
			ps := &ProxyServer{
				Config:   &config.Config{},
				Resolver: mock,
				outboundDialer: &net.Dialer{
					Timeout: 2 * time.Second,
					Control: func(network, address string, c syscall.RawConn) error {
						dialCount.Add(1)
						return nil
					},
				},
			}
			ps.SwapRules(rules.NewRules())

			conn, remoteAddr, timeout, err := ps.dialUpstream(context.Background(), "ads.example.com", "443", "127.0.0.1:54321")
			if conn != nil {
				_ = conn.Close()
				t.Fatalf("expected nil conn for sinkhole IP %s", sinkhole)
			}
			if remoteAddr != "" || timeout != 0 {
				t.Fatalf("expected zero remoteAddr and timeout on error, got %q and %v", remoteAddr, timeout)
			}
			if !errors.Is(err, errSinkholeIP) {
				t.Fatalf("expected errSinkholeIP for %s, got: %v", sinkhole, err)
			}
			if dialCount.Load() != 0 {
				t.Fatalf("expected 0 dial attempts for sinkhole IP %s, got %d", sinkhole, dialCount.Load())
			}
			if invalidated.Load() {
				t.Fatalf("expected no DNS invalidation for sinkhole IP %s", sinkhole)
			}
		})
	}
}

func TestDialUpstream_InvalidatesDNSOnDialFailure(t *testing.T) {
	var invalidated string
	mock := &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil
		},
		invalidateFunc: func(host string) {
			invalidated = host
		},
	}
	ps := &ProxyServer{
		Config: &config.Config{
			Timeout: config.TimeoutConfig{Dial: 1},
		},
		Resolver: mock,
	}

	conn, remoteAddr, timeout, err := ps.dialUpstream(context.Background(), "bad.example", "9", "192.168.1.10:12345")
	if conn != nil {
		_ = conn.Close()
		t.Fatal("expected nil conn on dial failure")
	}
	if remoteAddr != "" || timeout != 0 {
		t.Fatalf("expected zero remoteAddr and timeout on error, got %q and %v", remoteAddr, timeout)
	}
	if err == nil || !strings.Contains(err.Error(), "dial failed to 127.0.0.1:9:") {
		t.Fatalf("expected wrapped dial failure error, got: %v", err)
	}
	if invalidated != "bad.example" {
		t.Fatalf("expected DNS invalidation for bad.example, got %q", invalidated)
	}
}

func TestDialUpstream_Success(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split listener addr: %v", err)
	}

	var gotClientIP net.IP
	mock := &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			gotClientIP = clientIP
			return "127.0.0.1", nil
		},
	}
	ps := &ProxyServer{
		Config: &config.Config{
			Timeout: config.TimeoutConfig{Dial: 2},
		},
		Resolver: mock,
	}

	conn, remoteAddr, timeout, err := ps.dialUpstream(context.Background(), "ok.example", port, "192.0.2.42:55555")
	if err != nil {
		t.Fatalf("dialUpstream failed: %v", err)
	}
	defer conn.Close()

	if gotClientIP == nil || gotClientIP.String() != "192.0.2.42" {
		t.Fatalf("expected clientIP 192.0.2.42, got %v", gotClientIP)
	}
	wantAddr := net.JoinHostPort("127.0.0.1", port)
	if remoteAddr != wantAddr {
		t.Fatalf("expected remoteAddr %q, got %q", wantAddr, remoteAddr)
	}
	if timeout != 2*time.Second {
		t.Fatalf("expected timeout 2s, got %v", timeout)
	}
}

func TestTunnel_StalledWriteTimesOut(t *testing.T) {
	c1Client, c1Proxy := net.Pipe()
	c2Proxy, c2Server := net.Pipe()
	defer c1Client.Close()
	defer c2Server.Close()

	ps := &ProxyServer{
		Config: &config.Config{
			Server: config.ServerConfig{BufferSize: 65536},
		},
	}

	const idle = 80 * time.Millisecond
	done := make(chan struct{})
	go func() {
		ps.tunnelWithIdle(c1Proxy, c2Proxy, idle)
		close(done)
	}()

	// Write from c1Client while c2Server never reads. Because net.Pipe is
	// unbuffered, c2Proxy.Write blocks until the write deadline expires.
	writeDone := make(chan error, 1)
	go func() {
		_, err := c1Client.Write([]byte("stalled payload"))
		writeDone <- err
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("tunnelWithIdle did not exit when dst.Write stalled")
	}

	// Both sides should be closed after write timeout tears down the tunnel.
	select {
	case <-writeDone:
	case <-time.After(time.Second):
		t.Fatal("client write did not unblock after tunnel teardown")
	}

	_ = c1Client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c1Client.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected c1Proxy to be closed on stalled write timeout")
	}
	_ = c2Server.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c2Server.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected c2Proxy to be closed on stalled write timeout")
	}
}

func TestProxyServer_DefaultHTTPIdleTimeout(t *testing.T) {
	cfg := &config.Config{
		Server:  config.ServerConfig{Address: "127.0.0.1", Port: 0},
		Timeout: config.TimeoutConfig{Dial: 5},
	}
	srv := NewProxyServer(cfg, rules.NewRules(), &mockCertificateManager{}, &mockResolver{})
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.listener.Close()

	if srv.server.IdleTimeout != defaultHTTPIdleTimeout || srv.server.IdleTimeout <= 0 {
		t.Fatalf("default http.Server.IdleTimeout = %v, want %v (> 0)", srv.server.IdleTimeout, defaultHTTPIdleTimeout)
	}

	cfg2 := &config.Config{
		Server:  config.ServerConfig{Address: "127.0.0.1", Port: 0},
		Timeout: config.TimeoutConfig{Dial: 5},
	}
	srv2 := NewProxyServer(cfg2, rules.NewRules(), &mockCertificateManager{}, &mockResolver{})
	srv2.SetIdleTimeout(15 * time.Second)
	if err := srv2.Listen(); err != nil {
		t.Fatalf("Listen override: %v", err)
	}
	defer srv2.listener.Close()

	if srv2.server.IdleTimeout != 15*time.Second {
		t.Fatalf("override http.Server.IdleTimeout = %v, want 15s", srv2.server.IdleTimeout)
	}
}

func TestStatusEndpoint_LoopbackAndHeaders(t *testing.T) {
	cfg := &config.Config{
		Server:  config.ServerConfig{Address: "127.0.0.1", Port: 0},
		Timeout: config.TimeoutConfig{Dial: 5},
	}
	srv := NewProxyServer(cfg, rules.NewRules(), &mockCertificateManager{}, &mockResolver{})
	srv.mitmHits.Store(7)
	srv.passthroughHits.Store(3)
	srv.bytesSent.Store(1024)
	srv.bytesReceived.Store(2048)

	t.Run("rejects non-loopback client with 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/_snirect/status", nil)
		req.RemoteAddr = "192.0.2.10:54321"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
	})

	t.Run("rejects non-GET method with 405", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/_snirect/status", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want 405", rec.Code)
		}
	})

	for _, remoteAddr := range []string{"127.0.0.1:54321", "[::1]:54321"} {
		t.Run("allows loopback "+remoteAddr, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/_snirect/status", nil)
			req.RemoteAddr = remoteAddr
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
			}
			if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
				t.Fatalf("Content-Type = %q, want application/json", got)
			}

			var stats Stats
			if err := json.NewDecoder(rec.Body).Decode(&stats); err != nil {
				t.Fatalf("decode stats JSON: %v", err)
			}
			if stats.MITMHits != 7 || stats.PassthroughHits != 3 || stats.BytesSent != 1024 || stats.BytesReceived != 2048 {
				t.Fatalf("unexpected stats: %+v", stats)
			}
		})
	}

	t.Run("absolute proxy request for external host is not treated as local status", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/_snirect/status", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusMovedPermanently {
			t.Fatalf("status = %d, want 301 redirect", rec.Code)
		}
	})
}

func TestProxyServer_RuntimeCounters(t *testing.T) {
	cfg := &config.Config{
		Server:  config.ServerConfig{Address: "127.0.0.1", Port: 0, BufferSize: 65536},
		Timeout: config.TimeoutConfig{Dial: 5},
	}
	r := rules.NewRules()
	r.AlterHostname["mitm.example.com"] = ""
	r.Init()

	resolver := &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil
		},
	}
	srv := NewProxyServer(cfg, r, &mockCertificateManager{}, resolver)

	// 1. Passthrough connection increments activeConns, passthroughHits, and byte counters.
	clientSide, proxyClient := net.Pipe()
	proxyUpstream, upstreamSide := net.Pipe()
	defer clientSide.Close()
	defer upstreamSide.Close()

	srv.dialOutboundOverride = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		return proxyUpstream, nil
	}

	passDone := make(chan struct{})
	go func() {
		srv.handleConn(context.Background(), proxyClient, "pass.example.com", "443", "127.0.0.1:10000", 0, "")
		close(passDone)
	}()

	sentPayload := []byte("client-to-upstream-payload")
	recvPayload := []byte("upstream-to-client-response-bytes")

	writeErrCh := make(chan error, 2)
	go func() {
		_, err := clientSide.Write(sentPayload)
		writeErrCh <- err
	}()
	go func() {
		_, err := upstreamSide.Write(recvPayload)
		writeErrCh <- err
	}()

	gotUpstream := make([]byte, len(sentPayload))
	if _, err := io.ReadFull(upstreamSide, gotUpstream); err != nil {
		t.Fatalf("upstream read: %v", err)
	}
	gotClient := make([]byte, len(recvPayload))
	if _, err := io.ReadFull(clientSide, gotClient); err != nil {
		t.Fatalf("client read: %v", err)
	}
	for range 2 {
		if err := <-writeErrCh; err != nil {
			t.Fatalf("pipe write: %v", err)
		}
	}

	// While connection is open, active_conns must be 1.
	mid := srv.Stats()
	if mid.ActiveConns != 1 {
		t.Fatalf("active_conns during open tunnel = %d, want 1", mid.ActiveConns)
	}

	_ = clientSide.Close()
	_ = upstreamSide.Close()
	select {
	case <-passDone:
	case <-time.After(2 * time.Second):
		t.Fatal("passthrough handleConn did not finish")
	}

	afterPass := srv.Stats()
	if afterPass.ActiveConns != 0 {
		t.Fatalf("active_conns after close = %d, want 0", afterPass.ActiveConns)
	}
	if afterPass.PassthroughHits != 1 {
		t.Fatalf("passthrough_hits = %d, want 1", afterPass.PassthroughHits)
	}
	if afterPass.MITMHits != 0 {
		t.Fatalf("mitm_hits = %d, want 0", afterPass.MITMHits)
	}
	if afterPass.BytesSent != uint64(len(sentPayload)) {
		t.Fatalf("bytes_sent = %d, want %d", afterPass.BytesSent, len(sentPayload))
	}
	if afterPass.BytesReceived != uint64(len(recvPayload)) {
		t.Fatalf("bytes_received = %d, want %d", afterPass.BytesReceived, len(recvPayload))
	}

	// 2. MITM-matched host increments mitmHits and decrements activeConns on exit.
	mitmClient, mitmProxy := net.Pipe()
	_ = mitmClient.Close() // immediately abort handshake after MITM route is chosen
	srv.handleConn(context.Background(), mitmProxy, "mitm.example.com", "443", "127.0.0.1:10001", 0, "")

	afterMITM := srv.Stats()
	if afterMITM.ActiveConns != 0 {
		t.Fatalf("active_conns after MITM = %d, want 0", afterMITM.ActiveConns)
	}
	if afterMITM.MITMHits != 1 {
		t.Fatalf("mitm_hits = %d, want 1", afterMITM.MITMHits)
	}
	if afterMITM.PassthroughHits != 1 {
		t.Fatalf("passthrough_hits = %d, want 1", afterMITM.PassthroughHits)
	}
}

func TestHandleHTTP_PAC_CachesAndInvalidatesOnReload(t *testing.T) {
	appDir := filepath.Join(t.TempDir(), "snirect")
	config.SetAppDataDirForTest(t, appDir)
	if err := os.MkdirAll(appDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	customPath := config.CustomPACPath(appDir)
	v1 := `function FindProxyForURL(url, host) { return "PROXY {{host}}:{{port}}"; /* v1 */ }`
	if err := os.WriteFile(customPath, []byte(v1), 0o644); err != nil {
		t.Fatalf("write pac.custom v1: %v", err)
	}

	r, err := rules.LoadRules()
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}

	// Direct &ProxyServer{} construction without NewProxyServer must populate the cache lazily.
	ps := &ProxyServer{
		Config: &config.Config{
			Server: config.ServerConfig{PACHost: "127.0.0.1", Port: 7654},
		},
		CA: &mockCertificateManager{},
	}
	ps.rules.Store(r)

	fetch := func() *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		ps.ServeHTTP(rr, httptest.NewRequest("GET", "/pac/", nil))
		return rr
	}

	// 1. First request populates the cache with rendered v1 and expected headers.
	rr1 := fetch()
	wantV1 := `function FindProxyForURL(url, host) { return "PROXY 127.0.0.1:7654"; /* v1 */ }`
	if rr1.Body.String() != wantV1 {
		t.Fatalf("first response = %q, want %q", rr1.Body.String(), wantV1)
	}
	if got := rr1.Header().Get("Content-Type"); got != "application/x-ns-proxy-autoconfig" {
		t.Fatalf("Content-Type = %q, want application/x-ns-proxy-autoconfig", got)
	}
	if got := rr1.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if !ps.pacCached {
		t.Fatal("expected pacCached to be true after first request")
	}

	// 2. Updating pac.custom on disk without reload still serves cached v1 (zero disk reads).
	v2 := `function FindProxyForURL(url, host) { return "PROXY {{host}}:{{port}}"; /* v2 */ }`
	if err := os.WriteFile(customPath, []byte(v2), 0o644); err != nil {
		t.Fatalf("write pac.custom v2: %v", err)
	}
	rr2 := fetch()
	if rr2.Body.String() != wantV1 {
		t.Fatalf("cached response = %q, want cached %q", rr2.Body.String(), wantV1)
	}

	// 3. OnReload invalidates the cache without requiring SwapRules.
	ps.OnReload()
	rr3 := fetch()
	wantV2 := `function FindProxyForURL(url, host) { return "PROXY 127.0.0.1:7654"; /* v2 */ }`
	if rr3.Body.String() != wantV2 {
		t.Fatalf("response after OnReload = %q, want %q", rr3.Body.String(), wantV2)
	}

	// 4. SwapRules invalidates the cache and picks up v3.
	v3 := `function FindProxyForURL(url, host) { return "PROXY {{host}}:{{port}}"; /* v3 */ }`
	if err := os.WriteFile(customPath, []byte(v3), 0o644); err != nil {
		t.Fatalf("write pac.custom v3: %v", err)
	}
	ps.SwapRules(r)
	rr4 := fetch()
	wantV3 := `function FindProxyForURL(url, host) { return "PROXY 127.0.0.1:7654"; /* v3 */ }`
	if rr4.Body.String() != wantV3 {
		t.Fatalf("response after SwapRules = %q, want %q", rr4.Body.String(), wantV3)
	}

	// 5. Removing pac.custom and calling OnReload falls back to dynamic PAC and caches it.
	if err := os.Remove(customPath); err != nil {
		t.Fatalf("remove pac.custom: %v", err)
	}
	ps.OnReload()
	rr5 := fetch()
	if !strings.Contains(rr5.Body.String(), `"bsky.app": 1`) || !strings.Contains(rr5.Body.String(), `PROXY 127.0.0.1:7654`) {
		t.Fatalf("expected dynamic PAC after removing pac.custom and OnReload, got:\n%s", rr5.Body.String())
	}
}

func TestHandleHTTP_PAC_ConcurrentReloadAndRequests(t *testing.T) {
	appDir := filepath.Join(t.TempDir(), "snirect")
	config.SetAppDataDirForTest(t, appDir)
	if err := os.MkdirAll(appDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	r, err := rules.LoadRules()
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	ps := NewProxyServer(&config.Config{
		Server: config.ServerConfig{PACHost: "127.0.0.1", Port: 7654},
	}, r, &mockCertificateManager{}, nil)

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("GET", "/pac/", nil)
			for range 50 {
				rr := httptest.NewRecorder()
				ps.ServeHTTP(rr, req)
				if rr.Body.Len() == 0 {
					t.Errorf("empty PAC body")
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 25 {
			ps.SwapRules(r)
			ps.OnReload()
		}
	}()
	wg.Wait()
}

type discardResponseWriter struct {
	header http.Header
	status int
}

func (w *discardResponseWriter) Header() http.Header         { return w.header }
func (w *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *discardResponseWriter) WriteHeader(code int)        { w.status = code }

func BenchmarkHandlePAC(b *testing.B) {
	r, err := rules.LoadRules()
	if err != nil {
		b.Fatalf("LoadRules: %v", err)
	}

	cases := []struct {
		name  string
		setup func(b *testing.B, appDir string)
	}{
		{
			name:  "NoCustomPAC",
			setup: func(b *testing.B, appDir string) {},
		},
		{
			name: "CustomPAC4KiB",
			setup: func(b *testing.B, appDir string) {
				padding := strings.Repeat("// pad\n", 560)
				content := padding + `function FindProxyForURL(url, host) { return "PROXY {{host}}:{{port}}"; }`
				if err := os.WriteFile(config.CustomPACPath(appDir), []byte(content), 0o644); err != nil {
					b.Fatalf("write pac.custom: %v", err)
				}
			},
		},
		{
			name: "LegacyPAC4KiB",
			setup: func(b *testing.B, appDir string) {
				padding := strings.Repeat("// legacy\n", 400)
				content := padding + `function FindProxyForURL(url, host) { return "PROXY {{host}}:{{port}}"; }`
				if err := os.WriteFile(filepath.Join(appDir, config.LegacyPACFileName), []byte(content), 0o644); err != nil {
					b.Fatalf("write legacy pac: %v", err)
				}
			},
		},
	}

	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			appDir := filepath.Join(b.TempDir(), "snirect")
			config.SetAppDataDirForTest(b, appDir)
			if err := os.MkdirAll(appDir, 0o700); err != nil {
				b.Fatalf("mkdir: %v", err)
			}
			tc.setup(b, appDir)

			ps := NewProxyServer(&config.Config{
				Server: config.ServerConfig{PACHost: "127.0.0.1", Port: 7654},
			}, r, &mockCertificateManager{}, nil)

			req := httptest.NewRequest("GET", "/pac/", nil)
			rw := &discardResponseWriter{header: make(http.Header)}

			// Warm cache.
			ps.handlePAC(rw, req)

			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				ps.handlePAC(rw, req)
			}
		})
	}
}

type funcCertificateManager struct {
	getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	rootPEM []byte
}

func (f *funcCertificateManager) GetCertificate(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return f.getCert(hi)
}

func (f *funcCertificateManager) GetRootCACertPEM() []byte {
	return f.rootPEM
}

func (f *funcCertificateManager) Close() error {
	return nil
}

// TestHandleConn_ConcurrentCertMintingDuringUpstreamConnect verifies that leaf
// certificate minting starts concurrently with connectToRemote rather than
// waiting for the upstream dial/handshake to complete.
func TestHandleConn_ConcurrentCertMintingDuringUpstreamConnect(t *testing.T) {
	tmpDir := t.TempDir()
	realCA, err := cert.NewCertificateManager(filepath.Join(tmpDir, "root.crt"), filepath.Join(tmpDir, "root.key"))
	if err != nil {
		t.Fatalf("NewCertificateManager: %v", err)
	}
	defer realCA.Close()

	upSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upSrv.Close()
	// Replace the HTTP handler listener with a raw TLS listener so we can write a simple marker.
	upRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upstream listen: %v", err)
	}
	defer upRawLn.Close()
	upTLS := tls.NewListener(upRawLn, &tls.Config{
		Certificates: upSrv.TLS.Certificates,
		NextProtos:   []string{"http/1.1"},
	})
	go func() {
		for {
			c, err := upTLS.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err == nil {
					_, _ = tc.Write([]byte("CONCURRENT-OK"))
				}
			}(c)
		}
	}()

	certStarted := make(chan string, 1)
	dialStarted := make(chan struct{})

	ca := &funcCertificateManager{
		rootPEM: realCA.GetRootCACertPEM(),
		getCert: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			certStarted <- hi.ServerName
			select {
			case <-dialStarted:
			case <-time.After(2 * time.Second):
				return nil, errors.New("timed out waiting for upstream dial to start concurrently")
			}
			return realCA.GetCertificate(hi)
		},
	}

	rls := rules.NewRules()
	rls.AlterHostname["target.example"] = "rewritten.example"
	cfg := &config.Config{
		CheckHostname: "off",
		Timeout:       config.TimeoutConfig{Dial: 5},
		Server:        config.ServerConfig{BufferSize: 16384},
	}
	srv := NewProxyServer(cfg, rls, ca, &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return host, nil
		},
	})
	srv.dialOutboundOverride = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		close(dialStarted)
		select {
		case gotSNI := <-certStarted:
			if gotSNI != "target.example" {
				return nil, fmt.Errorf("GetCertificate ServerName = %q, want %q", gotSNI, "target.example")
			}
		case <-time.After(2 * time.Second):
			return nil, errors.New("GetCertificate did not start concurrently with connectToRemote")
		}
		return net.DialTimeout("tcp", upRawLn.Addr().String(), timeout)
	}

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(realCA.GetRootCACertPEM())

	clientConn, serverConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleTransparentConn(serverConn, "20.205.243.168", "443", "10.0.0.1:42001", 0)
	}()

	tc := tls.Client(clientConn, &tls.Config{
		ServerName: "target.example",
		RootCAs:    roots,
		NextProtos: []string{"http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("client TLS handshake failed: %v", err)
	}
	body, err := io.ReadAll(tc)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	_ = tc.Close()
	<-done

	if string(body) != "CONCURRENT-OK" {
		t.Fatalf("body = %q, want %q", string(body), "CONCURRENT-OK")
	}
}

// TestHandleConn_CertMintFailureCleansUpWithoutRejectEvent verifies that when
// GetCertificate fails, the already-established upstream connection is closed
// and OnClientCertReject does not fire.
func TestHandleConn_CertMintFailureCleansUpWithoutRejectEvent(t *testing.T) {
	upSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upSrv.Close()

	upRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upstream listen: %v", err)
	}
	defer upRawLn.Close()
	upTLS := tls.NewListener(upRawLn, &tls.Config{
		Certificates: upSrv.TLS.Certificates,
		NextProtos:   []string{"http/1.1"},
	})

	upClosed := make(chan struct{}, 1)
	go func() {
		c, err := upTLS.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		tc := c.(*tls.Conn)
		if err := tc.Handshake(); err != nil {
			return
		}
		buf := make([]byte, 1)
		_, _ = tc.Read(buf)
		upClosed <- struct{}{}
	}()

	ca := &funcCertificateManager{
		getCert: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return nil, errors.New("leaf cert minting failed")
		},
	}

	rls := rules.NewRules()
	rls.AlterHostname["target.example"] = "rewritten.example"
	cfg := &config.Config{
		CheckHostname: "off",
		Timeout:       config.TimeoutConfig{Dial: 5},
		Server:        config.ServerConfig{BufferSize: 16384},
	}
	srv := NewProxyServer(cfg, rls, ca, &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return host, nil
		},
	})
	srv.dialOutboundOverride = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", upRawLn.Addr().String(), timeout)
	}

	rejectFired := make(chan struct{}, 1)
	srv.OnClientCertReject = func(uid int, src, host, reason string) {
		rejectFired <- struct{}{}
	}

	clientConn, serverConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleTransparentConn(serverConn, "20.205.243.168", "443", "10.0.0.1:42002", 10789)
	}()

	tc := tls.Client(clientConn, &tls.Config{
		ServerName:         "target.example",
		InsecureSkipVerify: true,
	})
	if err := tc.Handshake(); err == nil {
		t.Fatal("expected client handshake to fail when GetCertificate returns an error")
	}
	_ = tc.Close()
	<-done

	select {
	case <-upClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream connection was not closed after GetCertificate failure")
	}

	select {
	case <-rejectFired:
		t.Fatal("OnClientCertReject must not fire when GetCertificate fails before cert is served")
	default:
	}
}

// TestHandleConn_UpstreamDialFailureDoesNotLeakCertGoroutine verifies that if
// connectToRemote fails before GetCertificate finishes, the background minting
// goroutine completes without blocking on the result channel.
func TestHandleConn_UpstreamDialFailureDoesNotLeakCertGoroutine(t *testing.T) {
	releaseCert := make(chan struct{})
	certDone := make(chan struct{})

	ca := &funcCertificateManager{
		getCert: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			defer close(certDone)
			<-releaseCert
			return nil, nil
		},
	}

	rls := rules.NewRules()
	rls.AlterHostname["target.example"] = "rewritten.example"
	cfg := &config.Config{
		CheckHostname: "off",
		Timeout:       config.TimeoutConfig{Dial: 5},
		Server:        config.ServerConfig{BufferSize: 16384},
	}
	srv := NewProxyServer(cfg, rls, ca, &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return host, nil
		},
	})
	srv.dialOutboundOverride = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		return nil, errors.New("upstream dial failed")
	}

	clientConn, serverConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleTransparentConn(serverConn, "20.205.243.168", "443", "10.0.0.1:42003", 0)
	}()

	tc := tls.Client(clientConn, &tls.Config{
		ServerName:         "target.example",
		InsecureSkipVerify: true,
	})
	if err := tc.Handshake(); err == nil {
		t.Fatal("expected client handshake to fail on upstream dial error")
	}
	_ = tc.Close()
	<-done

	// Release the in-flight GetCertificate call only after HandleTransparentConn
	// has returned; with a buffered result channel the goroutine must exit cleanly.
	close(releaseCert)
	select {
	case <-certDone:
	case <-time.After(2 * time.Second):
		t.Fatal("GetCertificate goroutine blocked after upstream dial failure")
	}
}
