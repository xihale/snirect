package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
		return &ProxyServer{
			Config: &config.Config{CheckHostname: checkHostname},
			Rules:  rls,
		}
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
		Rules:  baseRules,
	}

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
	// Save and restore XDG_CONFIG_HOME to isolate test environment
	origEnv := os.Getenv("XDG_CONFIG_HOME")
	defer os.Setenv("XDG_CONFIG_HOME", origEnv)

	tmp := t.TempDir()
	os.Setenv("XDG_CONFIG_HOME", tmp)

	// Create app directory: $XDG_CONFIG_HOME/snirect
	appDir := filepath.Join(tmp, "snirect")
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
