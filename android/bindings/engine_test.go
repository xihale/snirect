package core

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/cert"
)

type testEngineCallbacks struct {
	startedCh    chan struct{}
	errorCh      chan string
	stoppedCh    chan string
	protectCalls atomic.Int32
	mu           sync.Mutex
	logs         []string
}

func newTestEngineCallbacks() *testEngineCallbacks {
	return &testEngineCallbacks{
		startedCh: make(chan struct{}, 1),
		errorCh:   make(chan string, 1),
		stoppedCh: make(chan string, 1),
	}
}

func (c *testEngineCallbacks) OnStatusChanged(status string) {
	c.mu.Lock()
	c.logs = append(c.logs, status)
	c.mu.Unlock()
}

func (c *testEngineCallbacks) Protect(fd int) bool {
	c.protectCalls.Add(1)
	return true
}

func (c *testEngineCallbacks) OnEngineStarted() {
	select {
	case c.startedCh <- struct{}{}:
	default:
	}
}

func (c *testEngineCallbacks) OnEngineError(reason string) {
	select {
	case c.errorCh <- reason:
	default:
	}
}

func (c *testEngineCallbacks) OnEngineStopped(reason string) {
	select {
	case c.stoppedCh <- reason:
	default:
	}
}

func (c *testEngineCallbacks) OnCertRejected(payload string) {}

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestBuildCoreConfigForMode(t *testing.T) {
	cfg := &Config{
		NameServers:  []string{"1.1.1.1"},
		ProxyAddress: "127.0.0.1",
		ProxyPort:    8080,
		EnableIPv6:   true,
		CheckHN:      true,
	}

	vpnCfg := buildCoreConfigForMode(cfg, false)
	if vpnCfg.Server.Address != "127.0.0.1" || vpnCfg.Server.Port != 0 {
		t.Fatalf("VPN mode server = %s:%d, want 127.0.0.1:0", vpnCfg.Server.Address, vpnCfg.Server.Port)
	}

	proxyCfg := buildCoreConfigForMode(cfg, true)
	if proxyCfg.Server.Address != "127.0.0.1" || proxyCfg.Server.Port != 8080 {
		t.Fatalf("Proxy mode server = %s:%d, want 127.0.0.1:8080", proxyCfg.Server.Address, proxyCfg.Server.Port)
	}

	emptyAddr := &Config{NameServers: []string{"1.1.1.1"}, ProxyPort: 9090}
	proxyDefault := buildCoreConfigForMode(emptyAddr, true)
	if proxyDefault.Server.Address != "127.0.0.1" || proxyDefault.Server.Port != 9090 {
		t.Fatalf("Proxy mode default address = %s:%d, want 127.0.0.1:9090", proxyDefault.Server.Address, proxyDefault.Server.Port)
	}

	ipv6Addr := &Config{NameServers: []string{"1.1.1.1"}, ProxyAddress: "[::1]", ProxyPort: 9091}
	proxyV6 := buildCoreConfigForMode(ipv6Addr, true)
	if proxyV6.Server.Address != "::1" || proxyV6.Server.Port != 9091 {
		t.Fatalf("Proxy mode IPv6 = %s:%d, want ::1:9091", proxyV6.Server.Address, proxyV6.Server.Port)
	}
}

func TestInitEngineWithMode_ProxyOnlyUsesUnprotectedDialersAndValidatesPort(t *testing.T) {
	cb := newTestEngineCallbacks()

	_, _, _, _, err := initEngineWithMode(&Config{
		NameServers: []string{"1.1.1.1"},
		ProxyPort:   0,
	}, cb, true)
	if err == nil || !strings.Contains(err.Error(), "invalid proxy port") {
		t.Fatalf("expected invalid proxy port error for port 0, got %v", err)
	}

	_, _, _, _, err = initEngineWithMode(&Config{
		NameServers: []string{"1.1.1.1"},
		ProxyPort:   70000,
	}, cb, true)
	if err == nil || !strings.Contains(err.Error(), "invalid proxy port") {
		t.Fatalf("expected invalid proxy port error for port 70000, got %v", err)
	}

	coreCfg, resolver, _, dialer, err := initEngineWithMode(&Config{
		NameServers:  []string{"1.1.1.1"},
		ProxyAddress: "127.0.0.1",
		ProxyPort:    8080,
	}, cb, true)
	if err != nil {
		t.Fatalf("initEngineWithMode proxyOnly failed: %v", err)
	}
	defer func() { _ = resolver.Close() }()

	if coreCfg.Server.Address != "127.0.0.1" || coreCfg.Server.Port != 8080 {
		t.Fatalf("unexpected coreCfg server: %s:%d", coreCfg.Server.Address, coreCfg.Server.Port)
	}
	if dialer.Control != nil {
		t.Fatalf("proxy-only outbound dialer must not attach VpnService.protect Control hook")
	}
	if cb.protectCalls.Load() != 0 {
		t.Fatalf("expected 0 Protect calls in proxy-only mode, got %d", cb.protectCalls.Load())
	}
}

func TestStartProxyEngine_LifecycleAndHTTPConnect(t *testing.T) {
	SetDataDir(t.TempDir())
	t.Cleanup(func() { StopEngine() })

	// Local echo target for HTTP CONNECT tunnel test (plain non-443 TCP).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo target: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			c, acceptErr := echoLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 64)
				n, readErr := conn.Read(buf)
				if readErr == nil && n > 0 {
					_, _ = conn.Write(buf[:n])
				}
			}(c)
		}
	}()

	port := pickFreePort(t)
	cfgBytes, err := json.Marshal(Config{
		NameServers:  []string{"1.1.1.1"},
		ProxyAddress: "127.0.0.1",
		ProxyPort:    port,
		LogLevel:     "error",
	})
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	cb := newTestEngineCallbacks()
	StartProxyEngine(string(cfgBytes), cb)

	select {
	case <-cb.startedCh:
	case reason := <-cb.errorCh:
		t.Fatalf("StartProxyEngine failed unexpectedly: %s", reason)
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for StartProxyEngine")
	}

	// Send an HTTP CONNECT request through ProxyServer.Serve.
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy %s: %v", proxyAddr, err)
	}
	defer func() { _ = conn.Close() }()

	targetAddr := echoLn.Addr().String()
	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	if err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write through tunnel: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := br.Read(reply); err != nil {
		t.Fatalf("read from tunnel: %v", err)
	}
	if string(reply) != "ping" {
		t.Fatalf("tunnel echo = %q, want %q", string(reply), "ping")
	}
	_ = conn.Close()

	if cb.protectCalls.Load() != 0 {
		t.Fatalf("expected 0 VpnService.protect calls in proxy-only mode, got %d", cb.protectCalls.Load())
	}

	// StopEngine should close the TCP listener and fire OnEngineStopped.
	StopEngine()
	select {
	case reason := <-cb.stoppedCh:
		if reason != "stopped" {
			t.Fatalf("stopped reason = %q, want stopped", reason)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for OnEngineStopped")
	}

	// Listener must be closed after StopEngine.
	if c, dialErr := net.DialTimeout("tcp", proxyAddr, 200*time.Millisecond); dialErr == nil {
		_ = c.Close()
		t.Fatalf("proxy listener %s still accepting connections after StopEngine", proxyAddr)
	}
}

func TestStartProxyEngine_OccupiedPortReportsError(t *testing.T) {
	SetDataDir(t.TempDir())
	t.Cleanup(func() { StopEngine() })

	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blocker: %v", err)
	}
	defer func() { _ = blocker.Close() }()
	occupiedPort := blocker.Addr().(*net.TCPAddr).Port

	cfgBytes, err := json.Marshal(Config{
		NameServers:  []string{"1.1.1.1"},
		ProxyAddress: "127.0.0.1",
		ProxyPort:    occupiedPort,
		LogLevel:     "error",
	})
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	cb := newTestEngineCallbacks()
	StartProxyEngine(string(cfgBytes), cb)

	select {
	case reason := <-cb.errorCh:
		if !strings.Contains(reason, "proxy listen failed") {
			t.Fatalf("unexpected error reason: %q", reason)
		}
	case <-cb.startedCh:
		t.Fatalf("StartProxyEngine should not succeed on occupied port %d", occupiedPort)
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for OnEngineError on occupied port")
	}
}

func TestHasIPLiteralBootstrap(t *testing.T) {
	cases := []struct {
		name    string
		servers []string
		want    bool
	}{
		{
			name:    "nil list",
			servers: nil,
			want:    false,
		},
		{
			name:    "empty list",
			servers: []string{},
			want:    false,
		},
		{
			name:    "blank entries only",
			servers: []string{"", "   ", "\t\n"},
			want:    false,
		},
		{
			name:    "tcp hostname",
			servers: []string{"tcp://dns.google", "tcp://dns.google:53", "TCP://dns.google"},
			want:    false,
		},
		{
			name:    "udp hostname",
			servers: []string{"udp://dns.google", "udp://dns.google:53"},
			want:    false,
		},
		{
			name:    "tls hostname",
			servers: []string{"tls://dns.google", "tls://dns.google:853"},
			want:    false,
		},
		{
			name:    "https hostname",
			servers: []string{"https://dns.google/dns-query", "http://dns.google/dns-query"},
			want:    false,
		},
		{
			name:    "bare hostname",
			servers: []string{"dns.google", "dns.google:53"},
			want:    false,
		},
		{
			name:    "bare IPv4 literal",
			servers: []string{"1.1.1.1"},
			want:    true,
		},
		{
			name:    "IPv4 literal with port",
			servers: []string{"1.1.1.1:53"},
			want:    true,
		},
		{
			name:    "tcp IP literal",
			servers: []string{"tcp://8.8.8.8:53"},
			want:    true,
		},
		{
			name:    "udp IP literal",
			servers: []string{"udp://8.8.8.8:53"},
			want:    true,
		},
		{
			name:    "tls IP literal",
			servers: []string{"tls://223.5.5.5"},
			want:    true,
		},
		{
			name:    "https IPv4 literal",
			servers: []string{"https://1.1.1.1/dns-query"},
			want:    true,
		},
		{
			name:    "https bracketed IPv6 literal without port",
			servers: []string{"https://[::1]/dns-query"},
			want:    true,
		},
		{
			name:    "mixed hostnames blanks and IP literal",
			servers: []string{"", "   ", "tcp://dns.google", "udp://dns.google:53", "tls://223.5.5.5"},
			want:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := hasIPLiteralBootstrap(tc.servers)
			if got != tc.want {
				t.Errorf("hasIPLiteralBootstrap(%v) = %v, want %v", tc.servers, got, tc.want)
			}
		})
	}
}

func TestApplyMemoryTuning_RunsOnce(t *testing.T) {
	prevOnce := memoryTuneOnce
	prevFn := setMemoryLimitFn
	memoryTuneOnce = new(sync.Once)

	var calls atomic.Int32
	var gotLimit atomic.Int64
	setMemoryLimitFn = func(limit int64) int64 {
		calls.Add(1)
		gotLimit.Store(limit)
		return limit
	}
	t.Cleanup(func() {
		memoryTuneOnce = prevOnce
		setMemoryLimitFn = prevFn
	})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			applyMemoryTuning()
		}()
	}
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("setMemoryLimitFn called %d times, want 1", got)
	}
	if got := gotLimit.Load(); got != androidMemoryLimitBytes {
		t.Fatalf("memory limit = %d, want %d", got, androidMemoryLimitBytes)
	}
	if androidMemoryLimitBytes != 64<<20 {
		t.Fatalf("androidMemoryLimitBytes = %d, want 64 MiB (%d)", androidMemoryLimitBytes, 64<<20)
	}
}

func TestStartProxyEngine_AppliesMemoryLimitAndCapsCertCache(t *testing.T) {
	prevOnce := memoryTuneOnce
	prevLimit := debug.SetMemoryLimit(-1)
	memoryTuneOnce = new(sync.Once)
	t.Cleanup(func() {
		StopEngine()
		memoryTuneOnce = prevOnce
		debug.SetMemoryLimit(prevLimit)
	})

	SetDataDir(t.TempDir())
	port := pickFreePort(t)
	cfgBytes, err := json.Marshal(Config{
		NameServers:  []string{"1.1.1.1"},
		ProxyAddress: "127.0.0.1",
		ProxyPort:    port,
		LogLevel:     "error",
	})
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	cb := newTestEngineCallbacks()
	StartProxyEngine(string(cfgBytes), cb)

	select {
	case <-cb.startedCh:
	case reason := <-cb.errorCh:
		t.Fatalf("StartProxyEngine failed unexpectedly: %s", reason)
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for StartProxyEngine")
	}

	if got := debug.SetMemoryLimit(-1); got != androidMemoryLimitBytes {
		t.Fatalf("debug.SetMemoryLimit(-1) = %d, want %d", got, androidMemoryLimitBytes)
	}

	appState.mu.Lock()
	cm := appState.engine.certManager
	appState.mu.Unlock()
	if cm == nil {
		t.Fatal("expected engine CertificateManager to be initialized")
	}

	firstHost := "host-0.example.test"
	firstCert, err := cm.GetCertificate(&tls.ClientHelloInfo{ServerName: firstHost})
	if err != nil {
		t.Fatalf("GetCertificate(%s): %v", firstHost, err)
	}

	var lastHost string
	var lastCert *tls.Certificate
	for i := 1; i <= androidCertCacheSize; i++ {
		lastHost = fmt.Sprintf("host-%d.example.test", i)
		lastCert, err = cm.GetCertificate(&tls.ClientHelloInfo{ServerName: lastHost})
		if err != nil {
			t.Fatalf("GetCertificate(%s): %v", lastHost, err)
		}
	}

	// Most recently added host should still be cached.
	cachedLast, err := cm.GetCertificate(&tls.ClientHelloInfo{ServerName: lastHost})
	if err != nil {
		t.Fatalf("re-fetch %s: %v", lastHost, err)
	}
	if cachedLast != lastCert {
		t.Fatalf("expected %s to remain cached within androidCertCacheSize (%d)", lastHost, androidCertCacheSize)
	}

	// Oldest host must have been evicted once cache exceeded androidCertCacheSize (128).
	reloadedFirst, err := cm.GetCertificate(&tls.ClientHelloInfo{ServerName: firstHost})
	if err != nil {
		t.Fatalf("re-fetch %s: %v", firstHost, err)
	}
	if reloadedFirst == firstCert {
		t.Fatalf("expected %s to be evicted after inserting %d hosts (cap=%d)", firstHost, androidCertCacheSize+1, androidCertCacheSize)
	}
}

func TestGetCACertificate_ColdReadUsesCertOnlyPathAndFallsBackOnMissingKey(t *testing.T) {
	dir := withTempDataDir(t)
	caPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	// Pre-populate a valid CA pair.
	cm, err := cert.NewCertificateManager(caPath, keyPath)
	if err != nil {
		t.Fatalf("NewCertificateManager: %v", err)
	}
	_ = cm.Close()

	wantPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read ca.crt: %v", err)
	}

	// Cold call should return the exact on-disk PEM without needing an engine.
	if got := GetCACertificate(); !bytes.Equal(got, wantPEM) {
		t.Fatalf("GetCACertificate() cold read did not match on-disk ca.crt")
	}

	// Removing ca.key must trigger fallback to cert.NewCertificateManager and
	// regenerate a fresh valid CA pair.
	if err := os.Remove(keyPath); err != nil {
		t.Fatalf("remove ca.key: %v", err)
	}
	regenerated := GetCACertificate()
	if len(regenerated) == 0 {
		t.Fatalf("GetCACertificate() returned empty PEM after missing key fallback")
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("expected fallback to regenerate ca.key: %v", err)
	}
}

func BenchmarkGetCACertificate_Cold(b *testing.B) {
	dir := b.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	cm, err := cert.NewCertificateManager(caPath, keyPath)
	if err != nil {
		b.Fatalf("NewCertificateManager: %v", err)
	}
	_ = cm.Close()

	appState.mu.Lock()
	prevDir := appState.dataDir
	prevCM := appState.engine.certManager
	appState.dataDir = dir
	appState.engine.certManager = nil
	appState.mu.Unlock()
	b.Cleanup(func() {
		appState.mu.Lock()
		appState.dataDir = prevDir
		appState.engine.certManager = prevCM
		appState.mu.Unlock()
	})

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := GetCACertificate(); len(got) == 0 {
			b.Fatal("GetCACertificate returned empty PEM")
		}
	}
}
