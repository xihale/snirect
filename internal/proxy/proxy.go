// Package proxy implements the core HTTP/HTTPS proxy server with TLS interception
// and SNI modification capabilities. It handles CONNECT tunneling, direct forwarding,
// and certificate management for MITM decryption.
package proxy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/keepalive"
	"github.com/xihale/snirect/internal/logger"
	"github.com/xihale/snirect/internal/rules"
)

// CertificateManager manages root CA and signs leaf certificates.
type CertificateManager interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
	GetRootCACertPEM() []byte
	Close() error
}

// Resolver resolves hostnames to IP addresses with caching.
type Resolver interface {
	Resolve(ctx context.Context, host string, clientIP net.IP) (string, error)
	Invalidate(host string)
	Close() error
}

// ProxyServer handles HTTP and HTTPS proxying.
type ProxyServer struct {
	Config    *config.Config
	rules     atomic.Pointer[rules.Rules]
	CA        CertificateManager
	Resolver  Resolver
	semaphore chan struct{} //Limits concurrent connections
	server    *http.Server
	listener  net.Listener

	// OnClientCertReject, when set (mobile only), fires when a client aborted
	// the MITM handshake after our leaf certificate was delivered — the
	// signature of certificate pinning. uid>0 is the flow attribution resolved
	// by the netstack (X-Snirect-Uid); src is the flow's source tuple
	// (X-Snirect-Src, always present on mobile flows) so the host can resolve
	// the uid after the fact. Desktop flows carry neither and never trigger
	// this.
	OnClientCertReject func(uid int, src, host, reason string)

	// outboundDialer, when set, is used for all upstream TCP dials. When nil,
	// a fresh &net.Dialer{Timeout: cfg.Timeout.Dial} is used (the historical
	// desktop behavior). Mobile (Android VpnService) injects a protect()-wrapped
	// dialer so the proxy's own upstream traffic escapes the TUN instead of
	// looping back into the capture route.
	outboundDialer *net.Dialer

	// dialOutboundOverride is an optional test-only hook to redirect upstream
	// dials (e.g., port 443 MITM tests without CAP_NET_BIND_SERVICE).
	dialOutboundOverride func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error)

	// internalAuthToken, when non-empty (mobile only), is a per-session secret
	// required on the X-Snirect-Token header of incoming CONNECT requests.
	// Requests missing or presenting a non-matching token are rejected with
	// 403 Forbidden so local apps on loopback cannot spoof X-Snirect-Uid /
	// X-Snirect-Src attribution headers.
	internalAuthToken string

	upstreamCacheOnce sync.Once
	upstreamCache     tls.ClientSessionCache
	sessionCacheSize  int // 0 uses defaultSessionCacheSize (1024)
	certCacheOnce     sync.Once
	certCache         *certVerifyCache
	certCacheSize     int // 0 uses defaultCertVerifyCacheSize (1024)
	idleTimeout       time.Duration
	ticketKeyOnce     sync.Once
	ticketKeys        [][32]byte

	bufPoolOnce sync.Once
	bufPoolSize int
	bufPool     sync.Pool

	githubReaderPoolOnce sync.Once
	githubReaderPoolSize int
	githubReaderPool     sync.Pool

	githubWriterPoolOnce sync.Once
	githubWriterPoolSize int
	githubWriterPool     sync.Pool

	internTransportOnce sync.Once
	internTransport     atomic.Pointer[http.Transport]
	internPort          string // optional override for tests; empty defaults to "443"

	shutdownOnce   sync.Once
	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc

	dialEpochMu     sync.Mutex
	dialEpochCtx    context.Context
	dialEpochCancel context.CancelFunc

	quiesceEpochMu     sync.Mutex
	quiesceEpochCtx    context.Context
	quiesceEpochCancel context.CancelFunc

	mu            sync.Mutex
	shuttingDown  bool
	hijackedConns map[net.Conn]struct{}
	hijackedWG    sync.WaitGroup

	pacMu            sync.Mutex
	pacVersion       uint64
	pacDomainsLoaded bool
	pacDomainsVer    uint64
	pacSuffixes      []string
	pacExacts        []string
	pacCached        bool
	pacCachedVer     uint64
	pacCachedHost    string
	pacCachedPort    int
	pacCachedBody    []byte

	startTime       atomic.Int64 // UnixNano when the server was created/started
	activeConns     atomic.Int64
	mitmHits        atomic.Uint64
	passthroughHits atomic.Uint64
	bytesSent       atomic.Uint64
	bytesReceived   atomic.Uint64
}

// Stats is a point-in-time snapshot of runtime proxy metrics served by
// GET /_snirect/status.
type Stats struct {
	UptimeSeconds   int64  `json:"uptime_seconds"`
	ActiveConns     int64  `json:"active_conns"`
	MITMHits        uint64 `json:"mitm_hits"`
	PassthroughHits uint64 `json:"passthrough_hits"`
	BytesSent       uint64 `json:"bytes_sent"`
	BytesReceived   uint64 `json:"bytes_received"`
}

// Stats returns a point-in-time snapshot of the proxy's runtime counters.
func (s *ProxyServer) Stats() Stats {
	var uptime int64
	if started := s.startTime.Load(); started > 0 {
		if d := time.Since(time.Unix(0, started)); d > 0 {
			uptime = int64(d.Seconds())
		}
	}
	return Stats{
		UptimeSeconds:   uptime,
		ActiveConns:     s.activeConns.Load(),
		MITMHits:        s.mitmHits.Load(),
		PassthroughHits: s.passthroughHits.Load(),
		BytesSent:       s.bytesSent.Load(),
		BytesReceived:   s.bytesReceived.Load(),
	}
}

const defaultSessionCacheSize = 1024

// prefixedSessionCache isolates upstream TLS sessions per (host, remoteAddr)
// so distinct origins sharing an altered/stripped targetSNI never collide.
type prefixedSessionCache struct {
	prefix string
	inner  tls.ClientSessionCache
}

func (c *prefixedSessionCache) Get(sessionKey string) (*tls.ClientSessionState, bool) {
	return c.inner.Get(c.prefix + sessionKey)
}

func (c *prefixedSessionCache) Put(sessionKey string, cs *tls.ClientSessionState) {
	c.inner.Put(c.prefix+sessionKey, cs)
}

// SetSessionCacheSize sets the LRU capacity for the upstream TLS client
// session cache. A non-positive value uses the desktop default (1024).
// Must be called before Listen/Serve.
func (s *ProxyServer) SetSessionCacheSize(n int) {
	s.sessionCacheSize = n
}

// SessionCacheSize returns the effective upstream TLS session cache capacity.
func (s *ProxyServer) SessionCacheSize() int {
	if s.sessionCacheSize > 0 {
		return s.sessionCacheSize
	}
	return defaultSessionCacheSize
}

// SetCertVerifyCacheSize sets the LRU capacity for the upstream certificate
// verification cache. A non-positive value uses the default (1024).
// Must be called before Listen/Serve.
func (s *ProxyServer) SetCertVerifyCacheSize(n int) {
	s.certCacheSize = n
}

// CertVerifyCacheSize returns the effective upstream certificate verification cache capacity.
func (s *ProxyServer) CertVerifyCacheSize() int {
	if s.certCacheSize > 0 {
		return s.certCacheSize
	}
	return defaultCertVerifyCacheSize
}

func (s *ProxyServer) certVerifyCache() *certVerifyCache {
	s.certCacheOnce.Do(func() {
		s.certCache = newCertVerifyCache(s.CertVerifyCacheSize(), defaultCertVerifyCacheTTL)
	})
	return s.certCache
}

// SetIdleTimeout configures the idle timeout for both HTTP keep-alive
// connections and active CONNECT tunnels. A non-positive value uses the
// defaults (60s HTTP server idle timeout, 5m tunnel idle).
// Must be called before Listen/Serve.
func (s *ProxyServer) SetIdleTimeout(d time.Duration) {
	s.idleTimeout = d
}

// IdleTimeout returns the effective tunnel idle timeout.
func (s *ProxyServer) IdleTimeout() time.Duration {
	return s.effectiveIdleTimeout()
}

func (s *ProxyServer) clientSessionCache() tls.ClientSessionCache {
	s.upstreamCacheOnce.Do(func() {
		s.upstreamCache = tls.NewLRUClientSessionCache(s.SessionCacheSize())
	})
	return s.upstreamCache
}

func (s *ProxyServer) sessionTicketKeys() [][32]byte {
	s.ticketKeyOnce.Do(func() {
		var key [32]byte
		if _, err := rand.Read(key[:]); err != nil {
			logger.Client().Warn("failed to generate session ticket key", "error", err)
			return
		}
		s.ticketKeys = [][32]byte{key}
	})
	return s.ticketKeys
}

func (s *ProxyServer) serverContext() context.Context {
	s.shutdownOnce.Do(func() {
		s.shutdownCtx, s.shutdownCancel = context.WithCancel(context.Background())
	})
	return s.shutdownCtx
}

func (s *ProxyServer) dialEpochContext() context.Context {
	base := s.serverContext()
	s.dialEpochMu.Lock()
	defer s.dialEpochMu.Unlock()
	if s.dialEpochCtx == nil {
		s.dialEpochCtx, s.dialEpochCancel = context.WithCancel(base)
	}
	return s.dialEpochCtx
}

func (s *ProxyServer) resetDialEpoch() {
	base := s.serverContext()
	s.dialEpochMu.Lock()
	prevCancel := s.dialEpochCancel
	s.dialEpochCtx, s.dialEpochCancel = context.WithCancel(base)
	s.dialEpochMu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}
}

func (s *ProxyServer) withDialEpoch(ctx context.Context) (context.Context, context.CancelFunc) {
	epochCtx := s.dialEpochContext()
	if ctx == nil {
		ctx = context.Background()
	}
	dialCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(epochCtx, cancel)
	return dialCtx, func() {
		stop()
		cancel()
	}
}

func (s *ProxyServer) quiesceEpochContext() context.Context {
	base := s.serverContext()
	s.quiesceEpochMu.Lock()
	defer s.quiesceEpochMu.Unlock()
	if s.quiesceEpochCtx == nil {
		s.quiesceEpochCtx, s.quiesceEpochCancel = context.WithCancel(base)
	}
	return s.quiesceEpochCtx
}

func (s *ProxyServer) resetQuiesceEpoch() {
	base := s.serverContext()
	s.quiesceEpochMu.Lock()
	prevCancel := s.quiesceEpochCancel
	s.quiesceEpochCtx, s.quiesceEpochCancel = context.WithCancel(base)
	s.quiesceEpochMu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}
}

func (s *ProxyServer) withQuiesceEpoch(ctx context.Context) (context.Context, context.CancelFunc) {
	epochCtx := s.quiesceEpochContext()
	if ctx == nil {
		ctx = context.Background()
	}
	quiesceCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(epochCtx, cancel)
	return quiesceCtx, func() {
		stop()
		cancel()
	}
}

// OnLightSleep drains idle DNS and interned upstream connection pools without
// cancelling active dials, cancelling quiesce-scoped tunnels, closing active
// hijacked connections, or flushing the DNS cache.
func (s *ProxyServer) OnLightSleep() {
	if s == nil {
		return
	}
	s.closeIdleInternConnections()
	if s.Resolver != nil {
		if c, ok := s.Resolver.(interface{ CloseIdleConnections() }); ok {
			c.CloseIdleConnections()
		}
	}
}

// OnSleep cancels in-flight outbound dials, cancels active quiesce-scoped
// tunnel contexts, closes active hijacked connections, and quiesces idle DNS
// and interned upstream pools without closing the local proxy listener.
func (s *ProxyServer) OnSleep() {
	if s == nil {
		return
	}
	s.resetDialEpoch()
	s.resetQuiesceEpoch()
	s.closeHijackedConns()
	s.closeIdleInternConnections()
	if s.Resolver != nil {
		if c, ok := s.Resolver.(interface{ CloseIdleConnections() }); ok {
			c.CloseIdleConnections()
		}
	}
}

// OnWake resets in-flight outbound dials, cancels active quiesce-scoped tunnel
// contexts, closes active hijacked connections, drains idle DNS and interned
// upstream pools, and flushes stale DNS cache entries without closing the
// local proxy listener.
func (s *ProxyServer) OnWake() {
	if s == nil {
		return
	}
	s.resetDialEpoch()
	s.resetQuiesceEpoch()
	s.closeHijackedConns()
	s.closeIdleInternConnections()
	if s.Resolver != nil {
		if c, ok := s.Resolver.(interface{ CloseIdleConnections() }); ok {
			c.CloseIdleConnections()
		}
		if f, ok := s.Resolver.(interface{ FlushCache() }); ok {
			f.FlushCache()
		}
	}
}

// OnNetworkChange resets in-flight outbound dials, cancels active
// quiesce-scoped tunnel contexts, closes active hijacked connections, drains
// idle DNS and interned upstream pools, and flushes stale DNS cache entries
// without closing the local proxy listener.
func (s *ProxyServer) OnNetworkChange() {
	if s == nil {
		return
	}
	s.resetDialEpoch()
	s.resetQuiesceEpoch()
	s.closeHijackedConns()
	s.closeIdleInternConnections()
	if s.Resolver != nil {
		if c, ok := s.Resolver.(interface{ CloseIdleConnections() }); ok {
			c.CloseIdleConnections()
		}
		if f, ok := s.Resolver.(interface{ FlushCache() }); ok {
			f.FlushCache()
		}
	}
}

// OnReload resets in-flight outbound dials, drains idle interned upstream
// connections, invalidates the PAC response cache, and flushes resolver caches
// after a rules hot-reload without closing active hijacked connections.
func (s *ProxyServer) OnReload() {
	if s == nil {
		return
	}
	s.resetDialEpoch()
	s.closeIdleInternConnections()
	s.invalidatePACCache()
	if s.Resolver != nil {
		if c, ok := s.Resolver.(interface{ CloseIdleConnections() }); ok {
			c.CloseIdleConnections()
		}
		if f, ok := s.Resolver.(interface{ FlushCache() }); ok {
			f.FlushCache()
		}
	}
}

func (s *ProxyServer) dialTimeout() time.Duration {
	if s.Config != nil && s.Config.Timeout.Dial > 0 {
		return time.Duration(s.Config.Timeout.Dial) * time.Second
	}
	return 30 * time.Second
}

func (s *ProxyServer) trackHijackedConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shuttingDown {
		return false
	}
	if s.hijackedConns == nil {
		s.hijackedConns = make(map[net.Conn]struct{})
	}
	s.hijackedConns[c] = struct{}{}
	s.hijackedWG.Add(1)
	return true
}

func (s *ProxyServer) untrackHijackedConn(c net.Conn) {
	s.mu.Lock()
	if _, ok := s.hijackedConns[c]; ok {
		delete(s.hijackedConns, c)
		s.hijackedWG.Done()
	}
	s.mu.Unlock()
}

func (s *ProxyServer) closeHijackedConns() {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.hijackedConns))
	for c := range s.hijackedConns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
}

// NewProxyServer creates a new ProxyServer instance.
func NewProxyServer(cfg *config.Config, r *rules.Rules, ca CertificateManager, resolver Resolver) *ProxyServer {
	var sem chan struct{}
	if cfg.Limit.MaxConns > 0 {
		sem = make(chan struct{}, cfg.Limit.MaxConns)
	}
	ps := &ProxyServer{
		Config:    cfg,
		CA:        ca,
		Resolver:  resolver,
		semaphore: sem,
	}
	if r != nil {
		ps.rules.Store(r)
	}
	ps.startTime.Store(time.Now().UnixNano())
	ps.sessionTicketKeys()
	ps.serverContext()
	return ps
}

// Rules returns the currently active ruleset.
func (s *ProxyServer) Rules() *rules.Rules {
	if s == nil {
		return nil
	}
	return s.rules.Load()
}

func (s *ProxyServer) invalidatePACCache() {
	s.pacMu.Lock()
	s.pacVersion++
	s.pacDomainsLoaded = false
	s.pacSuffixes = nil
	s.pacExacts = nil
	s.pacCached = false
	s.pacCachedBody = nil
	s.pacMu.Unlock()
}

// SwapRules atomically replaces the active ruleset, invalidates the PAC
// response cache, and updates the resolver's rules and DNS cache without
// closing active connections.
func (s *ProxyServer) SwapRules(newRules *rules.Rules) {
	if s == nil || newRules == nil {
		return
	}
	s.rules.Store(newRules)

	s.invalidatePACCache()

	if s.Resolver != nil {
		if sr, ok := s.Resolver.(interface{ SwapRules(*rules.Rules) }); ok {
			sr.SwapRules(newRules)
		} else if f, ok := s.Resolver.(interface{ FlushCache() }); ok {
			f.FlushCache()
		}
	}
}

// SetOutboundDialer injects the dialer used for upstream TCP connections. It is
// optional: desktop callers leave it nil and get a default net.Dialer; mobile
// callers pass a protect()-wrapped dialer so upstreams bypass the VPN TUN.
// Must be called before Listen/Serve.
func (s *ProxyServer) SetOutboundDialer(d *net.Dialer) { s.outboundDialer = d }

// OutboundDialer returns the injected outbound dialer, or nil when the default
// desktop dialer profile is used.
func (s *ProxyServer) OutboundDialer() *net.Dialer { return s.outboundDialer }

// SetInternalAuthToken configures a per-session secret required on the
// X-Snirect-Token header of incoming CONNECT requests. When non-empty,
// unauthorized CONNECT requests are rejected with 403 Forbidden and internal
// attribution headers (X-Snirect-Uid, X-Snirect-Src) are never trusted.
// Desktop callers leave this unset. Must be called before Listen/Serve.
func (s *ProxyServer) SetInternalAuthToken(token string) { s.internalAuthToken = token }

func (s *ProxyServer) hasValidInternalAuth(r *http.Request) bool {
	if s.internalAuthToken == "" {
		return true
	}
	got := r.Header.Get("X-Snirect-Token")
	return len(got) == len(s.internalAuthToken) &&
		subtle.ConstantTimeCompare([]byte(got), []byte(s.internalAuthToken)) == 1
}

// directDialer constructs a net.Dialer honoring the per-call timeout while
// preserving any injected outboundDialer's Control/KeepAlive configuration.
func (s *ProxyServer) directDialer(timeout time.Duration) *net.Dialer {
	if s.outboundDialer != nil {
		d := *s.outboundDialer
		if timeout > 0 {
			d.Timeout = timeout
		}
		return &d
	}
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	return keepalive.NewOutboundDialer(timeout)
}

// dialOutbound dials a TCP address using the injected dialer if present,
// otherwise a fresh net.Dialer with the configured dial timeout. When an
// upstream HTTP CONNECT or SOCKS5 proxy is configured, outbound connections
// tunnel through it while still preserving the injected dialer's Control hook
// (e.g. VpnService.protect) and dial-epoch cancellation.
func (s *ProxyServer) dialOutbound(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	dialCtx, cancel := s.withDialEpoch(ctx)
	defer cancel()

	if s.dialOutboundOverride != nil {
		return s.dialOutboundOverride(dialCtx, addr, timeout)
	}

	baseDialer := s.directDialer(timeout)
	var upstream config.UpstreamConfig
	if s.Config != nil {
		upstream = s.Config.Server.Upstream
	}
	return DialOutbound(dialCtx, baseDialer, upstream, addr, timeout)
}

// Listen binds the configured address/port, records the actual port (which
// matters when Config.Server.Port == 0 asks for an auto-picked one), and
// prepares the http.Server. It returns once the listener is ready, so callers
// know the real port before serving begins. It does not block.
func (s *ProxyServer) Listen() error {
	addr := net.JoinHostPort(s.Config.Server.Address, strconv.Itoa(s.Config.Server.Port))
	lc := keepalive.NewNoKeepAliveListenConfig()
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return err
	}
	s.listener = ln
	s.startTime.CompareAndSwap(0, time.Now().UnixNano())
	if s.Config.Server.Port == 0 {
		s.Config.Server.Port = ln.Addr().(*net.TCPAddr).Port
	}
	baseCtx := s.serverContext()
	s.server = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       s.effectiveHTTPIdleTimeout(),
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}
	logger.System().Info("proxy server listening", "addr", ln.Addr().String())
	return nil
}

// Serve accepts connections until Shutdown or an error. It blocks. Must be
// called after Listen.
func (s *ProxyServer) Serve() error {
	err := s.server.Serve(s.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully shuts down the proxy server, waiting for active connections to complete.
func (s *ProxyServer) Shutdown(ctx context.Context) error {
	s.serverContext()
	if s.shutdownCancel != nil {
		s.shutdownCancel()
	}

	s.mu.Lock()
	s.shuttingDown = true
	conns := make([]net.Conn, 0, len(s.hijackedConns))
	for c := range s.hijackedConns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
	s.closeIdleInternConnections()

	var serverErr error
	if s.server != nil {
		serverErr = s.server.Shutdown(ctx)
	}

	done := make(chan struct{})
	go func() {
		s.hijackedWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return serverErr
	case <-ctx.Done():
		if serverErr != nil {
			return serverErr
		}
		return ctx.Err()
	}
}

// ServeHTTP handles HTTP requests by routing CONNECT to the proxy handler
// and other requests to the HTTP handler for PAC/cert/redirect.
func (s *ProxyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
	} else {
		s.handleHTTP(w, r)
	}
}

// handleHTTP handles standard HTTP requests (PAC, Cert download, or HTTP->HTTPS redirect).
func (s *ProxyServer) handleHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case !r.URL.IsAbs() && r.URL.Host == "" && strings.HasPrefix(r.URL.Path, "/pac/"):
		s.handlePAC(w, r)
	case !r.URL.IsAbs() && r.URL.Host == "" && strings.HasPrefix(r.URL.Path, "/CERT/root."):
		s.handleCertDownload(w, r)
	case !r.URL.IsAbs() && r.URL.Host == "" && r.URL.Path == "/_snirect/status":
		s.handleStatus(w, r)
	default:
		if !r.URL.IsAbs() || r.URL.Scheme != "http" || r.URL.Host == "" {
			http.NotFound(w, r)
			return
		}
		// Redirect HTTP to HTTPS
		target := *r.URL
		target.Scheme = "https"
		http.Redirect(w, r, target.String(), http.StatusMovedPermanently)
	}
}

func (s *ProxyServer) handlePAC(w http.ResponseWriter, r *http.Request) {
	setLocalEndpointHeaders(w)
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")

	host := config.PreparsedDefaultConfig.Server.PACHost
	port := config.PreparsedDefaultConfig.Server.Port
	if s.Config != nil {
		if s.Config.Server.PACHost != "" {
			host = s.Config.Server.PACHost
		}
		if s.Config.Server.Port != 0 {
			port = s.Config.Server.Port
		}
	}

	_, _ = w.Write(s.resolvedPAC(host, port))
}

func (s *ProxyServer) resolvedPAC(host string, port int) []byte {
	s.pacMu.Lock()
	ver := s.pacVersion
	if s.pacCached && s.pacCachedVer == ver && s.pacCachedHost == host && s.pacCachedPort == port {
		out := s.pacCachedBody
		s.pacMu.Unlock()
		return out
	}
	s.pacMu.Unlock()

	var body []byte
	if content, ok := readCustomPACOverride(); ok {
		sContent := strings.ReplaceAll(string(content), "{{port}}", strconv.Itoa(port))
		sContent = strings.ReplaceAll(sContent, "{{host}}", host)
		body = []byte(sContent)
	} else {
		body = []byte(s.dynamicPAC(host, port))
	}

	s.pacMu.Lock()
	if s.pacVersion == ver {
		s.pacCached = true
		s.pacCachedVer = ver
		s.pacCachedHost = host
		s.pacCachedPort = port
		s.pacCachedBody = body
	}
	s.pacMu.Unlock()
	return body
}

func readCustomPACOverride() ([]byte, bool) {
	appDir, err := config.GetAppDataDir()
	if err != nil || appDir == "" {
		return nil, false
	}
	if content, err := os.ReadFile(config.CustomPACPath(appDir)); err == nil {
		return content, true
	}
	if content, err := os.ReadFile(filepath.Join(appDir, config.LegacyPACFileName)); err == nil {
		if !config.IsLegacyDefaultPAC(content) {
			return content, true
		}
	}
	return nil, false
}

func (s *ProxyServer) dynamicPAC(host string, port int) string {
	s.pacMu.Lock()
	ver := s.pacVersion
	haveDomains := s.pacDomainsLoaded && s.pacDomainsVer == ver
	var suffixes, exacts []string
	if haveDomains {
		suffixes, exacts = s.pacSuffixes, s.pacExacts
	}
	s.pacMu.Unlock()

	if !haveDomains {
		if r := s.Rules(); r != nil {
			suffixes, exacts = r.ExportDomains()
		}
		s.pacMu.Lock()
		if s.pacVersion == ver {
			s.pacDomainsLoaded = true
			s.pacDomainsVer = ver
			s.pacSuffixes = suffixes
			s.pacExacts = exacts
		}
		s.pacMu.Unlock()
	}
	return rules.FormatPAC(suffixes, exacts, host, port)
}

func (s *ProxyServer) handleCertDownload(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRemote(r.RemoteAddr) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	setLocalEndpointHeaders(w)
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	_, _ = w.Write(s.CA.GetRootCACertPEM())
}

func (s *ProxyServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRemote(r.RemoteAddr) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	setLocalEndpointHeaders(w)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.Stats())
}

func setLocalEndpointHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func isLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// handleConnect handles the HTTP CONNECT method for HTTPS tunneling.
func (s *ProxyServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	if !s.hasValidInternalAuth(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	if s.semaphore != nil {
		select {
		case s.semaphore <- struct{}{}:
			defer func() { <-s.semaphore }()
		case <-r.Context().Done():
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
	}

	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
		port = "443"
	}

	// 1. Hijack connection
	rawClientConn, err := s.hijackConnection(w)
	if err != nil {
		logger.Client().Debug("hijack failed", "host", host, "error", err)
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	quiesceCtx, cancelQuiesce := s.withQuiesceEpoch(r.Context())
	defer cancelQuiesce()
	if !s.trackHijackedConn(rawClientConn) {
		rawClientConn.Close()
		return
	}
	defer s.untrackHijackedConn(rawClientConn)
	clientConn := rawClientConn
	// From this point on, we are responsible for closing clientConn.
	// We delegate closure to the tunnel function or close on error paths.

	// 2. Respond 200 OK to client
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		clientConn.Close()
		return
	}

	var uid int
	var src string
	if s.hasValidInternalAuth(r) {
		uid = clientUID(r)
		src = r.Header.Get("X-Snirect-Src")
	}

	s.handleConn(quiesceCtx, clientConn, host, port, r.RemoteAddr, uid, src)
}

// HandleTransparentConn handles an in-process raw TCP connection (such as a
// TUN flow accepted by gVisor netstack) directly through the proxy's SNI
// peeking, MITM, and direct-tunnel pipeline without an HTTP CONNECT hop.
// It takes ownership of clientConn and always closes it before returning.
// dstHost and dstPort identify the original destination; src is the optional
// client source "ip:port" tuple and uid is the optional owning app UID for
// OnClientCertReject attribution.
func (s *ProxyServer) HandleTransparentConn(clientConn net.Conn, dstHost, dstPort, src string, uid int) {
	if clientConn == nil {
		return
	}
	ctx := s.serverContext()

	if s.semaphore != nil {
		select {
		case s.semaphore <- struct{}{}:
			defer func() { <-s.semaphore }()
		case <-ctx.Done():
			_ = clientConn.Close()
			return
		}
	}

	quiesceCtx, cancelQuiesce := s.withQuiesceEpoch(ctx)
	defer cancelQuiesce()
	if !s.trackHijackedConn(clientConn) {
		_ = clientConn.Close()
		return
	}
	defer s.untrackHijackedConn(clientConn)

	if dstPort == "" {
		dstPort = "443"
	}
	clientAddr := src
	if clientAddr == "" && clientConn.RemoteAddr() != nil {
		clientAddr = clientConn.RemoteAddr().String()
	}

	s.handleConn(quiesceCtx, clientConn, dstHost, dstPort, clientAddr, uid, src)
}

// handleConn runs the shared post-hijack SNI peeking, MITM/ALPN, site-hook,
// and direct-tunnel pipeline for both HTTP CONNECT and in-process transparent
// connections. It always closes clientConn before returning.
func (s *ProxyServer) handleConn(ctx context.Context, clientConn net.Conn, host, port, clientAddr string, uid int, src string) {
	if ctx.Err() != nil {
		clientConn.Close()
		return
	}
	s.activeConns.Add(1)
	defer s.activeConns.Add(-1)

	// 3. Determine if we should intercept (MITM). Transparent flows carry a
	//    bare address, so the hostname rules are keyed on the ClientHello SNI:
	//    peek it first and route by it. The replay conn keeps the stream
	//    intact whichever branch runs.
	if net.ParseIP(host) != nil && port == "443" {
		_ = clientConn.SetReadDeadline(time.Now().Add(s.dialTimeout()))
		replay, sni, perr := peekClientHelloSNI(clientConn)
		_ = clientConn.SetReadDeadline(time.Time{})
		clientConn = replay
		if perr != nil {
			if isTimeout(perr) || (errors.Is(perr, io.EOF) && peekedBytes(replay) == 0) {
				logger.Client().Debug("client hello peek aborted", "host", host, "error", perr)
				clientConn.Close()
				return
			}
			// Not a TLS ClientHello — splice through untouched (desktop
			// direct-tunnel semantics for rule-less hosts).
			s.passthroughHits.Add(1)
			s.directTunnel(ctx, replay, host, port)
			return
		}
		if !s.shouldIntercept(sni, port) {
			s.passthroughHits.Add(1)
			s.directTunnel(ctx, replay, host, port)
			return
		}
	} else if !s.shouldIntercept(host, port) {
		s.passthroughHits.Add(1)
		s.directTunnel(ctx, clientConn, host, port)
		return
	}

	s.mitmHits.Add(1)

	// 4. MITM with ALPN coordination. The client- and upstream-side TLS
	// handshakes run back-to-back inside GetConfigForClient so that the ALPN
	// protocol we advertise to the client is whatever the upstream actually
	// negotiated. A blind byte tunnel is only transparent when both ends agree
	// on the application protocol (h2 on both sides, or http/1.1 on both);
	// otherwise the client expects an HTTP/2 SETTINGS frame and receives
	// HTTP/1.1 text (curl error 16).
	var remoteConn *tls.Conn
	var matchedHook tunnelHook
	// servedCert flips once GetConfigForClient has returned successfully: from
	// that point our leaf certificate is on the wire to the client. A
	// handshake abort after this is the client rejecting our cert (pinning),
	// not a broken upstream.
	servedCert := false
	ticketKeys := s.sessionTicketKeys()

	clientTLS := &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			clientSNI := hello.ServerName
			if clientSNI == "" {
				clientSNI = host
			}
			targetSNI := s.determineSNI(host, clientSNI)

			// Start leaf certificate lookup/minting concurrently with the
			// upstream dial and TLS handshake so cold cert signing is hidden
			// behind network RTT. Pass a fresh ClientHelloInfo so this
			// goroutine never shares hello with the upstream setup path, and
			// buffer the channel so early upstream returns never block it.
			type certResult struct {
				cert *tls.Certificate
				err  error
			}
			certCh := make(chan certResult, 1)
			go func(serverName string) {
				c, err := s.CA.GetCertificate(&tls.ClientHelloInfo{ServerName: serverName})
				certCh <- certResult{cert: c, err: err}
			}(clientSNI)

			// Offer the upstream exactly the protocols the client offered, so
			// the upstream's choice is necessarily something the client can
			// also speak. Site hooks may pin their own offer.
			matchedHook = tunnelHookFor(host, clientSNI)
			offer := upstreamALPNOffer(hello.SupportedProtos, host, clientSNI)
			rc, err := s.connectToRemote(ctx, host, port, clientAddr, clientSNI, targetSNI, offer)
			if err != nil {
				return nil, err // connectToRemote already logged (DNS/dial/handshake)
			}

			if !s.verifyServerCert(rc, clientSNI, targetSNI) {
				state := rc.ConnectionState()
				var certInfo string
				if len(state.PeerCertificates) > 0 {
					cert := state.PeerCertificates[0]
					if len(cert.DNSNames) > 0 {
						certInfo = fmt.Sprintf("server cert domains: %v", cert.DNSNames)
					} else {
						certInfo = fmt.Sprintf("server cert subject: %s", cert.Subject.CommonName)
					}
				} else {
					certInfo = "no certificates provided by server"
				}
				logger.Upstream().Warn("upstream certificate rejected", "host", host, "target_sni", targetSNI, "cert_info", certInfo)
				rc.Close()
				return nil, errors.New("upstream certificate rejected")
			}

			remoteConn = rc
			chosen := pickALPN(remoteConn.ConnectionState().NegotiatedProtocol)

			res := <-certCh
			if res.err != nil {
				return nil, res.err
			}

			// The upstream is verified and our leaf cert is about to go out
			// with the ServerHello: from here, a handshake abort is the
			// client's doing.
			servedCert = true

			// Per-connection config: returns the pre-fetched leaf cert and
			// pins the advertised ALPN to the upstream's negotiated protocol,
			// guaranteeing both sides match.
			perConnCfg := &tls.Config{
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
					return res.cert, nil
				},
				NextProtos: []string{chosen},
			}
			if len(ticketKeys) > 0 {
				perConnCfg.SetSessionTicketKeys(ticketKeys)
			}
			return perConnCfg, nil
		},
	}
	if len(ticketKeys) > 0 {
		clientTLS.SetSessionTicketKeys(ticketKeys)
	}

	// 5. Drive the client-side handshake. The callback above performs the
	// upstream connect + cert verification; on its failure the handshake
	// aborts and we clean up any half-opened upstream connection.
	tlsClientConn := tls.Server(clientConn, clientTLS)
	hsCtx, hsCancel := context.WithTimeout(ctx, s.dialTimeout())
	err := tlsClientConn.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		// A pinned client rejects our leaf cert and hangs up (EOF/ECONNRESET/EPIPE),
		// or the upstream resolved to a sinkholed unspecified IP (0.0.0.0 / ::).
		// Downgrade these expected aborts to Debug; keep genuine TLS/config errors at Warn.
		if errors.Is(err, errSinkholeIP) || isExpectedClientHandshakeAbort(err) {
			logger.Client().Debug("client TLS handshake aborted", "host", host, "error", err)
		} else {
			logger.Client().Warn("client TLS handshake failed", "host", host, "error", err)
		}
		if servedCert && s.OnClientCertReject != nil && (uid > 0 || src != "") {
			// The upstream was ready and our cert was served: report the
			// rejection so the mobile host can attribute and auto-exclude the
			// pinning app (uid may still be 0 — the host retries resolution).
			s.OnClientCertReject(uid, src, host, err.Error())
		}
		if remoteConn != nil {
			remoteConn.Close()
		}
		clientConn.Close()
		return
	}

	// 6. Site hooks (e.g. GitHub archive/codeload): serve the tunnel through
	// their H1 intercept loop so the client never hits broken redirects.
	// Everything else stays a plain pipe.
	logger.Upstream().Debug("tls tunnel established", "host", host, "alpn", remoteConn.ConnectionState().NegotiatedProtocol)
	clientSNI := tlsClientConn.ConnectionState().ServerName
	if clientSNI == "" {
		clientSNI = host
	}
	if matchedHook != nil && matchedHook.interceptsH1() {
		matchedHook.serveH1(s, tlsClientConn, remoteConn, clientSNI, clientAddr, ctx)
		return
	}
	s.tunnel(tlsClientConn, remoteConn)
}

func (s *ProxyServer) hijackConnection(w http.ResponseWriter) (net.Conn, error) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		return nil, fmt.Errorf("hijacking not supported")
	}
	conn, _, err := hijacker.Hijack()
	return conn, err
}

// clientUID extracts the originating app uid the mobile netstack relay pins
// onto synthesized CONNECTs (X-Snirect-Uid). Desktop browsers never send it,
// so the value is 0 and cert-reject attribution stays off.
func clientUID(r *http.Request) int {
	n, err := strconv.Atoi(r.Header.Get("X-Snirect-Uid"))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// shouldIntercept decides whether a CONNECT goes through the MITM pipeline or
// a blind direct tunnel. Only hosts snirect actually processes get re-signed:
// hosts with an SNI-rewrite rule, hosts whose per-host policy turns upstream
// verification off (they only complete a handshake when MITM'd), and
// hook-owned sites (which need the decrypted stream). Everything else passes
// through untouched — the client finishes TLS with the real server and sees
// the original certificate. The global check_hostname setting never widens
// interception; it only governs how upstream certs are verified on hosts that
// are MITM'd anyway (see verifyServerCert).
func (s *ProxyServer) shouldIntercept(host, port string) bool {
	// Only intercept port 443
	if port != "443" {
		return false
	}

	if r := s.Rules(); r != nil {
		if _, hasAlter := r.GetAlterHostname(host); hasAlter {
			return true
		}
		if policy, hasCert := r.GetCertVerify(host); hasCert && !policy.Enabled {
			return true
		}
	}
	// Transparent flows pass the ClientHello SNI as host, so the hook's
	// host-or-SNI match collapses to this single check.
	return tunnelHookFor(host, host) != nil
}

// upstreamOffer derives the ALPN protocol list to offer the upstream from the
// client's ClientHello. The upstream is offered exactly the protocols the
// client supports, so whatever it negotiates is something the client can also
// speak. An empty client offer means ALPN is off; we still offer http/1.1 so
// the upstream handshake completes and we end up with a single concrete
// protocol to mirror back to the client.
func upstreamOffer(clientProtos []string) []string {
	if len(clientProtos) > 0 {
		return clientProtos
	}
	return []string{"http/1.1"}
}

// pickALPN normalizes the upstream-negotiated protocol into the single value
// we mirror to the client. Empty falls back to http/1.1.
func pickALPN(negotiated string) string {
	if negotiated == "h2" {
		return "h2"
	}
	return "http/1.1"
}

func (s *ProxyServer) determineSNI(host, clientHelloHost string) string {
	r := s.Rules()
	if r == nil {
		return clientHelloHost
	}
	targetSNI, ok := r.GetAlterHostname(clientHelloHost)
	if !ok {
		return clientHelloHost
	}
	if targetSNI == "" {
		logger.Upstream().Debug("stripping SNI", "host", host)
	} else if targetSNI != clientHelloHost {
		logger.Upstream().Debug("replacing SNI", "host", host, "original_sni", clientHelloHost, "target_sni", targetSNI)
	}
	return targetSNI
}

var errSinkholeIP = errors.New("upstream blocked by sinkhole IP")

func isExpectedClientHandshakeAbort(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "broken pipe")
}

func isSinkholeIP(rawIP string) bool {
	ip := net.ParseIP(rawIP)
	return ip != nil && ip.IsUnspecified()
}

func (s *ProxyServer) dialUpstream(ctx context.Context, host, port, clientAddr string) (net.Conn, string, time.Duration, error) {
	dialCtx, dialCancel := s.withDialEpoch(ctx)
	defer dialCancel()

	// Resolve IP
	clientIP, _, _ := net.SplitHostPort(clientAddr)
	remoteIP, err := s.Resolver.Resolve(dialCtx, host, net.ParseIP(clientIP))
	if err != nil {
		logger.DNS().Warn("DNS resolution failed", "host", host, "error", err)
		return nil, "", 0, fmt.Errorf("DNS resolution failed: %w", err)
	}
	if isSinkholeIP(remoteIP) {
		logger.Upstream().Debug("upstream blocked by sinkhole IP", "host", host, "ip", remoteIP)
		return nil, "", 0, fmt.Errorf("%w: %s (%s)", errSinkholeIP, host, remoteIP)
	}
	remoteAddr := net.JoinHostPort(remoteIP, port)

	// Dial TCP. dialOutbound routes through the injected outbound dialer when
	// one is present (mobile), else a default net.Dialer (desktop).
	timeout := s.dialTimeout()
	netConn, err := s.dialOutbound(dialCtx, remoteAddr, timeout)
	if err != nil {
		s.Resolver.Invalidate(host)
		logger.Upstream().Warn("cannot reach upstream", "host", host, "addr", remoteAddr, "error", err)
		return nil, "", 0, fmt.Errorf("dial failed to %s: %w", remoteAddr, err)
	}

	return netConn, remoteAddr, timeout, nil
}

func (s *ProxyServer) connectToRemote(ctx context.Context, host, port, clientAddr, clientSNI, targetSNI string, alpnOffer []string) (*tls.Conn, error) {
	dialCtx, dialCancel := s.withDialEpoch(ctx)
	defer dialCancel()

	netConn, remoteAddr, timeout, err := s.dialUpstream(dialCtx, host, port, clientAddr)
	if err != nil {
		return nil, err
	}

	// Handshake TLS. ALPN offer is coordinated by the caller: the upstream is
	// offered only protocols the client supports, so its negotiated protocol
	// is something the client can also speak.
	remoteConn := tls.Client(netConn, &tls.Config{
		ServerName:         targetSNI,
		InsecureSkipVerify: true, // We verify manually
		NextProtos:         alpnOffer,
		ClientSessionCache: &prefixedSessionCache{
			prefix: clientSNI + "\x00" + host + "\x00" + remoteAddr + "\x00" + targetSNI + "\x00",
			inner:  s.clientSessionCache(),
		},
	})

	hsCtx, hsCancel := context.WithTimeout(dialCtx, timeout)
	err = remoteConn.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		netConn.Close()
		logger.Upstream().Warn("upstream TLS handshake failed", "host", host, "error", err)
		return nil, fmt.Errorf("remote handshake failed: %w", err)
	}

	return remoteConn, nil
}

// verifyServerCert checks the upstream connection's certificate. hostname is
// the client-facing name the rules key on — the ClientHello SNI (which equals
// the CONNECT host for browser traffic), never the bare address of a
// transparent flow, which would miss every hostname rule.
func (s *ProxyServer) verifyServerCert(conn TLSConnection, hostname, targetSNI string) bool {
	var (
		policy       rules.CertPolicy
		ok           bool
		ignoreExpiry bool
	)
	if r := s.Rules(); r != nil {
		policy, ok = r.GetCertVerify(hostname)
		ignoreExpiry = r.GetIgnoreExpiry(hostname)
	}
	if !ok {
		policy = s.Config.CheckHostnamePolicy()
	}
	return verifyConnCertWithCache(conn, hostname, targetSNI, policy, ignoreExpiry, nil, s.certVerifyCache())
}

func (s *ProxyServer) directTunnel(ctx context.Context, clientConn net.Conn, host, port string) {
	var clientAddr string
	if ra := clientConn.RemoteAddr(); ra != nil {
		clientAddr = ra.String()
	}
	remoteConn, _, _, err := s.dialUpstream(ctx, host, port, clientAddr)
	if err != nil {
		clientConn.Close()
		return
	}

	logger.Upstream().Debug("direct tunnel established", "host", host)
	s.tunnel(clientConn, remoteConn)
}

// tunnelIdle is how long a tunneled connection may sit with no bytes before
// we tear it down. Absolute caps used to kill large GitHub/release downloads
// that still had data flowing.
const (
	defaultHTTPIdleTimeout = 60 * time.Second
	tunnelIdle             = 5 * time.Minute
	defaultTunnelBufSize   = 65536
)

func (s *ProxyServer) tunnelBufferSize() int {
	bufSize := defaultTunnelBufSize
	if s.Config != nil && s.Config.Server.BufferSize > 0 {
		bufSize = s.Config.Server.BufferSize
	}
	if bufSize < 4096 {
		bufSize = 4096
	}
	if bufSize > 1048576 {
		bufSize = 1048576
	}
	return bufSize
}

func (s *ProxyServer) getTunnelBufPool() (*sync.Pool, int) {
	s.bufPoolOnce.Do(func() {
		sz := s.tunnelBufferSize()
		s.bufPoolSize = sz
		if sz <= defaultTunnelBufSize {
			s.bufPool = sync.Pool{
				New: func() any {
					b := make([]byte, sz)
					return &b
				},
			}
		}
	})
	return &s.bufPool, s.bufPoolSize
}

// effectiveHTTPIdleTimeout returns the configured idle timeout when positive,
// falling back to defaultHTTPIdleTimeout (60s).
func (s *ProxyServer) effectiveHTTPIdleTimeout() time.Duration {
	if s.idleTimeout > 0 {
		return s.idleTimeout
	}
	return defaultHTTPIdleTimeout
}

// effectiveIdleTimeout returns the configured idle timeout when positive,
// falling back to tunnelIdle (5m desktop default).
func (s *ProxyServer) effectiveIdleTimeout() time.Duration {
	if s.idleTimeout > 0 {
		return s.idleTimeout
	}
	return tunnelIdle
}

// tunnel pipes data between c1 and c2. It closes both connections when done.
func (s *ProxyServer) tunnel(c1, c2 net.Conn) {
	s.tunnelWithIdle(c1, c2, s.effectiveIdleTimeout())
}

func (s *ProxyServer) tunnelWithIdle(c1, c2 net.Conn, idle time.Duration) {
	var wg sync.WaitGroup
	wg.Add(2)

	bufSize := s.tunnelBufferSize()
	pool, poolSize := s.getTunnelBufPool()

	refreshInterval := 15 * time.Second
	if quarter := idle / 4; quarter < refreshInterval {
		refreshInterval = quarter
	}
	if refreshInterval <= 0 {
		refreshInterval = time.Millisecond
	}

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	pipe := func(dst, src net.Conn, counter *atomic.Uint64) {
		defer wg.Done()
		defer func() {
			c1.Close()
			c2.Close()
		}()

		var buf []byte
		if bufSize <= defaultTunnelBufSize && bufSize == poolSize {
			bp := pool.Get().(*[]byte)
			defer pool.Put(bp)
			buf = (*bp)[:bufSize]
		} else {
			buf = make([]byte, bufSize)
		}

		var lastDeadlineSet time.Time
		var lastWriteDeadlineSet time.Time
		for {
			now := time.Now()
			if lastDeadlineSet.IsZero() || now.Sub(lastDeadlineSet) >= refreshInterval {
				_ = src.SetReadDeadline(now.Add(idle))
				lastDeadlineSet = now
			}
			n, err := src.Read(buf)
			if n > 0 {
				writeNow := time.Now()
				lastActivity.Store(writeNow.UnixNano())
				if lastWriteDeadlineSet.IsZero() || writeNow.Sub(lastWriteDeadlineSet) >= refreshInterval {
					_ = dst.SetWriteDeadline(writeNow.Add(idle))
					lastWriteDeadlineSet = writeNow
				}
				wn, werr := dst.Write(buf[:n])
				if wn > 0 && counter != nil {
					counter.Add(uint64(wn))
				}
				if werr != nil {
					if !errors.Is(werr, net.ErrClosed) && !isTimeout(werr) {
						logger.Upstream().Debug("tunnel copy error", "error", werr)
					}
					return
				}
				lastActivity.Store(time.Now().UnixNano())
			}
			if err != nil {
				if isTimeout(err) {
					last := time.Unix(0, lastActivity.Load())
					if time.Since(last) < idle {
						_ = src.SetReadDeadline(last.Add(idle))
						lastDeadlineSet = time.Now()
						continue
					}
				}
				if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !isTimeout(err) {
					logger.Upstream().Debug("tunnel copy error", "error", err)
				}
				if cw, ok := dst.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				return
			}
		}
	}

	go pipe(c1, c2, &s.bytesReceived)
	go pipe(c2, c1, &s.bytesSent)
	wg.Wait()
}

func isTimeout(err error) bool {
	var nerr net.Error
	return errors.As(err, &nerr) && nerr.Timeout()
}
