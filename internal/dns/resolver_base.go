// Package dns provides multi-backend DNS resolution (UDP/TCP/TLS/DoH) with caching
// and IP preference selection. It is used by the proxy for reliable hostname resolution.
package dns

import (
	"context"
	"errors"
	"fmt"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/keepalive"
	"github.com/xihale/snirect/internal/logger"
	"github.com/xihale/snirect/internal/rules"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type dnsBackend interface {
	Exchange(m *dns.Msg) (*dns.Msg, string, error)
}

type dnsContextBackend interface {
	ExchangeContext(ctx context.Context, m *dns.Msg) (*dns.Msg, string, error)
}

type idleConnCloser interface {
	CloseIdleConnections()
}

type cacheFlusher interface {
	FlushCache()
}

const (
	dnsCacheShardCount    = 32
	dnsCacheTouchInterval = int64(time.Millisecond)
)

type dnsCacheKey struct {
	host  string
	qType uint16
}

type dnsCacheShard struct {
	mu       sync.RWMutex
	cache    map[dnsCacheKey]*cacheEntry
	msgCache map[dnsCacheKey]*msgCacheEntry
	_        [64]byte // prevent false sharing between adjacent shards
}

type sampledCacheEntry interface {
	expiresAtTime() time.Time
	lastAccessedNano() int64
}

type cacheEntry struct {
	ip           string
	negative     bool
	rcode        int
	expiresAt    time.Time
	lastAccessed atomic.Int64 // UnixNano, updated lock-free under RLock
}

func (e *cacheEntry) expiresAtTime() time.Time { return e.expiresAt }
func (e *cacheEntry) lastAccessedNano() int64  { return e.lastAccessed.Load() }

type msgCacheEntry struct {
	msg          *dns.Msg
	cachedAt     time.Time
	expiresAt    time.Time
	lastAccessed atomic.Int64 // UnixNano, updated lock-free under RLock
}

func (e *msgCacheEntry) expiresAtTime() time.Time { return e.expiresAt }
func (e *msgCacheEntry) lastAccessedNano() int64  { return e.lastAccessed.Load() }

type singleflightFlight struct {
	cancel  context.CancelFunc
	done    chan struct{}
	waiters int
	val     any
	err     error
}

type trackedSingleflight struct {
	mu      sync.Mutex
	flights map[string]*singleflightFlight
}

func (t *trackedSingleflight) do(
	ctx context.Context,
	key string,
	newFlightCtx func() (context.Context, context.CancelFunc),
	fn func(flightCtx context.Context) (any, error),
) (any, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	t.mu.Lock()
	flight := t.flights[key]
	if flight == nil {
		var (
			flightCtx context.Context
			cancel    context.CancelFunc
		)
		if newFlightCtx != nil {
			flightCtx, cancel = newFlightCtx()
		} else {
			flightCtx, cancel = context.WithCancel(context.Background())
		}
		flight = &singleflightFlight{
			cancel: cancel,
			done:   make(chan struct{}),
		}
		if t.flights == nil {
			t.flights = make(map[string]*singleflightFlight)
		}
		t.flights[key] = flight
		go func() {
			defer func() {
				flight.cancel()
				t.mu.Lock()
				if t.flights[key] == flight {
					delete(t.flights, key)
				}
				t.mu.Unlock()
				close(flight.done)
			}()
			flight.val, flight.err = fn(flightCtx)
		}()
	}
	flight.waiters++
	t.mu.Unlock()

	select {
	case <-flight.done:
		t.mu.Lock()
		flight.waiters--
		t.mu.Unlock()
		return flight.val, flight.err
	case <-ctx.Done():
		var cancel context.CancelFunc
		t.mu.Lock()
		flight.waiters--
		if flight.waiters == 0 {
			if t.flights[key] == flight {
				delete(t.flights, key)
			}
			cancel = flight.cancel
		}
		t.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		return nil, ctx.Err()
	}
}

func (t *trackedSingleflight) forget(key string) {
	t.mu.Lock()
	delete(t.flights, key)
	t.mu.Unlock()
}

func (t *trackedSingleflight) forgetAll() {
	t.mu.Lock()
	clear(t.flights)
	t.mu.Unlock()
}

type ipRecord struct {
	ip  string
	ttl uint32
}

var errNegativeCacheHit = errors.New("dns negative cache hit")

type negativeDNSError struct {
	ttl   time.Duration
	rcode int
	err   error
}

func (e *negativeDNSError) Error() string { return e.err.Error() }
func (e *negativeDNSError) Unwrap() error { return e.err }

func isAuthoritativeNegativeDNSError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errNegativeCacheHit) {
		return true
	}
	var negErr *negativeDNSError
	return errors.As(err, &negErr)
}

func selectDualStackError(aaaaErr, aErr error) error {
	if !isAuthoritativeNegativeDNSError(aErr) {
		return aErr
	}
	if !isAuthoritativeNegativeDNSError(aaaaErr) {
		return aaaaErr
	}
	return aErr
}

func isCacheableSystemDNSError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) {
		return false
	}
	if dnsErr.IsTimeout || dnsErr.IsTemporary {
		return false
	}
	return dnsErr.IsNotFound
}

type Resolver struct {
	Config  *config.Config
	rules   atomic.Pointer[rules.Rules]
	backend dnsBackend

	cacheShards [dnsCacheShardCount]dnsCacheShard
	cacheEpoch  atomic.Uint64

	lookupSF trackedSingleflight
	systemSF trackedSingleflight

	staticECSOnce sync.Once
	staticECSNet  *net.IPNet

	autoECSNet4      *net.IPNet
	autoECSNet6      *net.IPNet
	autoECSNetMu     sync.RWMutex
	disableAutoECS   bool
	autoECSWg        sync.WaitGroup
	autoECSTransport http.RoundTripper

	ctx    context.Context
	cancel context.CancelFunc

	flightEpochMu     sync.Mutex
	flightEpochCtx    context.Context
	flightEpochCancel context.CancelFunc

	negativeCacheTTL time.Duration // Optional override for testing; defaults to 60s
	systemLookup     func(ctx context.Context, host string) ([]string, error)

	dialer *net.Dialer // Optional custom dialer for upstream connections
}

// ResolverOption is a functional option for configuring a Resolver.
type ResolverOption func(*Resolver)

// WithDialer sets a custom net.Dialer for DNS upstream connections.
// This is useful for mobile platforms that need to protect socket file descriptors.
func WithDialer(d *net.Dialer) ResolverOption {
	return func(r *Resolver) {
		r.dialer = d
	}
}

// WithDisableAutoECS disables background Auto-ECS public IP detection even when
// cfg.ECS is set to "auto". This is intended for short-lived diagnostic resolvers.
func WithDisableAutoECS() ResolverOption {
	return func(r *Resolver) {
		r.disableAutoECS = true
	}
}

// withAutoECSTransport overrides the HTTP RoundTripper used by detectPublicIP in tests.
func withAutoECSTransport(rt http.RoundTripper) ResolverOption {
	return func(r *Resolver) {
		r.autoECSTransport = rt
	}
}

// NewResolver creates a new Resolver instance based on the provided configuration.
func NewResolver(cfg *config.Config, ruleSet *rules.Rules, opts ...ResolverOption) *Resolver {
	ctx, cancel := context.WithCancel(context.Background())
	r := &Resolver{
		Config: cfg,
		ctx:    ctx,
		cancel: cancel,
	}
	r.rules.Store(ruleSet)

	for _, opt := range opts {
		opt(r)
	}

	r.initStaticECS()
	r.backend = newBackend(cfg, r.dialer)

	if cfg != nil && cfg.ECS == "auto" && !r.disableAutoECS {
		r.autoECSWg.Add(1)
		go r.initAutoECS()
	}

	return r
}

// Rules returns the currently active ruleset used for host IP overrides.
func (r *Resolver) Rules() *rules.Rules {
	if r == nil {
		return nil
	}
	return r.rules.Load()
}

// SwapRules atomically replaces the active ruleset and flushes all cached DNS
// entries so updated host overrides take effect immediately.
func (r *Resolver) SwapRules(newRules *rules.Rules) {
	if r == nil {
		return
	}
	r.rules.Store(newRules)
	r.FlushCache()
}

func (r *Resolver) initAutoECS() {
	defer r.autoECSWg.Done()
	if r.ctx != nil && r.ctx.Err() != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(1)

	// IPv4 Services
	go r.detectPublicIP(4, []string{
		"https://v4.ident.me",
		"https://api4.ipify.org",
		"https://ifconfig.me/ip",
	}, &wg)

	// IPv6 Services
	if r.Config != nil && r.Config.IPv6 {
		wg.Add(1)
		go r.detectPublicIP(6, []string{
			"https://v6.ident.me",
			"https://api6.ipify.org",
			"https://ifconfig.co/ip",
		}, &wg)
	}

	wg.Wait()
}

const (
	autoECSProbeTimeout = 5 * time.Second
	autoECSMaxBodyBytes = 256
)

func (r *Resolver) detectPublicIP(family int, services []string, wg *sync.WaitGroup) {
	defer wg.Done()
	parentCtx := r.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if parentCtx.Err() != nil {
		return
	}

	probeCtx, cancel := context.WithTimeout(parentCtx, autoECSProbeTimeout)
	defer cancel()

	transport := r.autoECSTransport
	if transport == nil {
		dialer := r.dialer
		if dialer == nil {
			dialer = keepalive.NewNoKeepAliveDialer(autoECSProbeTimeout)
		}
		tr := &http.Transport{
			Proxy:               nil,
			DialContext:         dialer.DialContext,
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: autoECSProbeTimeout,
		}
		defer tr.CloseIdleConnections()
		transport = tr
	}

	client := &http.Client{
		Transport: transport,
	}

	resultCh := make(chan net.IP, 1)
	var probeWg sync.WaitGroup
	for _, svc := range services {
		probeWg.Add(1)
		go func(url string) {
			defer probeWg.Done()
			if ip := fetchPublicIP(probeCtx, client, url, family); ip != nil {
				select {
				case resultCh <- ip:
					cancel()
				default:
				}
			}
		}(svc)
	}
	probeWg.Wait()

	if parentCtx.Err() != nil {
		return
	}

	var detectedIP net.IP
	select {
	case detectedIP = <-resultCh:
	default:
	}

	if detectedIP == nil {
		logger.DNS().Warn("dns auto ECS public IP detection failed", "family", family)
		return
	}

	r.autoECSNetMu.Lock()
	if family == 4 {
		r.autoECSNet4 = &net.IPNet{IP: detectedIP.Mask(net.CIDRMask(24, 32)), Mask: net.CIDRMask(24, 32)}
	} else {
		r.autoECSNet6 = &net.IPNet{IP: detectedIP.Mask(net.CIDRMask(48, 128)), Mask: net.CIDRMask(48, 128)}
	}
	r.autoECSNetMu.Unlock()

	r.flushDNSCache()
	logger.DNS().Info("dns auto ECS initialized", "family", family)
}

func fetchPublicIP(ctx context.Context, client *http.Client, url string, family int) net.IP {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, autoECSMaxBodyBytes))
	if err != nil {
		return nil
	}

	ip := net.ParseIP(strings.TrimSpace(string(data)))
	if ip == nil {
		return nil
	}
	if (family == 4 && ip.To4() != nil) || (family == 6 && ip.To4() == nil) {
		return ip
	}
	return nil
}

// Resolve resolves a hostname to an IP address, utilizing rules, cache, and upstreams.
func (r *Resolver) Resolve(ctx context.Context, host string, clientIP net.IP) (string, error) {
	target := host
	if activeRules := r.Rules(); activeRules != nil {
		if v, ok := activeRules.GetHost(host); ok && v != "" {
			target = v
		}
	}

	// Hosts rules may store IPv6 as "[2001:db8::1]" (bracket form, common in
	// host:port lists). net.ParseIP rejects brackets, so strip them first.
	if ip := parseHostIP(target); ip != nil {
		return ip.String(), nil
	}

	if r.backend == nil {
		return r.resolveSystem(ctx, host, target)
	}

	ip, err := r.resolveUpstream(ctx, target, clientIP)
	if err == nil {
		return ip, nil
	}
	if isAuthoritativeNegativeDNSError(err) {
		logger.DNS().Debug("dns upstream returned authoritative negative answer, skipping system fallback", "target", target, "error", err)
		return "", err
	}
	if errors.Is(err, context.Canceled) {
		return "", err
	}

	logger.DNS().Debug("dns upstreams failed, falling back to system DNS", "target", target, "error", err)
	return r.resolveSystem(ctx, host, target)
}

// parseHostIP parses an IP literal, accepting optional surrounding brackets
// used for IPv6 in Hosts rules (e.g. "[2001:db8::1]"). Returns nil if s is not
// an IP address.
func parseHostIP(s string) net.IP {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		s = s[1 : len(s)-1]
	}
	return net.ParseIP(s)
}

func (r *Resolver) resolveSystem(ctx context.Context, host, target string) (string, error) {
	// Check cache for system results as well (use type 0 for system)
	if ip, neg, ok := r.getCacheEntry(target, 0); ok {
		if neg {
			return "", fmt.Errorf("dns: could not resolve %s: %w", host, errNegativeCacheHit)
		}
		return ip, nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	val, err := r.systemSF.do(
		ctx,
		target,
		func() (context.Context, context.CancelFunc) {
			return r.newFlightContext(ctx)
		},
		func(flightCtx context.Context) (any, error) {
			epoch := r.cacheEpoch.Load()
			if ip, neg, ok := r.getCacheEntry(target, 0); ok {
				if neg {
					return nil, fmt.Errorf("dns: could not resolve %s: %w", host, errNegativeCacheHit)
				}
				return ip, nil
			}

			lookup := r.systemLookup
			if lookup == nil {
				lookup = net.DefaultResolver.LookupHost
			}
			ips, err := lookup(flightCtx, target)
			if err != nil {
				if isCacheableSystemDNSError(err) && r.cacheEpoch.Load() == epoch {
					r.setNegativeCacheWithRcode(target, 0, r.negCacheTTL(), dns.RcodeNameError)
				}
				return nil, fmt.Errorf("dns: could not resolve %s: %w", host, err)
			}

			ipv6 := r.Config != nil && r.Config.IPv6
			selectedIP, err := selectSystemIP(ips, ipv6)
			if err != nil {
				if r.cacheEpoch.Load() == epoch {
					r.setNegativeCacheWithRcode(target, 0, r.negCacheTTL(), dns.RcodeSuccess)
				}
				return nil, fmt.Errorf("dns: could not resolve %s: %w", host, err)
			}
			logger.DNS().Debug("dns system resolved", "host", host, "ip", selectedIP)
			// System resolver doesn't expose TTL, use a conservative default (5m)
			if r.cacheEpoch.Load() == epoch {
				r.setCache(target, selectedIP, 0, 300)
			}
			return selectedIP, nil
		},
	)
	if err != nil {
		return "", err
	}
	return val.(string), nil
}

func selectSystemIP(ips []string, ipv6 bool) (string, error) {
	if len(ips) == 0 {
		return "", fmt.Errorf("no addresses returned")
	}
	if ipv6 {
		for _, ip := range ips {
			if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
				return ip, nil
			}
		}
		return ips[0], nil
	}
	for _, ip := range ips {
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
			return ip, nil
		}
	}
	return "", fmt.Errorf("no IPv4 address available")
}

// resolveUpstream resolves via the configured DNS upstreams, honoring the IP
// preference mode. Results flow through the shared DNS cache (lookupType).
func (r *Resolver) resolveUpstream(ctx context.Context, target string, clientIP net.IP) (string, error) {
	// IPv6 disabled -> IPv4 only
	if !r.Config.IPv6 {
		ip, _, err := r.lookupType(ctx, target, dns.TypeA, clientIP)
		return ip, err
	}

	switch r.Config.Preference.Mode {
	case config.IPPreferenceIPv4:
		ip, _, err := r.lookupType(ctx, target, dns.TypeA, clientIP)
		return ip, err
	default: // standard, ipv6, or unknown
		ip, _, err := r.resolveStandard(ctx, target, clientIP)
		return ip, err
	}
}

const resolutionDelay = 50 * time.Millisecond

type typeLookupResult struct {
	ip  string
	ttl uint32
	err error
}

// resolveStandard performs the standard resolution: if IPv6 is enabled, it
// checks the AAAA cache first and, on a cache miss, queries AAAA and A in
// parallel using an RFC 8305 Section 3 50ms resolution delay to prefer IPv6
// without stalling IPv4 fallback.
func (r *Resolver) resolveStandard(ctx context.Context, target string, clientIP net.IP) (string, uint32, error) {
	if r.Config == nil || !r.Config.IPv6 {
		return r.lookupType(ctx, target, dns.TypeA, clientIP)
	}

	if ip, neg, ok := r.getCacheEntry(target, dns.TypeAAAA); ok {
		if !neg {
			return ip, 0, nil
		}
		return r.lookupType(ctx, target, dns.TypeA, clientIP)
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}

	aaaaCtx, cancelAAAA := context.WithCancel(ctx)
	defer cancelAAAA()
	aCtx, cancelA := context.WithCancel(ctx)
	defer cancelA()

	aaaaCh := make(chan typeLookupResult, 1)
	aCh := make(chan typeLookupResult, 1)

	go func() {
		ip, ttl, err := r.lookupType(aaaaCtx, target, dns.TypeAAAA, clientIP)
		aaaaCh <- typeLookupResult{ip: ip, ttl: ttl, err: err}
	}()
	go func() {
		ip, ttl, err := r.lookupType(aCtx, target, dns.TypeA, clientIP)
		aCh <- typeLookupResult{ip: ip, ttl: ttl, err: err}
	}()

	select {
	case <-ctx.Done():
		return "", 0, ctx.Err()

	case aaaaRes := <-aaaaCh:
		if aaaaRes.err == nil {
			return aaaaRes.ip, aaaaRes.ttl, nil
		}
		select {
		case <-ctx.Done():
			return "", 0, ctx.Err()
		case aRes := <-aCh:
			if aRes.err == nil {
				return aRes.ip, aRes.ttl, nil
			}
			return "", 0, selectDualStackError(aaaaRes.err, aRes.err)
		}

	case aRes := <-aCh:
		if aRes.err != nil {
			select {
			case <-ctx.Done():
				return "", 0, ctx.Err()
			case aaaaRes := <-aaaaCh:
				if aaaaRes.err == nil {
					return aaaaRes.ip, aaaaRes.ttl, nil
				}
				return "", 0, selectDualStackError(aaaaRes.err, aRes.err)
			}
		}

		timer := time.NewTimer(resolutionDelay)
		defer func() {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}()

		select {
		case <-ctx.Done():
			return "", 0, ctx.Err()
		case aaaaRes := <-aaaaCh:
			if aaaaRes.err == nil {
				return aaaaRes.ip, aaaaRes.ttl, nil
			}
			return aRes.ip, aRes.ttl, nil
		case <-timer.C:
			return aRes.ip, aRes.ttl, nil
		}
	}
}

func (r *Resolver) baseContext() context.Context {
	if r.ctx != nil {
		return r.ctx
	}
	return context.Background()
}

func (r *Resolver) flightEpochContext() context.Context {
	base := r.baseContext()
	r.flightEpochMu.Lock()
	defer r.flightEpochMu.Unlock()
	if r.flightEpochCtx == nil {
		r.flightEpochCtx, r.flightEpochCancel = context.WithCancel(base)
	}
	return r.flightEpochCtx
}

func (r *Resolver) resetFlightEpoch() {
	base := r.baseContext()
	r.flightEpochMu.Lock()
	prevCancel := r.flightEpochCancel
	r.flightEpochCtx, r.flightEpochCancel = context.WithCancel(base)
	r.flightEpochMu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}
}

// newFlightContext builds a timeout-bounded context for a shared singleflight
// lookup that ignores individual caller cancellation (so peer callers still
// succeed) while remaining bound to the resolver's resettable flight epoch
// (and therefore to Close, FlushCache, and CloseIdleConnections).
func (r *Resolver) newFlightContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	epochCtx := r.flightEpochContext()
	flightCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.queryTimeout())
	stop := context.AfterFunc(epochCtx, cancel)
	return flightCtx, func() {
		stop()
		cancel()
	}
}

func (r *Resolver) queryTimeout() time.Duration {
	if r.Config != nil && r.Config.Timeout.DNS > 0 {
		return time.Duration(r.Config.Timeout.DNS) * time.Second
	}
	return 5 * time.Second
}

func (r *Resolver) negCacheTTL() time.Duration {
	if r.negativeCacheTTL > 0 {
		return r.negativeCacheTTL
	}
	return 60 * time.Second
}

func (r *Resolver) negativeTTLFromMsg(reply *dns.Msg) time.Duration {
	if r.negativeCacheTTL > 0 {
		return r.negativeCacheTTL
	}
	const maxNegTTL = 60 * time.Second
	const minNegTTL = 5 * time.Second
	if reply != nil {
		for _, ns := range reply.Ns {
			if soa, ok := ns.(*dns.SOA); ok {
				ttl := time.Duration(soa.Minttl) * time.Second
				if ttl <= 0 {
					return minNegTTL
				}
				if ttl > maxNegTTL {
					return maxNegTTL
				}
				return ttl
			}
		}
	}
	return maxNegTTL
}

// queryDNS performs a DNS query and returns all matching records along with the upstream address.
func (r *Resolver) queryDNS(ctx context.Context, target string, qType uint16, clientIP net.IP) ([]ipRecord, string, error) {
	m := r.buildMessage(target, qType, clientIP)
	var (
		reply *dns.Msg
		addr  string
		err   error
	)
	if cb, ok := r.backend.(dnsContextBackend); ok {
		reply, addr, err = cb.ExchangeContext(ctx, m)
	} else {
		reply, addr, err = r.backend.Exchange(m)
	}
	if err != nil {
		return nil, "", err
	}
	if reply.Rcode != dns.RcodeSuccess {
		err := fmt.Errorf("dns rcode %s from %s", dns.RcodeToString[reply.Rcode], addr)
		if reply.Rcode == dns.RcodeNameError {
			return nil, "", &negativeDNSError{ttl: r.negativeTTLFromMsg(reply), rcode: dns.RcodeNameError, err: err}
		}
		return nil, "", err
	}
	var records []ipRecord
	for _, ans := range reply.Answer {
		switch qType {
		case dns.TypeAAAA:
			if aaaa, ok := ans.(*dns.AAAA); ok {
				records = append(records, ipRecord{ip: aaaa.AAAA.String(), ttl: aaaa.Hdr.Ttl})
			}
		case dns.TypeA:
			if a, ok := ans.(*dns.A); ok {
				records = append(records, ipRecord{ip: a.A.String(), ttl: a.Hdr.Ttl})
			}
		}
	}
	if len(records) == 0 {
		return nil, "", &negativeDNSError{
			ttl:   r.negativeTTLFromMsg(reply),
			rcode: dns.RcodeSuccess,
			err:   fmt.Errorf("no records of type %d found", qType),
		}
	}
	return records, addr, nil
}

type lookupResult struct {
	ip       string
	ttl      uint32
	negative bool
	rcode    int
	negErr   error
}

func sfLookupKey(host string, qType uint16) string {
	return host + ":" + strconv.FormatUint(uint64(qType), 10)
}

func sfMsgLookupKey(host string, qType uint16) string {
	return "msg:" + sfLookupKey(host, qType)
}

type msgFlightResult struct {
	msg      *dns.Msg
	cachedAt time.Time
}

func (r *Resolver) exchangeBackend(ctx context.Context, m *dns.Msg) (*dns.Msg, string, error) {
	if cb, ok := r.backend.(dnsContextBackend); ok {
		return cb.ExchangeContext(ctx, m)
	}
	return r.backend.Exchange(m)
}

// ExchangeCached forwards a DNS query through the configured upstream backend,
// caching single-question ClassINET responses (with bounded sampled LRU
// eviction and singleflight coalescing) and returning a cloned message with
// restored request ID/question and decremented remaining TTLs on non-OPT records.
func (r *Resolver) ExchangeCached(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	if r == nil || r.backend == nil {
		return nil, fmt.Errorf("dns backend not configured")
	}
	if req == nil {
		return nil, fmt.Errorf("dns request is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if len(req.Question) != 1 || req.Question[0].Qclass != dns.ClassINET {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		reply, _, err := r.exchangeBackend(ctx, req)
		return reply, err
	}

	q := req.Question[0]
	target := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	qType := q.Qtype

	if cached, ok := r.getMsgCache(target, qType, req); ok {
		return cached, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sfKey := sfMsgLookupKey(target, qType)
	val, err := r.lookupSF.do(
		ctx,
		sfKey,
		func() (context.Context, context.CancelFunc) {
			return r.newFlightContext(ctx)
		},
		func(flightCtx context.Context) (any, error) {
			epoch := r.cacheEpoch.Load()
			if entry, ok := r.getMsgCacheEntry(target, qType); ok {
				return msgFlightResult{msg: entry.msg, cachedAt: entry.cachedAt}, nil
			}

			reply, _, err := r.exchangeBackend(flightCtx, req.Copy())
			if err != nil {
				return nil, err
			}
			if reply == nil {
				return nil, fmt.Errorf("empty dns reply")
			}

			now := time.Now()
			if ttl, cacheable := r.cacheableMsgTTL(reply); cacheable && r.cacheEpoch.Load() == epoch {
				r.putMsgCacheEntry(dnsCacheKey{host: target, qType: qType}, reply, now, ttl)
			}
			return msgFlightResult{msg: reply, cachedAt: now}, nil
		},
	)
	if err != nil {
		return nil, err
	}
	flight := val.(msgFlightResult)
	return cloneCachedMsg(flight.msg, req, flight.cachedAt, time.Now()), nil
}

func (r *Resolver) cacheableMsgTTL(reply *dns.Msg) (time.Duration, bool) {
	if reply == nil || reply.Truncated {
		return 0, false
	}
	switch reply.Rcode {
	case dns.RcodeSuccess:
		if len(reply.Answer) == 0 {
			return r.negativeTTLFromMsg(reply), true
		}
		var minTTL uint32
		hasTTL := false
		for _, rr := range reply.Answer {
			if rr == nil {
				continue
			}
			hdr := rr.Header()
			if hdr == nil || hdr.Rrtype == dns.TypeOPT {
				continue
			}
			if !hasTTL || hdr.Ttl < minTTL {
				minTTL = hdr.Ttl
				hasTTL = true
			}
		}
		if !hasTTL {
			return r.negativeTTLFromMsg(reply), true
		}
		return time.Duration(normalizeCacheTTL(minTTL)) * time.Second, true
	case dns.RcodeNameError:
		return r.negativeTTLFromMsg(reply), true
	default:
		return 0, false
	}
}

func cloneCachedMsg(orig, req *dns.Msg, cachedAt, now time.Time) *dns.Msg {
	clone := orig.Copy()
	if req != nil {
		clone.Id = req.Id
		if len(req.Question) > 0 {
			clone.Question = make([]dns.Question, len(req.Question))
			copy(clone.Question, req.Question)
		}
	}
	if !cachedAt.IsZero() && now.After(cachedAt) {
		if elapsedSec := uint32(now.Sub(cachedAt) / time.Second); elapsedSec > 0 {
			decrementRRSectionTTLs(clone.Answer, elapsedSec)
			decrementRRSectionTTLs(clone.Ns, elapsedSec)
			decrementRRSectionTTLs(clone.Extra, elapsedSec)
		}
	}
	return clone
}

func decrementRRSectionTTLs(rrs []dns.RR, elapsedSec uint32) {
	for _, rr := range rrs {
		if rr == nil {
			continue
		}
		hdr := rr.Header()
		if hdr == nil || hdr.Rrtype == dns.TypeOPT {
			continue
		}
		if hdr.Ttl > elapsedSec {
			hdr.Ttl -= elapsedSec
		} else if hdr.Ttl > 0 {
			hdr.Ttl = 1
		}
	}
}

// LookupRecord resolves a single A or AAAA record through the shared DNS cache
// and singleflight group, returning the resolved IP, remaining record TTL, and
// DNS response code (RcodeSuccess for positive or NODATA, RcodeNameError for
// NXDOMAIN). Transport and server errors return RcodeServerFailure with a
// non-nil error.
func (r *Resolver) LookupRecord(ctx context.Context, host string, qType uint16) (string, uint32, int, error) {
	if qType != dns.TypeA && qType != dns.TypeAAAA {
		return "", 0, dns.RcodeNotImplemented, fmt.Errorf("unsupported record type %d", qType)
	}
	target := strings.ToLower(strings.TrimSuffix(host, "."))
	lr, err := r.lookupTypeEntry(ctx, target, qType, nil)
	if err != nil {
		return "", 0, dns.RcodeServerFailure, err
	}
	if lr.negative {
		return "", 0, lr.rcode, nil
	}
	return lr.ip, lr.ttl, dns.RcodeSuccess, nil
}

// lookupType returns the first A or AAAA record for the target. It consults
// the shared DNS cache first and stores upstream answers under the record's
// TTL, so repeated lookups do not re-query upstreams.
func (r *Resolver) lookupType(ctx context.Context, target string, qType uint16, clientIP net.IP) (string, uint32, error) {
	lr, err := r.lookupTypeEntry(ctx, target, qType, clientIP)
	if err != nil {
		return "", 0, err
	}
	if lr.negative {
		if lr.negErr != nil {
			return "", 0, lr.negErr
		}
		return "", 0, errNegativeCacheHit
	}
	return lr.ip, lr.ttl, nil
}

func (r *Resolver) lookupTypeEntry(ctx context.Context, target string, qType uint16, clientIP net.IP) (lookupResult, error) {
	if ip, ttl, neg, rcode, ok := r.getCacheEntryWithTTL(target, qType); ok {
		return lookupResult{ip: ip, ttl: ttl, negative: neg, rcode: rcode}, nil
	}
	if err := ctx.Err(); err != nil {
		return lookupResult{}, err
	}
	if r.backend == nil {
		return lookupResult{}, fmt.Errorf("dns backend not configured")
	}

	sfKey := sfLookupKey(target, qType)
	val, err := r.lookupSF.do(
		ctx,
		sfKey,
		func() (context.Context, context.CancelFunc) {
			return r.newFlightContext(ctx)
		},
		func(flightCtx context.Context) (any, error) {
			epoch := r.cacheEpoch.Load()
			if ip, ttl, neg, rcode, ok := r.getCacheEntryWithTTL(target, qType); ok {
				return lookupResult{ip: ip, ttl: ttl, negative: neg, rcode: rcode}, nil
			}

			records, addr, err := r.queryDNS(flightCtx, target, qType, clientIP)
			if err != nil {
				var negErr *negativeDNSError
				if errors.As(err, &negErr) {
					if r.cacheEpoch.Load() == epoch {
						r.setNegativeCacheWithRcode(target, qType, negErr.ttl, negErr.rcode)
					}
					return lookupResult{negative: true, rcode: negErr.rcode, negErr: negErr}, nil
				}
				return nil, err
			}
			first := records[0]
			ttl := normalizeCacheTTL(first.ttl)
			logger.DNS().Debug("dns query resolved", "target", target, "ip", first.ip, "type", dns.TypeToString[qType], "ttl", ttl, "upstream", addr)
			if r.cacheEpoch.Load() == epoch {
				r.setCache(target, first.ip, qType, ttl)
			}
			return lookupResult{ip: first.ip, ttl: ttl, rcode: dns.RcodeSuccess}, nil
		},
	)
	if err != nil {
		return lookupResult{}, err
	}
	return val.(lookupResult), nil
}

func (r *Resolver) buildMessage(target string, qType uint16, clientIP net.IP) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(target), qType)
	m.Id = dns.Id()
	m.RecursionDesired = true

	if r.Config != nil && r.Config.ECS != "" {
		if ecs := r.getECS(qType, clientIP); ecs != nil {
			o := m.IsEdns0()
			if o == nil {
				m.SetEdns0(1232, false)
				o = m.IsEdns0()
			}
			o.Option = append(o.Option, ecs)
		}
	}
	return m
}

func (r *Resolver) initStaticECS() {
	r.staticECSOnce.Do(func() {
		if r.Config == nil || r.Config.ECS == "" || r.Config.ECS == "auto" {
			return
		}
		_, parsed, err := net.ParseCIDR(r.Config.ECS)
		if err == nil {
			r.staticECSNet = parsed
		}
	})
}

func (r *Resolver) getECS(qType uint16, clientIP net.IP) *dns.EDNS0_SUBNET {
	var ipNet *net.IPNet

	if r.Config.ECS == "auto" {
		r.autoECSNetMu.RLock()
		if qType == dns.TypeAAAA {
			ipNet = r.autoECSNet6
			if ipNet == nil {
				ipNet = r.autoECSNet4
			}
		} else {
			ipNet = r.autoECSNet4
			if ipNet == nil {
				ipNet = r.autoECSNet6
			}
		}
		r.autoECSNetMu.RUnlock()

		if ipNet == nil && clientIP != nil {
			if !clientIP.IsLoopback() && !clientIP.IsPrivate() && !clientIP.IsLinkLocalUnicast() {
				if ip4 := clientIP.To4(); ip4 != nil {
					ipNet = &net.IPNet{IP: ip4.Mask(net.CIDRMask(24, 32)), Mask: net.CIDRMask(24, 32)}
				} else {
					ipNet = &net.IPNet{IP: clientIP.Mask(net.CIDRMask(48, 128)), Mask: net.CIDRMask(48, 128)}
				}
			}
		}
	} else {
		r.initStaticECS()
		ipNet = r.staticECSNet
	}

	if ipNet == nil {
		return nil
	}

	ones, _ := ipNet.Mask.Size()
	e := &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		SourceNetmask: uint8(ones),
		SourceScope:   0,
	}
	if ip4 := ipNet.IP.To4(); ip4 != nil {
		e.Family = 1
		e.Address = ip4
	} else {
		e.Family = 2
		e.Address = ipNet.IP
	}

	return e
}

func (r *Resolver) getCache(host string, qType uint16) (string, bool) {
	ip, neg, ok := r.getCacheEntry(host, qType)
	if !ok || neg {
		return "", false
	}
	return ip, true
}

func (r *Resolver) getCacheEntry(host string, qType uint16) (string, bool, bool) {
	ip, _, neg, _, ok := r.getCacheEntryWithTTL(host, qType)
	return ip, neg, ok
}

func hashDNSCacheHost(host string) uint32 {
	const (
		offset32 = 2166136261
		prime32  = 16777619
	)
	h := uint32(offset32)
	for i := 0; i < len(host); i++ {
		h ^= uint32(host[i])
		h *= prime32
	}
	return h
}

func touchLastAccessed(lastAccessed *atomic.Int64, nowNano int64) {
	if nowNano-lastAccessed.Load() >= dnsCacheTouchInterval {
		lastAccessed.Store(nowNano)
	}
}

func (r *Resolver) cacheShard(host string) *dnsCacheShard {
	if r.cacheLimit() < dnsCacheShardCount {
		return &r.cacheShards[0]
	}
	return &r.cacheShards[hashDNSCacheHost(host)&(dnsCacheShardCount-1)]
}

func (r *Resolver) cacheShardWithLimit(host string) (*dnsCacheShard, int) {
	limit := r.cacheLimit()
	if limit < dnsCacheShardCount {
		return &r.cacheShards[0], limit
	}
	idx := int(hashDNSCacheHost(host) & (dnsCacheShardCount - 1))
	shardLimit := limit / dnsCacheShardCount
	if idx < limit%dnsCacheShardCount {
		shardLimit++
	}
	return &r.cacheShards[idx], shardLimit
}

func (r *Resolver) getCacheEntryWithTTL(host string, qType uint16) (string, uint32, bool, int, bool) {
	key := dnsCacheKey{host: host, qType: qType}
	now := time.Now()
	shard := r.cacheShard(host)

	shard.mu.RLock()
	entry := shard.cache[key]
	if entry != nil && now.Before(entry.expiresAt) {
		touchLastAccessed(&entry.lastAccessed, now.UnixNano())
		ip := entry.ip
		neg := entry.negative
		rcode := entry.rcode
		rem := entry.expiresAt.Sub(now)
		shard.mu.RUnlock()
		ttl := uint32(rem / time.Second)
		if ttl == 0 {
			ttl = 1
		}
		return ip, ttl, neg, rcode, true
	}
	shard.mu.RUnlock()
	return "", 0, false, 0, false
}

func normalizeCacheTTL(ttl uint32) uint32 {
	if ttl == 0 {
		return 60 // Minimum 1m
	}
	if ttl > 86400 {
		return 86400 // Maximum 24h
	}
	return ttl
}

func (r *Resolver) setCache(host, ip string, qType uint16, ttl uint32) {
	ttl = normalizeCacheTTL(ttl)
	r.putCacheEntry(dnsCacheKey{host: host, qType: qType}, ip, false, dns.RcodeSuccess, time.Duration(ttl)*time.Second)
}

func (r *Resolver) setNegativeCacheWithRcode(host string, qType uint16, ttl time.Duration, rcode int) {
	if ttl <= 0 {
		ttl = r.negCacheTTL()
	}
	r.putCacheEntry(dnsCacheKey{host: host, qType: qType}, "", true, rcode, ttl)
}

func (r *Resolver) cacheLimit() int {
	if r.Config != nil && r.Config.Limit.DNSCacheSize > 0 {
		return r.Config.Limit.DNSCacheSize
	}
	return 10000
}

func (r *Resolver) getMsgCacheEntry(host string, qType uint16) (*msgCacheEntry, bool) {
	key := dnsCacheKey{host: host, qType: qType}
	now := time.Now()
	shard := r.cacheShard(host)

	shard.mu.RLock()
	entry := shard.msgCache[key]
	if entry != nil && now.Before(entry.expiresAt) {
		touchLastAccessed(&entry.lastAccessed, now.UnixNano())
		shard.mu.RUnlock()
		return entry, true
	}
	shard.mu.RUnlock()
	return nil, false
}

func (r *Resolver) getMsgCache(host string, qType uint16, req *dns.Msg) (*dns.Msg, bool) {
	key := dnsCacheKey{host: host, qType: qType}
	now := time.Now()
	shard := r.cacheShard(host)

	shard.mu.RLock()
	entry := shard.msgCache[key]
	if entry != nil && now.Before(entry.expiresAt) {
		touchLastAccessed(&entry.lastAccessed, now.UnixNano())
		msg := entry.msg
		cachedAt := entry.cachedAt
		shard.mu.RUnlock()
		return cloneCachedMsg(msg, req, cachedAt, now), true
	}
	shard.mu.RUnlock()
	return nil, false
}

func (r *Resolver) putMsgCacheEntry(key dnsCacheKey, msg *dns.Msg, now time.Time, ttl time.Duration) {
	entry := &msgCacheEntry{
		msg:       msg.Copy(),
		cachedAt:  now,
		expiresAt: now.Add(ttl),
	}
	entry.lastAccessed.Store(now.UnixNano())

	shard, limit := r.cacheShardWithLimit(key.host)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	if shard.msgCache == nil {
		shard.msgCache = make(map[dnsCacheKey]*msgCacheEntry)
	}

	if _, exists := shard.msgCache[key]; !exists && len(shard.msgCache) >= limit {
		evictSampledLocked(shard.msgCache, now, limit)
	}

	shard.msgCache[key] = entry
}

func (r *Resolver) putCacheEntry(key dnsCacheKey, ip string, negative bool, rcode int, ttl time.Duration) {
	now := time.Now()
	entry := &cacheEntry{
		ip:        ip,
		negative:  negative,
		rcode:     rcode,
		expiresAt: now.Add(ttl),
	}
	entry.lastAccessed.Store(now.UnixNano())

	shard, limit := r.cacheShardWithLimit(key.host)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	if shard.cache == nil {
		shard.cache = make(map[dnsCacheKey]*cacheEntry)
	}

	if _, exists := shard.cache[key]; !exists && len(shard.cache) >= limit {
		evictSampledLocked(shard.cache, now, limit)
	}

	shard.cache[key] = entry
}

// evictSampledLocked performs bounded O(1) sampled LRU eviction under shard.mu.Lock.
func evictSampledLocked[V sampledCacheEntry](m map[dnsCacheKey]V, now time.Time, limit int) {
	const sampleLimit = 32
	const maxIter = 64

	var oldestKey dnsCacheKey
	var oldestTime int64
	hasOldest := false
	sampled := 0
	iters := 0

	for k, v := range m {
		iters++
		if !now.Before(v.expiresAtTime()) {
			delete(m, k)
			if len(m) < limit {
				return
			}
			if iters >= maxIter {
				break
			}
			continue
		}
		t := v.lastAccessedNano()
		if !hasOldest || t < oldestTime {
			oldestKey = k
			oldestTime = t
			hasOldest = true
		}
		sampled++
		if sampled >= sampleLimit || iters >= maxIter {
			break
		}
	}
	if hasOldest {
		delete(m, oldestKey)
	}
}

func (r *Resolver) Invalidate(host string) {
	shard := r.cacheShard(host)
	shard.mu.Lock()
	delete(shard.cache, dnsCacheKey{host: host, qType: dns.TypeA})
	delete(shard.cache, dnsCacheKey{host: host, qType: dns.TypeAAAA})
	delete(shard.cache, dnsCacheKey{host: host, qType: 0}) // System DNS cache
	shard.mu.Unlock()

	r.lookupSF.forget(sfLookupKey(host, dns.TypeA))
	r.lookupSF.forget(sfLookupKey(host, dns.TypeAAAA))
	r.systemSF.forget(host)

	logger.DNS().Debug("dns cache invalidated", "host", host)
}

func (r *Resolver) flushDNSCache() {
	r.cacheEpoch.Add(1)

	for i := range r.cacheShards {
		shard := &r.cacheShards[i]
		shard.mu.Lock()
		clear(shard.cache)
		clear(shard.msgCache)
		shard.mu.Unlock()
	}

	r.lookupSF.forgetAll()
	r.systemSF.forgetAll()

	if f, ok := r.backend.(cacheFlusher); ok {
		f.FlushCache()
	}
}

// FlushCache clears all cached positive, negative, system, and auto-ECS entries,
// forgets active singleflight keys, and cancels in-flight upstream queries.
func (r *Resolver) FlushCache() {
	if r == nil {
		return
	}
	r.autoECSNetMu.Lock()
	r.autoECSNet4 = nil
	r.autoECSNet6 = nil
	r.autoECSNetMu.Unlock()

	r.flushDNSCache()
	r.resetFlightEpoch()

	logger.DNS().Debug("dns cache flushed")
}

// CloseIdleConnections cancels active singleflight queries and drains idle
// pooled connections across all DNS upstreams while keeping cached entries and
// the resolver usable for subsequent lookups.
func (r *Resolver) CloseIdleConnections() {
	if r == nil {
		return
	}
	r.lookupSF.forgetAll()
	r.systemSF.forgetAll()
	r.resetFlightEpoch()
	if c, ok := r.backend.(idleConnCloser); ok {
		c.CloseIdleConnections()
	}
}

// Close gracefully shuts down the resolver, cancels background Auto-ECS tasks,
// cancels active singleflight queries, and closes its underlying backend if applicable.
func (r *Resolver) Close() error {
	if r == nil {
		return nil
	}
	if r.cancel != nil {
		r.cancel()
	}
	r.flightEpochMu.Lock()
	flightCancel := r.flightEpochCancel
	r.flightEpochCancel = nil
	r.flightEpochMu.Unlock()
	if flightCancel != nil {
		flightCancel()
	}
	if c, ok := r.backend.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// Backend returns the underlying dnsBackend for direct DNS message exchange.
// This is useful for forwarding raw DNS queries (e.g., from a TUN interface).
func (r *Resolver) Backend() dnsBackend {
	return r.backend
}

// ExchangeContext sends a raw DNS message through the configured upstream
// backend while honoring ctx cancellation. It is intended for callers such as
// TUN DNS forwarders that forward non-A/AAAA record types (e.g., HTTPS, SVCB,
// TXT) with caller-scoped cancellation.
func (r *Resolver) ExchangeContext(ctx context.Context, m *dns.Msg) (*dns.Msg, string, error) {
	if r == nil || r.backend == nil {
		return nil, "", errors.New("dns backend not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if cb, ok := r.backend.(dnsContextBackend); ok {
		return cb.ExchangeContext(ctx, m)
	}
	return r.backend.Exchange(m)
}

// ResolveUpstreamOnly resolves host strictly through configured DNS upstreams
// without consulting cache or falling back to OS system DNS. It returns the
// resolved IP addresses, the responding upstream address, and any error.
func (r *Resolver) ResolveUpstreamOnly(ctx context.Context, host string) ([]string, string, error) {
	if r.backend == nil {
		return nil, "", errors.New("no DNS upstreams configured")
	}
	records, addr, err := r.queryDNS(ctx, host, dns.TypeA, nil)
	if err != nil && r.Config != nil && r.Config.IPv6 {
		if v6Records, v6Addr, v6Err := r.queryDNS(ctx, host, dns.TypeAAAA, nil); v6Err == nil {
			records, addr, err = v6Records, v6Addr, nil
		}
	}
	if err != nil {
		return nil, addr, err
	}
	ips := make([]string, 0, len(records))
	for _, rec := range records {
		ips = append(ips, rec.ip)
	}
	return ips, addr, nil
}
