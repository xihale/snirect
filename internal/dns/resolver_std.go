package dns

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/keepalive"
	"github.com/xihale/snirect/internal/logger"
)

const (
	defaultHedgeDelay   = 200 * time.Millisecond
	minHedgeDelay       = 200 * time.Millisecond
	maxHedgeDelay       = 1500 * time.Millisecond
	coldHedgeGraceDelay = 600 * time.Millisecond
	hedgeRTTMultiplier  = 2
	promotionThreshold  = 2
)

type stdBackend struct {
	upstreams  []stdUpstream
	bootstrap  *bootstrapResolver
	timeout    time.Duration
	hedgeDelay time.Duration // Optional override for testing; bypasses adaptive RTT & cold grace when > 0
	primary    atomic.Uint32 // Preferred primary upstream index

	hedgeMu          sync.Mutex
	ewmaRTT          time.Duration // EWMA of successful primary response times; 0 until primary succeeds
	warm             bool          // False initially and after CloseIdleConnections; true after a successful exchange
	pendingPrimary   int           // Candidate secondary index accumulating consecutive wins
	pendingWinStreak int           // Consecutive wins by pendingPrimary while current primary has not errored
}

func (b *stdBackend) effectiveHedgeDelay() time.Duration {
	if b.hedgeDelay > 0 {
		return b.hedgeDelay
	}
	b.hedgeMu.Lock()
	ewma := b.ewmaRTT
	warm := b.warm
	b.hedgeMu.Unlock()

	delay := defaultHedgeDelay
	if ewma > 0 {
		delay = ewma * hedgeRTTMultiplier
		if delay < minHedgeDelay {
			delay = minHedgeDelay
		} else if delay > maxHedgeDelay {
			delay = maxHedgeDelay
		}
	}
	if !warm && delay < coldHedgeGraceDelay {
		delay = coldHedgeGraceDelay
	}
	return delay
}

func (b *stdBackend) recordExchangeSuccess(primaryIdx, winnerIdx int, rtt time.Duration, primaryFailed bool) {
	if rtt <= 0 {
		rtt = time.Nanosecond
	}

	b.hedgeMu.Lock()
	defer b.hedgeMu.Unlock()

	b.warm = true
	n := len(b.upstreams)
	if n == 0 {
		return
	}
	currentPrimary := int(b.primary.Load()) % n
	if currentPrimary != primaryIdx {
		return
	}

	if winnerIdx == primaryIdx {
		if b.ewmaRTT == 0 {
			b.ewmaRTT = rtt
		} else {
			b.ewmaRTT = (b.ewmaRTT*3 + rtt) / 4
		}
		b.pendingPrimary = -1
		b.pendingWinStreak = 0
		return
	}

	promote := primaryFailed || b.ewmaRTT == 0
	if !promote {
		if b.pendingWinStreak > 0 && b.pendingPrimary == winnerIdx {
			b.pendingWinStreak++
		} else {
			b.pendingPrimary = winnerIdx
			b.pendingWinStreak = 1
		}
		if b.pendingWinStreak >= promotionThreshold {
			promote = true
		}
	}
	if promote {
		b.primary.Store(uint32(winnerIdx))
		b.ewmaRTT = rtt
		b.pendingPrimary = -1
		b.pendingWinStreak = 0
	}
}

type stdUpstream interface {
	Exchange(m *dns.Msg) (*dns.Msg, error)
	Address() string
}

type stdContextUpstream interface {
	ExchangeContext(ctx context.Context, m *dns.Msg) (*dns.Msg, error)
}

func exchangeUpstream(ctx context.Context, u stdUpstream, m *dns.Msg) (*dns.Msg, error) {
	if cu, ok := u.(stdContextUpstream); ok {
		return cu.ExchangeContext(ctx, m)
	}
	return u.Exchange(m)
}

func (b *stdBackend) exchangeHedged(ctx context.Context, m *dns.Msg) (*dns.Msg, string, error) {
	n := len(b.upstreams)
	if n == 0 {
		return nil, "", fmt.Errorf("all upstreams failed")
	}
	if n == 1 {
		reply, err := exchangeUpstream(ctx, b.upstreams[0], m)
		if err != nil {
			return nil, "", err
		}
		return reply, b.upstreams[0].Address(), nil
	}

	primaryIdx := int(b.primary.Load()) % n

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type hedgeResult struct {
		idx      int
		reply    *dns.Msg
		addr     string
		err      error
		duration time.Duration
	}

	resCh := make(chan hedgeResult, n)
	launched := 0
	nextSecondaryOffset := 1
	primaryFailed := false

	launch := func(idx int) {
		u := b.upstreams[idx]
		launched++
		go func() {
			start := time.Now()
			reply, err := exchangeUpstream(raceCtx, u, m)
			resCh <- hedgeResult{
				idx:      idx,
				reply:    reply,
				addr:     u.Address(),
				err:      err,
				duration: time.Since(start),
			}
		}()
	}

	launchNextSecondary := func() bool {
		if nextSecondaryOffset >= n {
			return false
		}
		idx := (primaryIdx + nextSecondaryOffset) % n
		nextSecondaryOffset++
		launch(idx)
		return true
	}

	launch(primaryIdx)

	hedgeDelay := b.effectiveHedgeDelay()
	timer := time.NewTimer(hedgeDelay)
	defer timer.Stop()
	timerCh := timer.C

	armTimer := func() {
		if nextSecondaryOffset < n {
			timer.Reset(hedgeDelay)
			timerCh = timer.C
		} else {
			timer.Stop()
			timerCh = nil
		}
	}

	var lastErr error
	received := 0
	for received < launched || nextSecondaryOffset < n {
		select {
		case res := <-resCh:
			received++
			if res.err == nil && res.reply != nil {
				b.recordExchangeSuccess(primaryIdx, res.idx, res.duration, primaryFailed)
				return res.reply, res.addr, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
			if res.idx == primaryIdx {
				primaryFailed = true
			}
			if ctx.Err() != nil {
				if lastErr != nil {
					return nil, "", lastErr
				}
				return nil, "", ctx.Err()
			}
			if nextSecondaryOffset < n && (received == launched || res.idx != primaryIdx) {
				launchNextSecondary()
				armTimer()
			}
		case <-timerCh:
			if ctx.Err() != nil {
				if lastErr != nil {
					return nil, "", lastErr
				}
				return nil, "", ctx.Err()
			}
			launchNextSecondary()
			armTimer()
		case <-ctx.Done():
			if lastErr != nil {
				return nil, "", lastErr
			}
			return nil, "", ctx.Err()
		}
	}

	if lastErr != nil {
		return nil, "", lastErr
	}
	return nil, "", fmt.Errorf("all upstreams failed")
}

func (b *stdBackend) Exchange(m *dns.Msg) (*dns.Msg, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), b.timeout)
	defer cancel()
	return b.ExchangeContext(ctx, m)
}

func (b *stdBackend) ExchangeContext(ctx context.Context, m *dns.Msg) (*dns.Msg, string, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && b.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, b.timeout)
		defer cancel()
	}
	reply, addr, err := b.exchangeHedged(ctx, m)
	if err != nil {
		return nil, "", err
	}
	return reply, addr, nil
}

func (b *stdBackend) Close() error {
	for _, u := range b.upstreams {
		if c, ok := u.(io.Closer); ok {
			_ = c.Close()
		}
	}
	if b.bootstrap != nil {
		_ = b.bootstrap.Close()
	}
	return nil
}

func (b *stdBackend) CloseIdleConnections() {
	if b == nil {
		return
	}
	b.hedgeMu.Lock()
	b.warm = false
	b.hedgeMu.Unlock()
	for _, u := range b.upstreams {
		if c, ok := u.(idleConnCloser); ok {
			c.CloseIdleConnections()
		}
	}
	if b.bootstrap != nil {
		b.bootstrap.CloseIdleConnections()
	}
}

func (b *stdBackend) FlushCache() {
	if b == nil {
		return
	}
	if b.bootstrap != nil {
		b.bootstrap.FlushCache()
	}
}

// nameResolver maps a hostname to an IP literal using bootstrap DNS.
// It is nil when no usable bootstrap servers are configured.
type nameResolver func(ctx context.Context, host string) (string, error)

func newBackend(cfg *config.Config, dialer *net.Dialer) dnsBackend {
	timeout := time.Duration(cfg.Timeout.DNS) * time.Second
	if timeout == 0 {
		timeout = 5 * time.Second
	}

	resolve, bootstrap := newBootstrapResolver(cfg.DNS.BootstrapDNS, timeout, dialer)

	var upstreams []stdUpstream
	for _, ns := range cfg.DNS.Nameserver {
		u, err := parseUpstream(ns, timeout, dialer, resolve)
		if err != nil {
			logger.DNS().Warn("dns upstream parse failed", "upstream", ns, "error", err)
			continue
		}
		upstreams = append(upstreams, u)
	}

	if len(upstreams) == 0 {
		if bootstrap != nil {
			_ = bootstrap.Close()
		}
		return nil
	}

	return &stdBackend{
		upstreams: upstreams,
		bootstrap: bootstrap,
		timeout:   timeout,
	}
}

type bootstrapCacheEntry struct {
	ip      string
	expires time.Time
}

type bootstrapFlight struct {
	cancel  context.CancelFunc
	done    chan struct{}
	waiters int
	ip      string
	err     error
}

type bootstrapResolver struct {
	backend    *stdBackend
	mu         sync.Mutex
	cache      map[string]bootstrapCacheEntry
	cacheEpoch atomic.Uint64
	flights    map[string]*bootstrapFlight
}

func (b *bootstrapResolver) Resolve(ctx context.Context, host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return host, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	now := time.Now()
	b.mu.Lock()
	if e, ok := b.cache[host]; ok && now.Before(e.expires) {
		ip := e.ip
		b.mu.Unlock()
		return ip, nil
	}
	if err := ctx.Err(); err != nil {
		b.mu.Unlock()
		return "", err
	}

	flight := b.flights[host]
	if flight == nil {
		timeout := 5 * time.Second
		if b.backend != nil && b.backend.timeout > 0 {
			timeout = b.backend.timeout
		}
		flightCtx, cancel := context.WithTimeout(context.Background(), timeout)
		flight = &bootstrapFlight{
			cancel: cancel,
			done:   make(chan struct{}),
		}
		if b.flights == nil {
			b.flights = make(map[string]*bootstrapFlight)
		}
		b.flights[host] = flight
		epoch := b.cacheEpoch.Load()
		go b.runFlight(flightCtx, host, epoch, flight)
	}
	flight.waiters++
	b.mu.Unlock()

	select {
	case <-flight.done:
		b.mu.Lock()
		flight.waiters--
		b.mu.Unlock()
		return flight.ip, flight.err
	case <-ctx.Done():
		var cancel context.CancelFunc
		b.mu.Lock()
		flight.waiters--
		if flight.waiters == 0 {
			if b.flights[host] == flight {
				delete(b.flights, host)
			}
			cancel = flight.cancel
		}
		b.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		return "", ctx.Err()
	}
}

func (b *bootstrapResolver) runFlight(flightCtx context.Context, host string, epoch uint64, flight *bootstrapFlight) {
	defer func() {
		flight.cancel()
		b.mu.Lock()
		if b.flights[host] == flight {
			delete(b.flights, host)
		}
		b.mu.Unlock()
		close(flight.done)
	}()

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(host), dns.TypeA)
	reply, addr, err := b.backend.ExchangeContext(flightCtx, m)
	if err != nil {
		flight.err = fmt.Errorf("bootstrap resolve %s: %w", host, err)
		return
	}
	var ip string
	ttl := uint32(300)
	for _, ans := range reply.Answer {
		if a, ok := ans.(*dns.A); ok {
			ip = a.A.String()
			ttl = a.Hdr.Ttl
			break
		}
	}
	if ip == "" {
		flight.err = fmt.Errorf("bootstrap resolve %s: no A record from %s", host, addr)
		return
	}
	if ttl == 0 {
		ttl = 60
	}
	b.mu.Lock()
	if b.cacheEpoch.Load() == epoch {
		if b.cache == nil {
			b.cache = make(map[string]bootstrapCacheEntry)
		}
		b.cache[host] = bootstrapCacheEntry{
			ip:      ip,
			expires: time.Now().Add(time.Duration(ttl) * time.Second),
		}
	}
	b.mu.Unlock()
	logger.DNS().Debug("dns bootstrap resolved", "host", host, "ip", ip, "via", addr)
	flight.ip = ip
}

func (b *bootstrapResolver) detachFlightsLocked() []context.CancelFunc {
	if len(b.flights) == 0 {
		return nil
	}
	cancels := make([]context.CancelFunc, 0, len(b.flights))
	for host, flight := range b.flights {
		if flight != nil && flight.cancel != nil {
			cancels = append(cancels, flight.cancel)
		}
		delete(b.flights, host)
	}
	return cancels
}

func (b *bootstrapResolver) FlushCache() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.cacheEpoch.Add(1)
	clear(b.cache)
	cancels := b.detachFlightsLocked()
	b.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
}

func (b *bootstrapResolver) CloseIdleConnections() {
	if b == nil || b.backend == nil {
		return
	}
	b.backend.CloseIdleConnections()
}

func (b *bootstrapResolver) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	cancels := b.detachFlightsLocked()
	b.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	if b.backend == nil {
		return nil
	}
	return b.backend.Close()
}

// newBootstrapResolver builds a hostname→IP helper from IP-literal bootstrap
// servers. Hostname-based bootstrap entries are skipped: they would need a
// resolver of their own (the chicken-and-egg the setting exists to break).
// The returned *bootstrapResolver is nil when no usable bootstrap servers are
// configured.
func newBootstrapResolver(servers []string, timeout time.Duration, dialer *net.Dialer) (nameResolver, *bootstrapResolver) {
	var upstreams []stdUpstream
	for _, ns := range servers {
		if IsHostnameEndpoint(ns) {
			logger.DNS().Warn("dns bootstrap skipped (needs an IP literal)", "upstream", ns)
			continue
		}
		u, err := parseUpstream(ns, timeout, dialer, nil)
		if err != nil {
			logger.DNS().Warn("dns bootstrap parse failed", "upstream", ns, "error", err)
			continue
		}
		upstreams = append(upstreams, u)
	}
	if len(upstreams) == 0 {
		return nil, nil
	}

	br := &bootstrapResolver{
		backend: &stdBackend{upstreams: upstreams, timeout: timeout},
		cache:   make(map[string]bootstrapCacheEntry),
		flights: make(map[string]*bootstrapFlight),
	}
	return br.Resolve, br
}

func parseUpstream(addr string, timeout time.Duration, dialer *net.Dialer, resolve nameResolver) (stdUpstream, error) {
	if strings.HasPrefix(addr, "https://") {
		// Build the Transport eagerly with the protect dialer wired in. We can't
		// rely on dohUpstream.Exchange's lazy install, because an http.Client
		// constructed with a non-zero Timeout (or any Transport) makes
		// client.Transport != nil and the lazy path never fires — leaving DoH
		// on the default dialer, which on Android gets captured by the VPN's
		// own TUN and deadlocks DNS resolution.
		//
		// DialContext also resolves hostname DoH via bootstrap so the system
		// resolver (127.0.0.1:53 on Android VPN) is never consulted. TLS SNI
		// still uses the original URL host.
		transport := newDoHTransport(func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialResolved(ctx, network, address, dialer, resolve, timeout)
		}, timeout)
		return &dohUpstream{
			addr: addr,
			client: &http.Client{
				Timeout:       timeout,
				Transport:     transport,
				CheckRedirect: rejectDoHRedirect,
			},
			dialer: dialer,
		}, nil
	}
	if after, ok := strings.CutPrefix(addr, "tls://"); ok {
		return &dnsUpstream{
			addr:    ensureHostPort(after, "853"),
			network: "tcp-tls",
			timeout: timeout,
			dialer:  dialer,
			resolve: resolve,
		}, nil
	}
	if after, ok := strings.CutPrefix(addr, "tcp://"); ok {
		return &dnsUpstream{
			addr:    ensureHostPort(after, "53"),
			network: "tcp",
			timeout: timeout,
			dialer:  dialer,
			resolve: resolve,
		}, nil
	}
	// Default to UDP
	hostPort := ensureHostPort(strings.TrimPrefix(addr, "udp://"), "53")
	return &dnsUpstream{addr: hostPort, network: "udp", timeout: timeout, dialer: dialer, resolve: resolve}, nil
}

// ensureHostPort appends defaultPort when addr has no port. Bracketed IPv6
// without a port ("[2001:db8::1]") is handled by SplitHostPort failing.
func ensureHostPort(addr, defaultPort string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	if ip := net.ParseIP(strings.Trim(addr, "[]")); ip != nil && ip.To4() == nil {
		return net.JoinHostPort(ip.String(), defaultPort)
	}
	return addr + ":" + defaultPort
}

// IsHostnameEndpoint reports whether an http(s)/tls/tcp/udp or bare DNS
// endpoint's host is a name rather than an IP literal. Used to identify
// hostname upstreams and reject hostname bootstrap servers (they cannot
// resolve themselves).
func IsHostnameEndpoint(ns string) bool {
	lower := strings.ToLower(ns)
	rest := ns
	switch {
	case strings.HasPrefix(lower, "https://"):
		rest = ns[len("https://"):]
	case strings.HasPrefix(lower, "http://"):
		rest = ns[len("http://"):]
	case strings.HasPrefix(lower, "tls://"):
		rest = ns[len("tls://"):]
	case strings.HasPrefix(lower, "tcp://"):
		rest = ns[len("tcp://"):]
	case strings.HasPrefix(lower, "udp://"):
		rest = ns[len("udp://"):]
	}
	if i := strings.IndexAny(rest, "/"); i >= 0 {
		rest = rest[:i]
	}
	if host, _, err := net.SplitHostPort(rest); err == nil {
		rest = host
	} else {
		rest = strings.Trim(rest, "[]")
	}
	return net.ParseIP(strings.TrimSpace(rest)) == nil
}

func dialResolved(ctx context.Context, network, address string, dialer *net.Dialer, resolve nameResolver, timeout time.Duration) (net.Conn, error) {
	if resolve != nil {
		host, port, err := net.SplitHostPort(address)
		if err == nil && net.ParseIP(host) == nil {
			ip, rerr := resolve(ctx, host)
			if rerr != nil {
				return nil, rerr
			}
			address = net.JoinHostPort(ip, port)
		}
	}
	d := dialer
	if d == nil {
		d = keepalive.NewNoKeepAliveDialer(timeout)
	}
	return d.DialContext(ctx, network, address)
}

const (
	maxDNSConnPoolSize    = 8
	maxDNSInFlightPerConn = 64
	defaultDNSConnIdleTTL = 15 * time.Second
	dnsMinWireMsgSize     = 12
	dnsMaxWireMsgSize     = 65535
)

var (
	errDNSConnIdleExpired = errors.New("dns pooled connection idle expired")
	errDNSConnPoolEvicted = errors.New("dns pooled connection evicted")
	errDNSInvalidWireMsg  = errors.New("dns wire message length out of bounds")
	errDNSWireIDExhausted = errors.New("dns pipelined wire IDs exhausted")
)

var dnsWireBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 2+512)
		return &buf
	},
}

type dnsWireReply struct {
	payload   []byte
	pooledBuf *[]byte
	err       error
}

type dnsWaiter struct {
	ch chan dnsWireReply
}

var dnsWaiterPool = sync.Pool{
	New: func() any {
		return &dnsWaiter{ch: make(chan dnsWireReply, 1)}
	},
}

type dnsDialFlight struct {
	done   chan struct{}
	cancel context.CancelFunc
	conn   *pipelinedDNSConn
	err    error
}

type pipelinedDNSConn struct {
	upstream *dnsUpstream
	conn     *dns.Conn
	addr     string

	// Protected by upstream.poolMu:
	lastUsed time.Time
	inFlight int
	dead     bool

	// Serializes length-prefixed writes to conn.Conn.
	// Never acquired while holding upstream.poolMu or mu.
	writeMu sync.Mutex

	// Protected by mu (leaf lock; never acquires upstream.poolMu or writeMu):
	mu       sync.Mutex
	closed   bool
	closeErr error
	nextID   uint16
	pending  map[uint16]*dnsWaiter
}

func newPipelinedDNSConn(u *dnsUpstream, addr string, conn *dns.Conn, now time.Time) *pipelinedDNSConn {
	return &pipelinedDNSConn{
		upstream: u,
		conn:     conn,
		addr:     addr,
		lastUsed: now,
		nextID:   1,
		pending:  make(map[uint16]*dnsWaiter, 8),
	}
}

func (c *pipelinedDNSConn) readLoop() {
	br := bufio.NewReaderSize(c.conn.Conn, 4096)
	var lenBuf [2]byte
	for {
		if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
			c.fail(err)
			return
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n < dnsMinWireMsgSize {
			c.fail(errDNSInvalidWireMsg)
			return
		}
		var (
			payload   []byte
			pooledBuf *[]byte
		)
		if n <= 512 {
			pooledBuf = dnsWireBufPool.Get().(*[]byte)
			payload = (*pooledBuf)[:n]
		} else {
			payload = make([]byte, n)
		}
		if _, err := io.ReadFull(br, payload); err != nil {
			if pooledBuf != nil {
				dnsWireBufPool.Put(pooledBuf)
			}
			c.fail(err)
			return
		}
		wireID := binary.BigEndian.Uint16(payload[0:2])
		c.mu.Lock()
		w, ok := c.pending[wireID]
		if ok {
			delete(c.pending, wireID)
		}
		c.mu.Unlock()
		if ok {
			w.ch <- dnsWireReply{payload: payload, pooledBuf: pooledBuf}
		} else if pooledBuf != nil {
			dnsWireBufPool.Put(pooledBuf)
		}
	}
}

func (c *pipelinedDNSConn) registerPending() (uint16, *dnsWaiter, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		if c.closeErr != nil {
			return 0, nil, c.closeErr
		}
		return 0, nil, net.ErrClosed
	}
	for range maxDNSInFlightPerConn + 1 {
		id := c.nextID
		c.nextID++
		if _, exists := c.pending[id]; !exists {
			w := dnsWaiterPool.Get().(*dnsWaiter)
			c.pending[id] = w
			return id, w, nil
		}
	}
	return 0, nil, errDNSWireIDExhausted
}

func (c *pipelinedDNSConn) cancelPending(wireID uint16) {
	c.mu.Lock()
	delete(c.pending, wireID)
	c.mu.Unlock()
}

func (c *pipelinedDNSConn) closeWithErr(err error) {
	if err == nil {
		err = net.ErrClosed
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.closeErr = err
	for id, w := range c.pending {
		w.ch <- dnsWireReply{err: err}
		delete(c.pending, id)
	}
	c.mu.Unlock()
	if c.conn != nil {
		_ = c.conn.Close()
	}
}

func (c *pipelinedDNSConn) fail(err error) {
	if c.upstream != nil {
		c.upstream.removeConn(c)
	}
	c.closeWithErr(err)
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func (c *pipelinedDNSConn) exchange(ctx context.Context, m *dns.Msg, writeTimeout time.Duration) (*dns.Msg, error) {
	if m == nil {
		return nil, errors.New("dns message is nil")
	}
	origID := m.Id

	bufPtr := dnsWireBufPool.Get().(*[]byte)
	buf := *bufPtr
	packed, err := m.PackBuffer(buf[2:])
	if err != nil {
		dnsWireBufPool.Put(bufPtr)
		return nil, err
	}
	if len(packed) < dnsMinWireMsgSize || len(packed) > dnsMaxWireMsgSize {
		dnsWireBufPool.Put(bufPtr)
		return nil, errDNSInvalidWireMsg
	}

	var frame []byte
	if len(buf) >= 2+len(packed) && &packed[0] == &buf[2] {
		frame = buf[:2+len(packed)]
	} else {
		frame = make([]byte, 2+len(packed))
		copy(frame[2:], packed)
	}
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(packed)))

	wireID, waiter, err := c.registerPending()
	if err != nil {
		dnsWireBufPool.Put(bufPtr)
		return nil, err
	}
	binary.BigEndian.PutUint16(frame[2:4], wireID)

	c.writeMu.Lock()
	if ctxErr := ctx.Err(); ctxErr != nil {
		c.writeMu.Unlock()
		dnsWireBufPool.Put(bufPtr)
		c.cancelPending(wireID)
		return nil, ctxErr
	}
	if writeTimeout > 0 {
		_ = c.conn.Conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	}
	writeErr := writeFull(c.conn.Conn, frame)
	c.writeMu.Unlock()
	dnsWireBufPool.Put(bufPtr)

	if writeErr != nil {
		c.fail(writeErr)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, writeErr
	}

	select {
	case res := <-waiter.ch:
		dnsWaiterPool.Put(waiter)
		if res.err != nil {
			if res.pooledBuf != nil {
				dnsWireBufPool.Put(res.pooledBuf)
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return nil, res.err
		}
		resp := new(dns.Msg)
		unpackErr := resp.Unpack(res.payload)
		if res.pooledBuf != nil {
			dnsWireBufPool.Put(res.pooledBuf)
		}
		if unpackErr != nil {
			return nil, unpackErr
		}
		resp.Id = origID
		return resp, nil
	case <-ctx.Done():
		c.cancelPending(wireID)
		return nil, ctx.Err()
	}
}

type dnsUpstream struct {
	addr        string
	network     string
	timeout     time.Duration
	dialer      *net.Dialer // Optional custom dialer (e.g., for VPN socket protection)
	resolve     nameResolver
	tlsName     string        // SNI when addr has been rewritten to an IP
	tlsConfig   *tls.Config   // Optional base TLS config (used by tests for custom RootCAs)
	poolIdleTTL time.Duration // Optional override for testing; defaults to defaultDNSConnIdleTTL

	dialerOnce    sync.Once
	defaultDialer *net.Dialer

	udpClientOnce sync.Once
	udpClient     *dns.Client

	tlsInitOnce sync.Once
	baseTLS     *tls.Config

	poolMu       sync.Mutex
	closed       bool
	pool         []*pipelinedDNSConn
	dialing      map[string]*dnsDialFlight
	idleTimer    *time.Timer
	idleTimerGen uint64
}

func (u *dnsUpstream) Address() string { return u.addr }

func (u *dnsUpstream) effectiveTimeout() time.Duration {
	if u.timeout > 0 {
		return u.timeout
	}
	return 5 * time.Second
}

func (u *dnsUpstream) idleTTL() time.Duration {
	if u.poolIdleTTL > 0 {
		return u.poolIdleTTL
	}
	return defaultDNSConnIdleTTL
}

func (u *dnsUpstream) getDialer() *net.Dialer {
	if u.dialer != nil {
		return u.dialer
	}
	u.dialerOnce.Do(func() {
		u.defaultDialer = keepalive.NewNoKeepAliveDialer(u.effectiveTimeout())
	})
	return u.defaultDialer
}

func (u *dnsUpstream) getUDPClient() *dns.Client {
	u.udpClientOnce.Do(func() {
		u.udpClient = &dns.Client{
			Net:     u.network,
			Timeout: u.timeout,
			Dialer:  u.getDialer(),
		}
	})
	return u.udpClient
}

func (u *dnsUpstream) ensureTLSConfig(serverName string) *tls.Config {
	u.tlsInitOnce.Do(func() {
		sessCache := tls.NewLRUClientSessionCache(64)
		if u.tlsConfig != nil {
			cfg := u.tlsConfig.Clone()
			if cfg.ServerName == "" && serverName != "" {
				cfg.ServerName = serverName
			}
			if cfg.ClientSessionCache == nil {
				cfg.ClientSessionCache = sessCache
			}
			u.baseTLS = cfg
			return
		}
		u.baseTLS = &tls.Config{
			InsecureSkipVerify: false,
			ServerName:         serverName,
			ClientSessionCache: sessCache,
		}
	})
	return u.baseTLS
}

func (u *dnsUpstream) dialConn(ctx context.Context, addr, serverName string) (*dns.Conn, error) {
	d := u.getDialer()
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if u.network == "tcp" {
		return &dns.Conn{Conn: raw}, nil
	}
	if serverName == "" {
		if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			serverName = host
		}
	}
	tlsCfg := u.ensureTLSConfig(serverName)
	tc := tls.Client(raw, tlsCfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &dns.Conn{Conn: tc}, nil
}

func (u *dnsUpstream) hasIdleConnLocked() bool {
	for _, c := range u.pool {
		if c.inFlight == 0 {
			return true
		}
	}
	return false
}

func (u *dnsUpstream) stopIdleTimerLocked() {
	if u.idleTimer != nil {
		u.idleTimer.Stop()
		u.idleTimer = nil
	}
	u.idleTimerGen++
}

func (u *dnsUpstream) armIdleTimerLocked(now time.Time) {
	if u.closed {
		u.stopIdleTimerLocked()
		return
	}
	var (
		hasIdle bool
		oldest  time.Time
	)
	for _, c := range u.pool {
		if c.inFlight != 0 {
			continue
		}
		if !hasIdle || c.lastUsed.Before(oldest) {
			oldest = c.lastUsed
			hasIdle = true
		}
	}
	if !hasIdle {
		u.stopIdleTimerLocked()
		return
	}
	ttl := u.idleTTL()
	delay := oldest.Add(ttl).Sub(now)
	if delay <= 0 {
		delay = time.Millisecond
	}
	if u.idleTimer != nil {
		u.idleTimer.Stop()
	}
	u.idleTimerGen++
	gen := u.idleTimerGen
	u.idleTimer = time.AfterFunc(delay, func() {
		u.evictExpiredPooledConns(gen)
	})
}

func (u *dnsUpstream) evictExpiredPooledConns(gen uint64) {
	now := time.Now()
	ttl := u.idleTTL()
	var expired []*pipelinedDNSConn

	u.poolMu.Lock()
	if u.closed || u.idleTimerGen != gen {
		u.poolMu.Unlock()
		return
	}
	u.idleTimer = nil

	kept := u.pool[:0]
	for _, c := range u.pool {
		if c.inFlight == 0 && now.Sub(c.lastUsed) >= ttl {
			c.dead = true
			expired = append(expired, c)
		} else {
			kept = append(kept, c)
		}
	}
	for i := len(kept); i < len(u.pool); i++ {
		u.pool[i] = nil
	}
	u.pool = kept
	u.armIdleTimerLocked(now)
	u.poolMu.Unlock()

	for _, c := range expired {
		c.closeWithErr(errDNSConnIdleExpired)
	}
}

func (u *dnsUpstream) removeConn(target *pipelinedDNSConn) {
	u.poolMu.Lock()
	if target.dead {
		u.poolMu.Unlock()
		return
	}
	target.dead = true
	for i, c := range u.pool {
		if c == target {
			copy(u.pool[i:], u.pool[i+1:])
			u.pool[len(u.pool)-1] = nil
			u.pool = u.pool[:len(u.pool)-1]
			break
		}
	}
	if !u.hasIdleConnLocked() {
		u.stopIdleTimerLocked()
	}
	u.poolMu.Unlock()
}

func (u *dnsUpstream) releaseConnSlot(c *pipelinedDNSConn) {
	now := time.Now()
	var evict bool

	u.poolMu.Lock()
	c.inFlight--
	if c.inFlight == 0 && !c.dead {
		c.lastUsed = now
		if u.closed {
			c.dead = true
			evict = true
		} else {
			idleCount := 0
			for _, pc := range u.pool {
				if pc.inFlight == 0 {
					idleCount++
				}
			}
			if idleCount > maxDNSConnPoolSize {
				c.dead = true
				for i, pc := range u.pool {
					if pc == c {
						copy(u.pool[i:], u.pool[i+1:])
						u.pool[len(u.pool)-1] = nil
						u.pool = u.pool[:len(u.pool)-1]
						break
					}
				}
				evict = true
			} else if u.idleTimer == nil {
				u.armIdleTimerLocked(now)
			}
		}
	}
	u.poolMu.Unlock()

	if evict {
		c.closeWithErr(errDNSConnPoolEvicted)
	}
}

func (u *dnsUpstream) runDialFlight(dialCtx context.Context, cancel context.CancelFunc, addr, serverName string, flight *dnsDialFlight) {
	defer cancel()
	rawConn, err := u.dialConn(dialCtx, addr, serverName)

	u.poolMu.Lock()
	if u.dialing != nil && u.dialing[addr] == flight {
		delete(u.dialing, addr)
	}
	if err != nil {
		flight.err = err
		close(flight.done)
		u.poolMu.Unlock()
		return
	}
	if u.closed {
		flight.err = net.ErrClosed
		close(flight.done)
		u.poolMu.Unlock()
		_ = rawConn.Close()
		return
	}
	now := time.Now()
	c := newPipelinedDNSConn(u, addr, rawConn, now)
	u.pool = append(u.pool, c)
	if u.idleTimer == nil {
		u.armIdleTimerLocked(now)
	}
	flight.conn = c
	go c.readLoop()
	close(flight.done)
	u.poolMu.Unlock()
}

func (u *dnsUpstream) acquireConn(ctx context.Context, addr, serverName string) (*pipelinedDNSConn, bool, error) {
	ttl := u.idleTTL()
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}

		now := time.Now()
		var (
			selected *pipelinedDNSConn
			expired  []*pipelinedDNSConn
			flight   *dnsDialFlight
		)

		u.poolMu.Lock()
		if u.closed {
			u.poolMu.Unlock()
			return nil, false, net.ErrClosed
		}

		// Evict any expired idle connections and find a matching healthy connection with capacity.
		kept := u.pool[:0]
		for _, c := range u.pool {
			if c.inFlight == 0 && now.Sub(c.lastUsed) >= ttl {
				c.dead = true
				expired = append(expired, c)
				continue
			}
			kept = append(kept, c)
			if selected == nil && c.addr == addr && !c.dead && c.inFlight < maxDNSInFlightPerConn {
				selected = c
			}
		}
		for i := len(kept); i < len(u.pool); i++ {
			u.pool[i] = nil
		}
		u.pool = kept

		if selected != nil {
			selected.inFlight++
			if !u.hasIdleConnLocked() {
				u.stopIdleTimerLocked()
			}
			u.poolMu.Unlock()
			for _, c := range expired {
				c.closeWithErr(errDNSConnIdleExpired)
			}
			return selected, true, nil
		}

		if len(expired) > 0 && !u.hasIdleConnLocked() {
			u.stopIdleTimerLocked()
		}

		if u.dialing == nil {
			u.dialing = make(map[string]*dnsDialFlight)
		}
		flight = u.dialing[addr]
		if flight == nil {
			dialCtx, cancel := context.WithTimeout(context.Background(), u.effectiveTimeout())
			flight = &dnsDialFlight{
				done:   make(chan struct{}),
				cancel: cancel,
			}
			u.dialing[addr] = flight
			go u.runDialFlight(dialCtx, cancel, addr, serverName, flight)
		}
		u.poolMu.Unlock()

		for _, c := range expired {
			c.closeWithErr(errDNSConnIdleExpired)
		}

		select {
		case <-flight.done:
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}

		if flight.err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, false, ctxErr
			}
			return nil, false, flight.err
		}

		c := flight.conn
		u.poolMu.Lock()
		if !u.closed && c != nil && !c.dead && c.inFlight < maxDNSInFlightPerConn {
			c.inFlight++
			if !u.hasIdleConnLocked() {
				u.stopIdleTimerLocked()
			}
			u.poolMu.Unlock()
			return c, false, nil
		}
		u.poolMu.Unlock()
	}
}

func (u *dnsUpstream) putPooledConn(addr string, conn *dns.Conn) {
	if conn == nil {
		return
	}
	now := time.Now()
	u.poolMu.Lock()
	if !u.closed && len(u.pool) < maxDNSConnPoolSize {
		c := newPipelinedDNSConn(u, addr, conn, now)
		u.pool = append(u.pool, c)
		if u.idleTimer == nil {
			u.armIdleTimerLocked(now)
		}
		u.poolMu.Unlock()
		go c.readLoop()
		return
	}
	u.poolMu.Unlock()
	_ = conn.Close()
}

func (u *dnsUpstream) CloseIdleConnections() {
	var idle []*pipelinedDNSConn

	u.poolMu.Lock()
	u.stopIdleTimerLocked()
	kept := u.pool[:0]
	for _, c := range u.pool {
		if c.inFlight == 0 {
			c.dead = true
			idle = append(idle, c)
		} else {
			kept = append(kept, c)
		}
	}
	for i := len(kept); i < len(u.pool); i++ {
		u.pool[i] = nil
	}
	u.pool = kept
	u.poolMu.Unlock()

	for _, c := range idle {
		c.closeWithErr(net.ErrClosed)
	}
}

func (u *dnsUpstream) Close() error {
	u.poolMu.Lock()
	u.closed = true
	u.stopIdleTimerLocked()
	conns := u.pool
	u.pool = nil
	for _, c := range conns {
		c.dead = true
	}
	var dialCancels []context.CancelFunc
	for addr, flight := range u.dialing {
		if flight != nil && flight.cancel != nil {
			dialCancels = append(dialCancels, flight.cancel)
		}
		delete(u.dialing, addr)
	}
	u.poolMu.Unlock()

	for _, cancel := range dialCancels {
		cancel()
	}
	for _, c := range conns {
		c.closeWithErr(net.ErrClosed)
	}
	return nil
}

func (u *dnsUpstream) Exchange(m *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), u.effectiveTimeout())
	defer cancel()
	return u.ExchangeContext(ctx, m)
}

func (u *dnsUpstream) ExchangeContext(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	addr := u.addr
	serverName := u.tlsName
	if u.resolve != nil {
		host, port, err := net.SplitHostPort(addr)
		if err == nil && net.ParseIP(host) == nil {
			ip, rerr := u.resolve(ctx, host)
			if rerr != nil {
				return nil, rerr
			}
			addr = net.JoinHostPort(ip, port)
			if serverName == "" {
				serverName = host
			}
		}
	}

	if u.network != "tcp" && u.network != "tcp-tls" {
		client := u.getUDPClient()
		conn, err := client.DialContext(ctx, addr)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
		})
		reply, _, err := client.ExchangeWithConnContext(ctx, m, conn)
		stop()
		if err != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return reply, err
	}

	writeTimeout := u.effectiveTimeout()
	for attempt := range 2 {
		c, reused, err := u.acquireConn(ctx, addr, serverName)
		if err != nil {
			return nil, err
		}
		reply, err := c.exchange(ctx, m, writeTimeout)
		u.releaseConnSlot(c)
		if err == nil {
			return reply, nil
		}
		// Retry once only when a reused pooled connection failed and caller context is still valid.
		if attempt == 0 && reused && ctx.Err() == nil {
			continue
		}
		return nil, err
	}
	return nil, ctx.Err()
}

const (
	dohMaxIdleConns        = 32
	dohMaxIdleConnsPerHost = 16
	dohIdleConnTimeout     = 90 * time.Second
	dohDefaultTLSTimeout   = 5 * time.Second
	dohMaxErrorBodyDrain   = 4096
	dohMaxResponseBytes    = 65535
	dohTLSSessionCacheSize = 64
)

func rejectDoHRedirect(_ *http.Request, _ []*http.Request) error {
	return fmt.Errorf("doh redirects are not allowed")
}

func rejectDoHPlaintextDial(_ context.Context, _, addr string) (net.Conn, error) {
	return nil, fmt.Errorf("cleartext HTTP connections are disabled for DoH transport (target %s)", addr)
}

func newDoHTransport(dialContext func(ctx context.Context, network, address string) (net.Conn, error), timeout time.Duration) *http.Transport {
	tlsTimeout := timeout
	if tlsTimeout <= 0 {
		tlsTimeout = dohDefaultTLSTimeout
	}
	rawDial := dialContext
	if rawDial == nil {
		rawDial = keepalive.NewNoKeepAliveDialer(tlsTimeout).DialContext
	}
	tr := &http.Transport{
		DialContext:         rejectDoHPlaintextDial,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        dohMaxIdleConns,
		MaxIdleConnsPerHost: dohMaxIdleConnsPerHost,
		IdleConnTimeout:     dohIdleConnTimeout,
		TLSHandshakeTimeout: tlsTimeout,
		TLSClientConfig: &tls.Config{
			ClientSessionCache: tls.NewLRUClientSessionCache(dohTLSSessionCacheSize),
		},
	}
	tr.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		rawConn, err := rawDial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		var tlsCfg *tls.Config
		if tr.TLSClientConfig != nil {
			tlsCfg = tr.TLSClientConfig.Clone()
		} else {
			tlsCfg = &tls.Config{}
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = host
		}
		if len(tlsCfg.NextProtos) == 0 {
			if tr.ForceAttemptHTTP2 {
				tlsCfg.NextProtos = []string{"h2", "http/1.1"}
			} else {
				tlsCfg.NextProtos = []string{"http/1.1"}
			}
		}
		hsCtx := ctx
		var cancel context.CancelFunc
		if tr.TLSHandshakeTimeout > 0 {
			hsCtx, cancel = context.WithTimeout(ctx, tr.TLSHandshakeTimeout)
			defer cancel()
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(hsCtx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	return tr
}

type dohUpstream struct {
	addr          string
	client        *http.Client
	dialer        *net.Dialer // Optional custom dialer
	transportOnce sync.Once
}

func (u *dohUpstream) Address() string { return u.addr }

func (u *dohUpstream) CloseIdleConnections() {
	if u.client != nil {
		u.client.CloseIdleConnections()
	}
}

func (u *dohUpstream) Close() error {
	u.CloseIdleConnections()
	return nil
}

func (u *dohUpstream) Exchange(m *dns.Msg) (*dns.Msg, error) {
	ctx := context.Background()
	if u.client != nil && u.client.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, u.client.Timeout)
		defer cancel()
	}
	return u.ExchangeContext(ctx, m)
}

func (u *dohUpstream) ExchangeContext(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	u.transportOnce.Do(func() {
		if u.client == nil {
			return
		}
		if u.client.CheckRedirect == nil {
			u.client.CheckRedirect = rejectDoHRedirect
		}
		if u.client.Transport == nil {
			var dialFn func(ctx context.Context, network, address string) (net.Conn, error)
			if u.dialer != nil {
				dialFn = u.dialer.DialContext
			}
			u.client.Transport = newDoHTransport(dialFn, u.client.Timeout)
		}
	})
	if u.client == nil {
		return nil, fmt.Errorf("doh client is nil")
	}
	data, err := m.Pack()
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.addr, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, fmt.Errorf("doh upstream must use https scheme")
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := u.client.Do(req)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, err
	}
	defer resp.Body.Close()

	if resp.TLS == nil || resp.Request == nil || resp.Request.URL == nil || !strings.EqualFold(resp.Request.URL.Scheme, "https") {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, dohMaxErrorBodyDrain))
		return nil, fmt.Errorf("doh response must use HTTPS/TLS")
	}

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, dohMaxErrorBodyDrain))
		return nil, fmt.Errorf("doh status code: %d", resp.StatusCode)
	}

	if resp.ContentLength > dohMaxResponseBytes {
		return nil, fmt.Errorf("doh response too large: %d bytes (max %d)", resp.ContentLength, dohMaxResponseBytes)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, dohMaxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > dohMaxResponseBytes {
		return nil, fmt.Errorf("doh response too large: exceeds %d bytes", dohMaxResponseBytes)
	}

	reply := new(dns.Msg)
	err = reply.Unpack(body)
	return reply, err
}
