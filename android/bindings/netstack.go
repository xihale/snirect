package core

// This file is the only mobile-specific networking code. It is a deliberately
// thin netstack bridge: a gVisor netstack that terminates the TUN FD's IP
// flows and hands every TCP stream directly in process to proxy.ProxyServer
// (HandleTransparentConn), where the real SNI-rewrite + MITM + cert-verify
// pipeline runs — identical to desktop, with zero loopback TCP hop.
//
// Why not MITM inside the netstack (the old core/tun design)?
//   Re-implementing MITM here would fork the network stack away from core.
//   Handing each accepted gonet.TCPConn directly to ProxyServer keeps one
//   source of truth for the SNI/cert path while avoiding loopback sockets,
//   synthesized HTTP CONNECT framing, and redundant copy goroutines/buffers.
//
// DNS & QUIC: captured :53 UDP packets are forwarded to the shared resolver's
// backend (which already dials upstream over the protect() bypass dialer), so
// TUN-captured apps get unpolluted resolution. Failures answer SERVFAIL so
// clients retry/fallback instead of hanging on a black hole (audit B2).
// Captured :443 UDP packets (QUIC) trigger a rate-limited ICMPv4/ICMPv6 Port
// Unreachable reply so mobile browsers and apps immediately fall back to TCP
// instead of waiting on QUIC retransmission timeouts. Other non-53 UDP packets
// are silently dropped.
//
// Fatal errors: a TUN read/write error means the engine is dead (interface
// torn down, oversized packet against a smaller VpnService MTU, ...). The
// bridge records the reason and closes itself; Run() then returns a non-nil
// error, which the engine goroutine turns into OnEngineError + full teardown
// (audit B3 — the old code returned nil and the UI kept showing ACTIVE).

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	coreconfig "github.com/xihale/snirect/internal/config"
	coredns "github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"

	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// tunFile is the minimal *os.File-like handle the bridge reads/writes. It is an
// interface so the off-Android build stub (platform_other.go) can satisfy it
// without touching syscall.OpenFile.
type tunFile interface {
	io.Reader
	io.Writer
	io.Closer
}

const (
	quicRejectRatePerSec = 50
	quicRejectBurst      = 20
	dnsMaxConcurrent     = 64
)

// icmpRateLimiter is a lightweight token bucket that caps ICMP Port Unreachable
// replies generated for QUIC (UDP :443) so UDP floods cannot cause CPU spikes
// or TUN write saturation.
type icmpRateLimiter struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	tokens     float64
	last       time.Time
	now        func() time.Time
}

func newICMPRateLimiter(ratePerSec, burst float64, now func() time.Time) *icmpRateLimiter {
	if now == nil {
		now = time.Now
	}
	return &icmpRateLimiter{
		ratePerSec: ratePerSec,
		burst:      burst,
		tokens:     burst,
		last:       now(),
		now:        now,
	}
}

func (l *icmpRateLimiter) Allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if elapsed := now.Sub(l.last).Seconds(); elapsed > 0 {
		l.tokens += elapsed * l.ratePerSec
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.last = now
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// netstackBridge pumps packets between a TUN file and a gVisor stack, handing
// TCP flows directly into ProxyServer in process, answering DNS via the shared
// resolver, and fast-rejecting QUIC UDP :443 with rate-limited ICMP Port
// Unreachable replies.
type netstackBridge struct {
	f           tunFile
	proxyServer *proxy.ProxyServer
	resolver    *coredns.Resolver
	rules       *rules.Rules
	cfg         *coreconfig.Config

	stk               *stack.Stack
	ep                *channel.Endpoint
	quicRejectLimiter *icmpRateLimiter

	ctx    context.Context
	cancel context.CancelFunc
	dnsSem chan struct{}

	dnsEpochMu     sync.Mutex
	dnsEpochCtx    context.Context
	dnsEpochCancel context.CancelFunc

	mu sync.Mutex
	// closed is set by Close (external stop or our own fatal path);
	// fatalReason is set only when the bridge died on its own, making Run
	// return a non-nil error so the engine goroutine can report engine death.
	closed      bool
	fatalReason string
	done        chan struct{}
}

// newNetstackBridge constructs the gVisor stack bound to 10.0.0.2/24 — the same
// /24 as Android's VpnService (which assigns the kernel 10.0.0.1/24). gVisor
// refuses packets addressed outside its NIC's subnet, so the addresses must
// match. mtu comes from the mobile Config (Kotlin sets it from the VpnService
// builder); zero or negative falls back to 1500.
func newNetstackBridge(f tunFile, proxyServer *proxy.ProxyServer, mtu int, cfg *coreconfig.Config, resolver *coredns.Resolver, ruleSet *rules.Rules) (*netstackBridge, error) {
	if mtu <= 0 {
		mtu = 1500
	}

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolCUBIC, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	})

	ep := channel.New(1024, uint32(mtu), "")
	if err := s.CreateNIC(1, ep); err != nil {
		return nil, fmt.Errorf("create nic: %v", err)
	}
	if err := s.SetPromiscuousMode(1, true); err != nil {
		return nil, fmt.Errorf("set promiscuous mode: %v", err)
	}
	if err := s.SetSpoofing(1, true); err != nil {
		return nil, fmt.Errorf("set spoofing: %v", err)
	}

	// NIC address 10.0.0.2/24 — see comment on newNetstackBridge.
	addr := tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		return nil, fmt.Errorf("add address: %v", err)
	}
	s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true)
	s.SetForwardingDefaultAndAllNICs(ipv6.ProtocolNumber, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})

	ctx, cancel := context.WithCancel(context.Background())
	b := &netstackBridge{
		f:                 f,
		proxyServer:       proxyServer,
		resolver:          resolver,
		rules:             ruleSet,
		cfg:               cfg,
		stk:               s,
		ep:                ep,
		quicRejectLimiter: newICMPRateLimiter(quicRejectRatePerSec, quicRejectBurst, nil),
		ctx:               ctx,
		cancel:            cancel,
		dnsSem:            make(chan struct{}, dnsMaxConcurrent),
		done:              make(chan struct{}),
	}

	b.installForwarders()
	return b, nil
}

// installForwarders wires TCP (→ in-process ProxyServer.HandleTransparentConn),
// UDP :53 (→ resolver backend), and UDP :443 (→ rate-limited ICMP Port Unreachable).
func (b *netstackBridge) installForwarders() {
	// TCP: every flow is handed directly in process to ProxyServer.
	tcpFwd := tcp.NewForwarder(b.stk, androidTCPReceiveWindow, androidTCPMaxInFlight, func(r *tcp.ForwarderRequest) {
		defer func() {
			if rec := recover(); rec != nil {
				LogError("netstack: tcp forwarder panic: %v", rec)
			}
		}()
		// Capture the original destination NOW: r.ID() (and the Address slice
		// inside it) is only guaranteed valid inside this callback, and the
		// handler runs on its own goroutine.
		// LocalAddress/LocalPort are the flow's destination (what the app
		// dialed); RemoteAddress/RemotePort are the app socket's TUN-side
		// address:port — the source tuple needed for uid attribution.
		id := r.ID()
		flow := flowTuple{
			srcIP:   tcpipAddrToIP(id.RemoteAddress),
			dstIP:   tcpipAddrToIP(id.LocalAddress),
			srcPort: id.RemotePort,
			dstPort: id.LocalPort,
		}

		var wq waiter.Queue
		tep, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		tep.SocketOptions().SetDelayOption(false) // disable Nagle (TCP_NODELAY)
		r.Complete(false)
		conn := gonet.NewTCPConn(&wq, tep)
		go b.handleTCPFlow(conn, flow)
	})
	b.stk.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// UDP :53: DNS hijack. UDP :443 (QUIC): rate-limited ICMP Port Unreachable
	// so apps fall back to TCP immediately. Other UDP is silently dropped.
	udpFwd := udp.NewForwarder(b.stk, func(r *udp.ForwarderRequest) bool {
		defer func() {
			if rec := recover(); rec != nil {
				LogError("netstack: udp forwarder panic: %v", rec)
			}
		}()
		switch r.ID().LocalPort {
		case 53:
			if !b.tryAcquireDNSSlot() {
				return true
			}
			var wq waiter.Queue
			uep, err := r.CreateEndpoint(&wq)
			if err != nil {
				b.releaseDNSSlot()
				return true
			}
			conn := gonet.NewUDPConn(&wq, uep)
			go func() {
				defer b.releaseDNSSlot()
				b.handleDNS(conn)
			}()
			return true
		case 443:
			// Returning false tells gVisor the UDP port is unhandled, which
			// triggers an RFC-compliant ICMPv4 (Type 3, Code 3) or ICMPv6
			// (Type 1, Code 4) Port Unreachable reply back to the TUN client.
			// When rate-limited, returning true silently drops the packet.
			return !b.allowQUICReject()
		default:
			return true
		}
	})
	b.stk.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
}

func (b *netstackBridge) allowQUICReject() bool {
	if b.quicRejectLimiter == nil {
		return true
	}
	return b.quicRejectLimiter.Allow()
}

func (b *netstackBridge) bridgeContext() context.Context {
	if b.ctx != nil {
		return b.ctx
	}
	return context.Background()
}

func (b *netstackBridge) dnsFlightContext() context.Context {
	base := b.bridgeContext()
	b.dnsEpochMu.Lock()
	defer b.dnsEpochMu.Unlock()
	if b.dnsEpochCtx == nil {
		b.dnsEpochCtx, b.dnsEpochCancel = context.WithCancel(base)
	}
	return b.dnsEpochCtx
}

// ResetDNSFlights cancels all in-flight DNS handler contexts and swaps in a
// fresh child context derived from the bridge context so subsequent queries
// continue to run after sleep, wake, or network handover.
func (b *netstackBridge) ResetDNSFlights() {
	if b == nil {
		return
	}
	base := b.bridgeContext()
	b.dnsEpochMu.Lock()
	prevCancel := b.dnsEpochCancel
	b.dnsEpochCtx, b.dnsEpochCancel = context.WithCancel(base)
	b.dnsEpochMu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}
}

// tryAcquireDNSSlot performs a non-blocking check against bridge cancellation
// and the bounded DNS concurrency semaphore so the gVisor packet delivery loop
// never blocks during DNS bursts or teardown.
func (b *netstackBridge) tryAcquireDNSSlot() bool {
	if b.bridgeContext().Err() != nil {
		return false
	}
	if b.dnsSem == nil {
		return true
	}
	select {
	case b.dnsSem <- struct{}{}:
		if b.bridgeContext().Err() != nil {
			<-b.dnsSem
			return false
		}
		return true
	default:
		return false
	}
}

func (b *netstackBridge) releaseDNSSlot() {
	if b.dnsSem != nil {
		<-b.dnsSem
	}
}

// handleTCPFlow hands an accepted TUN TCP connection directly to ProxyServer
// in process, bypassing loopback sockets and HTTP CONNECT framing.
func (b *netstackBridge) handleTCPFlow(client net.Conn, flow flowTuple) {
	if b.proxyServer == nil {
		_ = client.Close()
		return
	}
	dstHost := flow.dstIP.String()
	dstPort := strconv.Itoa(int(flow.dstPort))
	src := net.JoinHostPort(flow.srcIP.String(), strconv.Itoa(int(flow.srcPort)))
	b.proxyServer.HandleTransparentConn(client, dstHost, dstPort, src, 0)
}

type flowTuple struct {
	srcIP   net.IP
	dstIP   net.IP
	srcPort uint16
	dstPort uint16
}

func tcpipAddrToIP(addr tcpip.Address) net.IP {
	switch addr.Len() {
	case 4:
		a := addr.As4()
		return net.IP(a[:])
	case 16:
		a := addr.As16()
		return net.IP(a[:])
	default:
		return nil
	}
}

var dnsBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 2048)
		return &buf
	},
}

// handleDNS answers a captured :53 UDP query using the shared resolver's
// backend (trusted upstream over the protect dialer). Ported from the deleted
// core/tun/dns.go, minus the AAAA-block (now driven by cfg.IPv6 at resolve
// time). Every failure path answers SERVFAIL — a silent drop makes clients
// hang on a black hole instead of retrying/falling back (audit B2).
func (b *netstackBridge) handleDNS(conn net.Conn) {
	defer func() {
		if rec := recover(); rec != nil {
			LogError("netstack: dns handler panic: %v", rec)
		}
		_ = conn.Close()
	}()

	ctx := b.dnsFlightContext()
	if ctx.Err() != nil {
		return
	}

	servfail := func(q *dns.Msg) {
		if ctx.Err() != nil {
			return
		}
		reply := new(dns.Msg)
		reply.SetRcode(q, dns.RcodeServerFailure)
		writeDNS(conn, reply)
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	bufPtr := dnsBufPool.Get().(*[]byte)
	n, err := conn.Read(*bufPtr)
	if err != nil {
		dnsBufPool.Put(bufPtr)
		return
	}
	msg := new(dns.Msg)
	unpackErr := msg.Unpack((*bufPtr)[:n])
	dnsBufPool.Put(bufPtr)
	if unpackErr != nil {
		servfail(msg)
		return
	}

	// AAAA blocking (restored from the deleted core/tun/dns.go): with the
	// engine v4-only, apps must not learn v6 addresses. The TUN carries a
	// v6 route whenever the service doesn't block them, and Android prefers
	// v6 destinations — every captured v6 flow then dials a GFW-blackholed
	// upstream through the proxy and dies (seen live: a carrier switchover
	// to an AAAA-answering DNS made google/hf unreachable while v4 worked).
	// Empty NOERROR = "name exists, no AAAA": the standard signal that makes
	// clients fall back to the A record.
	if len(msg.Question) > 0 && msg.Question[0].Qtype == dns.TypeAAAA &&
		(b.cfg == nil || !b.cfg.IPv6) {
		reply := new(dns.Msg)
		reply.SetReply(msg)
		writeDNS(conn, reply)
		return
	}

	// Suppress HTTPS (Type 65) and SVCB (Type 64) queries: installForwarders
	// rejects UDP :443 (QUIC) with ICMP Port Unreachable, so forwarding
	// HTTPS/SVCB answers advertising HTTP/3 only triggers doomed QUIC attempts
	// and uncached upstream lookups. Empty NOERROR tells clients no record
	// exists so they proceed directly over TCP.
	if len(msg.Question) > 0 &&
		(msg.Question[0].Qtype == dns.TypeHTTPS || msg.Question[0].Qtype == dns.TypeSVCB) {
		reply := new(dns.Msg)
		reply.SetReply(msg)
		reply.RecursionAvailable = true
		writeDNS(conn, reply)
		return
	}

	// Host override: a rules.GetHost hit short-circuits to the rule's IP.
	if b.rules != nil && len(msg.Question) > 0 {
		qName := strings.TrimSuffix(msg.Question[0].Name, ".")
		if ipStr, ok := b.rules.GetHost(qName); ok {
			if ip := net.ParseIP(ipStr); ip != nil && msg.Question[0].Qtype == dns.TypeA {
				reply := new(dns.Msg)
				reply.SetReply(msg)
				if ip4 := ip.To4(); ip4 != nil {
					reply.Answer = []dns.RR{&dns.A{
						Hdr: dns.RR_Header{
							Name:   msg.Question[0].Name,
							Rrtype: dns.TypeA,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						A: ip4,
					}}
				}
				writeDNS(conn, reply)
				return
			}
		}
	}

	if b.resolver == nil {
		servfail(msg)
		return
	}

	// Route single-question A and AAAA lookups through the shared Resolver
	// cache and singleflight group to avoid redundant upstream exchanges.
	if len(msg.Question) == 1 && (msg.Question[0].Qtype == dns.TypeA || msg.Question[0].Qtype == dns.TypeAAAA) {
		q := msg.Question[0]
		qName := strings.TrimSuffix(q.Name, ".")
		ipStr, ttl, rcode, err := b.resolver.LookupRecord(ctx, qName, q.Qtype)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			LogWarn("netstack: dns lookup failed for %s: %v", qnameOf(msg), err)
			servfail(msg)
			return
		}
		if ctx.Err() != nil {
			return
		}
		reply := new(dns.Msg)
		reply.SetReply(msg)
		reply.RecursionAvailable = true
		reply.Rcode = rcode
		if rcode == dns.RcodeSuccess && ipStr != "" {
			if ip := net.ParseIP(ipStr); ip != nil {
				switch q.Qtype {
				case dns.TypeA:
					if ip4 := ip.To4(); ip4 != nil {
						reply.Answer = []dns.RR{&dns.A{
							Hdr: dns.RR_Header{
								Name:   q.Name,
								Rrtype: dns.TypeA,
								Class:  dns.ClassINET,
								Ttl:    ttl,
							},
							A: ip4,
						}}
					}
				case dns.TypeAAAA:
					if ip16 := ip.To16(); ip16 != nil && ip.To4() == nil {
						reply.Answer = []dns.RR{&dns.AAAA{
							Hdr: dns.RR_Header{
								Name:   q.Name,
								Rrtype: dns.TypeAAAA,
								Class:  dns.ClassINET,
								Ttl:    ttl,
							},
							AAAA: ip16,
						}}
					}
				}
			}
		}
		writeDNS(conn, reply)
		return
	}

	// Route single-question ClassINET non-A/AAAA queries through the shared
	// Resolver message cache and singleflight group.
	if len(msg.Question) == 1 && msg.Question[0].Qclass == dns.ClassINET {
		reply, err := b.resolver.ExchangeCached(ctx, msg)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			LogWarn("netstack: dns exchange failed for %s: %v", qnameOf(msg), err)
			servfail(msg)
			return
		}
		if ctx.Err() != nil {
			return
		}
		if reply == nil {
			servfail(msg)
			return
		}
		writeDNS(conn, reply)
		return
	}

	// Fall back to context-aware backend exchange for malformed, multi-question,
	// or non-IN queries. stdBackend already handles staggered hedging, upstream
	// failover, and ctx cancellation.
	reply, _, err := b.resolver.ExchangeContext(ctx, msg)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		LogWarn("netstack: dns exchange failed for %s: %v", qnameOf(msg), err)
		servfail(msg)
		return
	}
	if ctx.Err() != nil {
		return
	}
	if reply == nil {
		servfail(msg)
		return
	}
	writeDNS(conn, reply)
}

// qnameOf extracts the first question name for logging; safe on any msg.
func qnameOf(msg *dns.Msg) string {
	if len(msg.Question) > 0 {
		return msg.Question[0].Name
	}
	return "?"
}

func writeDNS(conn net.Conn, msg *dns.Msg) {
	bufPtr := dnsBufPool.Get().(*[]byte)
	defer dnsBufPool.Put(bufPtr)
	data, err := msg.PackBuffer(*bufPtr)
	if err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write(data)
}

// Run pumps packets between the TUN file and the gVisor stack until Close is
// called. It returns the fatal reason when the bridge died on its own (TUN
// read/write error — see fatal()), and nil when it was closed externally
// (StopEngine). The engine goroutine maps a non-nil return onto OnEngineError.
func (b *netstackBridge) Run() error {
	go b.readLoop()
	go b.writeLoop()
	<-b.done
	b.mu.Lock()
	reason := b.fatalReason
	b.mu.Unlock()
	if reason != "" {
		return fmt.Errorf("%s", reason)
	}
	return nil
}

// fatal records why the bridge died and closes it. Errors reaching this path
// mean the engine cannot continue (the TUN is gone or rejects our packets), so
// the reason must reach the UI — the old code logged at DEBUG and returned nil
// from Run, i.e. an engine that died with the notification still ACTIVE.
func (b *netstackBridge) fatal(format string, args ...any) {
	reason := fmt.Sprintf(format, args...)
	LogError("netstack: fatal: %s", reason)
	b.mu.Lock()
	if b.fatalReason == "" && !b.closed {
		b.fatalReason = reason
	}
	b.mu.Unlock()
	_ = b.Close() // idempotent; unblocks Run
}

// readLoop pulls raw IP packets off the TUN file and injects them into gVisor.
func (b *netstackBridge) readLoop() {
	defer b.Close()
	buf := make([]byte, 65536+14)
	for {
		n, err := b.f.Read(buf)
		if err != nil {
			if b.isClosed() {
				// Expected teardown: StopEngine closed us (and/or the host
				// closed the fd) — not an engine death.
				LogDebug("netstack: tun read ended: %v", err)
				return
			}
			b.fatal("tun read failed: %v", err)
			return
		}
		if n == 0 {
			continue
		}
		ver := header.IPVersion(buf)
		var proto tcpip.NetworkProtocolNumber
		switch ver {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		v := buffer.NewViewWithData(buf[:n])
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithView(v)})
		b.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
}

func packetBytes(pkt *stack.PacketBuffer, scratch []byte) ([]byte, []byte) {
	vl, offset := pkt.AsViewList()
	v := vl.Front()
	for v != nil && offset >= v.Size() {
		offset -= v.Size()
		v = v.Next()
	}
	if v == nil {
		return nil, scratch
	}
	first := v.AsSlice()[offset:]
	next := v.Next()
	for next != nil && next.Size() == 0 {
		next = next.Next()
	}
	if next == nil {
		return first, scratch
	}
	total := pkt.Size()
	if len(scratch) < total {
		scratch = make([]byte, total)
	}
	n := copy(scratch, first)
	for ; next != nil; next = next.Next() {
		if next.Size() == 0 {
			continue
		}
		n += copy(scratch[n:], next.AsSlice())
	}
	return scratch[:n], scratch
}

// writeLoop emits gVisor's outbound packets back to the TUN file.
func (b *netstackBridge) writeLoop() {
	defer b.Close()
	ctx := context.Background()
	scratch := make([]byte, 65536+14)
	for {
		pkt := b.ep.ReadContext(ctx)
		if pkt == nil {
			if b.isClosed() {
				return
			}
			continue
		}
		var data []byte
		data, scratch = packetBytes(pkt, scratch)
		var writeErr error
		if len(data) > 0 {
			_, writeErr = b.f.Write(data)
		}
		// DecRef MUST happen after b.f.Write completes because single-slice
		// packets alias pkt's backing memory directly.
		pkt.DecRef()
		if writeErr != nil {
			if b.isClosed() {
				LogDebug("netstack: tun write ended: %v", writeErr)
				return
			}
			// E.g. an oversized packet against a smaller VpnService MTU
			// (audit B3): every subsequent write would fail too.
			b.fatal("tun write failed: %v", writeErr)
			return
		}
	}
}

// Close stops the pumps and the gVisor stack. Idempotent. Whether this was an
// external stop or our own fatal path is distinguishable via fatalReason, which
// only fatal() sets — Close itself never marks the death.
func (b *netstackBridge) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	if b.cancel != nil {
		b.cancel()
	}
	if b.done != nil {
		close(b.done)
	}
	stk := b.stk
	ep := b.ep
	b.mu.Unlock()

	b.dnsEpochMu.Lock()
	dnsCancel := b.dnsEpochCancel
	b.dnsEpochCancel = nil
	b.dnsEpochMu.Unlock()
	if dnsCancel != nil {
		dnsCancel()
	}

	if stk != nil {
		stk.Close()
	}
	if ep != nil {
		ep.Close()
	}
	// Close our Dup'd TUN fd (see newTunFile). Unblocks a blocked Read in
	// readLoop. Idempotent at this layer: a second Close returns above.
	//
	// b.f is deliberately NOT nilled here. It is immutable after
	// construction, so the pumps' unlocked b.f.Read/b.f.Write calls can never
	// see nil — nilling it raced a writeLoop holding a packet mid-flight
	// (b.f nilled between its ReadContext return and its Write) and crashed
	// the whole process with a nil-interface SIGSEGV at the Write. A closed
	// *os.File only ever returns ErrClosed from these calls, never panics,
	// and both pumps check isClosed() on that error path and exit.
	if b.f != nil {
		_ = b.f.Close()
	}
	return nil
}

func (b *netstackBridge) isClosed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
}
