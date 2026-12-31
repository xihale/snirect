package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	coreconfig "github.com/xihale/snirect/internal/config"
	coredns "github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type noopTunFile struct {
	mu     sync.Mutex
	closed bool
	ch     chan struct{}
}

func newNoopTunFile() *noopTunFile {
	return &noopTunFile{ch: make(chan struct{})}
}

func (f *noopTunFile) Read(p []byte) (int, error) {
	<-f.ch
	return 0, io.EOF
}

func (f *noopTunFile) Write(p []byte) (int, error) {
	return len(p), nil
}

func (f *noopTunFile) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		close(f.ch)
	}
	return nil
}

type staticProxyResolver struct {
	ip string
}

func (r *staticProxyResolver) Resolve(ctx context.Context, host string, clientIP net.IP) (string, error) {
	if r.ip != "" {
		return r.ip, nil
	}
	return host, nil
}
func (r *staticProxyResolver) Invalidate(host string) {}
func (r *staticProxyResolver) Close() error           { return nil }

func TestBuildCoreConfig_MobileSizing(t *testing.T) {
	cfg := buildCoreConfig(&Config{
		NameServers: []string{"1.1.1.1:53"},
		CheckHN:     true,
		EnableIPv6:  false,
	})
	if cfg.Limit.DNSCacheSize != androidDNSCacheSize {
		t.Fatalf("DNSCacheSize = %d, want %d", cfg.Limit.DNSCacheSize, androidDNSCacheSize)
	}
	if cfg.Server.BufferSize != androidBufferSize {
		t.Fatalf("Server.BufferSize = %d, want %d", cfg.Server.BufferSize, androidBufferSize)
	}
	if cfg.Server.BufferSize != 16384 {
		t.Fatalf("Server.BufferSize = %d, want 16384", cfg.Server.BufferSize)
	}
}

func TestNewAndroidProxyServer_MobileSizingAndCallbacks(t *testing.T) {
	cfg := buildCoreConfig(&Config{NameServers: []string{"1.1.1.1:53"}})
	srv := newAndroidProxyServer(cfg, rules.NewRules(), nil, &staticProxyResolver{}, &net.Dialer{Timeout: 5 * time.Second}, nil)

	if got := srv.SessionCacheSize(); got != androidSessionCacheSize {
		t.Fatalf("SessionCacheSize = %d, want %d", got, androidSessionCacheSize)
	}
	if got := srv.CertVerifyCacheSize(); got != androidCertCacheSize {
		t.Fatalf("CertVerifyCacheSize = %d, want %d", got, androidCertCacheSize)
	}
	if got := srv.IdleTimeout(); got != androidIdleTimeout {
		t.Fatalf("IdleTimeout = %v, want %v", got, androidIdleTimeout)
	}
	if srv.OnClientCertReject == nil {
		t.Fatal("expected OnClientCertReject callback to be wired")
	}
}

func TestInstallForwarders_AndroidTCPBounds(t *testing.T) {
	if androidTCPReceiveWindow <= 0 || androidTCPReceiveWindow != 256*1024 {
		t.Fatalf("androidTCPReceiveWindow = %d, want %d", androidTCPReceiveWindow, 256*1024)
	}
	if androidTCPMaxInFlight <= 0 || androidTCPMaxInFlight != 256 {
		t.Fatalf("androidTCPMaxInFlight = %d, want %d", androidTCPMaxInFlight, 256)
	}

	coreCfg := buildCoreConfig(&Config{NameServers: []string{"1.1.1.1:53"}})
	srv := proxy.NewProxyServer(coreCfg, rules.NewRules(), nil, &staticProxyResolver{})
	b, err := newNetstackBridge(newNoopTunFile(), srv, 1500, coreCfg, nil, rules.NewRules())
	if err != nil {
		t.Fatalf("newNetstackBridge: %v", err)
	}
	defer func() { _ = b.Close() }()

	// Inject a valid IPv4 TCP SYN and verify gVisor's TCP forwarder replies with SYN-ACK.
	srcIP := [4]byte{10, 0, 0, 1}
	dstIP := [4]byte{93, 184, 216, 34}
	totalLen := header.IPv4MinimumSize + header.TCPMinimumSize
	raw := make([]byte, totalLen)

	ip := header.IPv4(raw[:header.IPv4MinimumSize])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(srcIP),
		DstAddr:     tcpip.AddrFrom4(dstIP),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	tcpHdr := header.TCP(raw[header.IPv4MinimumSize:])
	tcpHdr.Encode(&header.TCPFields{
		SrcPort:    49152,
		DstPort:    443,
		SeqNum:     1000,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), header.TCPMinimumSize)
	tcpHdr.SetChecksum(^tcpHdr.CalculateChecksum(xsum))

	injectPacket(b, raw)

	out := readOutboundPacket(t, b, time.Second)
	if out == nil {
		t.Fatal("expected SYN-ACK reply from gVisor TCP forwarder, got none")
	}
	if header.IPVersion(out) != 4 {
		t.Fatalf("expected IPv4 SYN-ACK, got version %d", header.IPVersion(out))
	}
	outIP := header.IPv4(out)
	if outIP.TransportProtocol() != header.TCPProtocolNumber {
		t.Fatalf("expected TCP reply, got protocol %d", outIP.TransportProtocol())
	}
	outTCP := header.TCP(outIP.Payload())
	if wantFlags := header.TCPFlagSyn | header.TCPFlagAck; outTCP.Flags()&wantFlags != wantFlags {
		t.Fatalf("expected SYN-ACK flags (0x%x), got 0x%x", wantFlags, outTCP.Flags())
	}
}

func TestHandleTCPFlow_DirectInProcessHandoffAndTeardown(t *testing.T) {
	// Start an echo upstream server. The ProxyServer has NO local listener
	// (Listen/Serve are never called), proving traffic flows directly in process
	// without dialing 127.0.0.1 or writing an HTTP CONNECT request.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()

	received := make(chan []byte, 1)
	go func() {
		c, err := upLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err == nil && n > 0 {
			received <- append([]byte(nil), buf[:n]...)
			_, _ = c.Write([]byte("PONG:" + string(buf[:n])))
		}
		// Keep connection open until peer/Shutdown closes it.
		_, _ = io.Copy(io.Discard, c)
	}()

	upAddr := upLn.Addr().(*net.TCPAddr)
	coreCfg := buildCoreConfig(&Config{NameServers: []string{"1.1.1.1:53"}})
	srv := newAndroidProxyServer(coreCfg, rules.NewRules(), nil, &staticProxyResolver{ip: "127.0.0.1"}, &net.Dialer{Timeout: 5 * time.Second}, nil)

	b, err := newNetstackBridge(newNoopTunFile(), srv, 1500, coreCfg, nil, rules.NewRules())
	if err != nil {
		t.Fatalf("newNetstackBridge: %v", err)
	}

	beforeG := runtime.NumGoroutine()

	clientSide, bridgeSide := net.Pipe()
	defer clientSide.Close()

	flow := flowTuple{
		srcIP:   net.IPv4(10, 0, 0, 1).To4(),
		dstIP:   net.IPv4(127, 0, 0, 1).To4(),
		srcPort: 45678,
		dstPort: uint16(upAddr.Port),
	}

	flowDone := make(chan struct{})
	go func() {
		defer close(flowDone)
		b.handleTCPFlow(bridgeSide, flow)
	}()

	const msg = "RAW-CLIENT-PAYLOAD"
	if _, err := clientSide.Write([]byte(msg)); err != nil {
		t.Fatalf("client write: %v", err)
	}

	select {
	case got := <-received:
		if string(got) != msg {
			t.Fatalf("upstream received %q, want %q (must not contain CONNECT framing)", string(got), msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive payload")
	}

	reply := make([]byte, len("PONG:"+msg))
	if _, err := io.ReadFull(clientSide, reply); err != nil {
		t.Fatalf("client read reply: %v", err)
	}
	if string(reply) != "PONG:"+msg {
		t.Fatalf("client received %q, want %q", string(reply), "PONG:"+msg)
	}

	// Teardown (Close bridge + Shutdown proxyServer) must close the active
	// in-process flow promptly without hanging or leaking goroutines.
	_ = b.Close()
	sdCtx, sdCancel := context.WithTimeout(context.Background(), time.Second)
	defer sdCancel()
	if err := srv.Shutdown(sdCtx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}

	select {
	case <-flowDone:
	case <-time.After(time.Second):
		t.Fatal("in-process TCP flow did not exit after Shutdown")
	}

	// Give runtime a brief moment to reap finished goroutines.
	deadline := time.Now().Add(time.Second)
	for runtime.NumGoroutine() > beforeG+4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if afterG := runtime.NumGoroutine(); afterG > beforeG+4 {
		t.Fatalf("possible goroutine leak after teardown: before=%d, after=%d", beforeG, afterG)
	}
}

// buildIPv4UDPPacket constructs a valid IPv4+UDP packet with correct checksums.
func buildIPv4UDPPacket(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := header.UDPMinimumSize + len(payload)
	totalLen := header.IPv4MinimumSize + udpLen
	pkt := make([]byte, totalLen)

	ip := header.IPv4(pkt[:header.IPv4MinimumSize])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(srcIP),
		DstAddr:     tcpip.AddrFrom4(dstIP),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	u := header.UDP(pkt[header.IPv4MinimumSize:])
	u.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(udpLen),
	})
	copy(pkt[header.IPv4MinimumSize+header.UDPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(udpLen))
	xsum = checksum.Checksum(payload, xsum)
	u.SetChecksum(^u.CalculateChecksum(xsum))
	return pkt
}

// buildIPv6UDPPacket constructs a valid IPv6+UDP packet with correct checksum.
func buildIPv6UDPPacket(srcIP, dstIP [16]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := header.UDPMinimumSize + len(payload)
	totalLen := header.IPv6MinimumSize + udpLen
	pkt := make([]byte, totalLen)

	ip := header.IPv6(pkt[:header.IPv6MinimumSize])
	ip.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(udpLen),
		TransportProtocol: header.UDPProtocolNumber,
		HopLimit:          64,
		SrcAddr:           tcpip.AddrFrom16(srcIP),
		DstAddr:           tcpip.AddrFrom16(dstIP),
	})

	u := header.UDP(pkt[header.IPv6MinimumSize:])
	u.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(udpLen),
	})
	copy(pkt[header.IPv6MinimumSize+header.UDPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(udpLen))
	xsum = checksum.Checksum(payload, xsum)
	u.SetChecksum(^u.CalculateChecksum(xsum))
	return pkt
}

func injectPacket(b *netstackBridge, raw []byte) {
	var proto tcpip.NetworkProtocolNumber
	switch header.IPVersion(raw) {
	case 4:
		proto = header.IPv4ProtocolNumber
	case 6:
		proto = header.IPv6ProtocolNumber
	default:
		panic("invalid IP version")
	}
	v := buffer.NewViewWithData(raw)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithView(v)})
	b.ep.InjectInbound(proto, pkt)
	pkt.DecRef()
}

func readOutboundPacket(t *testing.T, b *netstackBridge, timeout time.Duration) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	pkt := b.ep.ReadContext(ctx)
	if pkt == nil {
		return nil
	}
	defer pkt.DecRef()
	tv := pkt.ToView()
	defer tv.Release()
	return append([]byte(nil), tv.AsSlice()...)
}

func TestUDP443_IPv4AndIPv6_ICMPPortUnreachableAndRateLimit(t *testing.T) {
	coreCfg := buildCoreConfig(&Config{NameServers: []string{"1.1.1.1:53"}, EnableIPv6: true})
	r := rules.NewRules()
	r.Hosts["example.com"] = "93.184.216.34"
	r.Init()

	srv := proxy.NewProxyServer(coreCfg, r, nil, &staticProxyResolver{})
	b, err := newNetstackBridge(newNoopTunFile(), srv, 1500, coreCfg, nil, r)
	if err != nil {
		t.Fatalf("newNetstackBridge: %v", err)
	}
	defer b.Close()

	// Use a deterministic clock with burst=2, rate=1/s to verify rate limiting cleanly.
	var nowMu sync.Mutex
	curTime := time.Unix(1_700_000_000, 0)
	fakeNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		curTime = curTime.Add(d)
		nowMu.Unlock()
	}
	b.quicRejectLimiter = newICMPRateLimiter(1, 2, fakeNow)

	// 1. IPv4 UDP :443 -> valid ICMPv4 Destination Unreachable (Type 3) / Port Unreachable (Code 3).
	v4Src := [4]byte{10, 0, 0, 1}
	v4Dst := [4]byte{1, 1, 1, 1}
	injectPacket(b, buildIPv4UDPPacket(v4Src, v4Dst, 50443, 443, []byte("QUIC-INITIAL-V4")))

	outV4 := readOutboundPacket(t, b, time.Second)
	if outV4 == nil {
		t.Fatal("expected ICMPv4 Port Unreachable reply for IPv4 UDP :443, got none")
	}
	if header.IPVersion(outV4) != 4 {
		t.Fatalf("expected IPv4 reply, got version %d", header.IPVersion(outV4))
	}
	ip4 := header.IPv4(outV4)
	if !ip4.IsChecksumValid() {
		t.Fatal("ICMPv4 reply has invalid IPv4 header checksum")
	}
	if ip4.TransportProtocol() != header.ICMPv4ProtocolNumber {
		t.Fatalf("expected ICMPv4 protocol (%d), got %d", header.ICMPv4ProtocolNumber, ip4.TransportProtocol())
	}
	if ip4.SourceAddress() != tcpip.AddrFrom4(v4Dst) || ip4.DestinationAddress() != tcpip.AddrFrom4(v4Src) {
		t.Fatalf("unexpected ICMPv4 src/dst: %s -> %s", ip4.SourceAddress(), ip4.DestinationAddress())
	}
	icmp4 := header.ICMPv4(ip4.Payload())
	if icmp4.Type() != header.ICMPv4DstUnreachable || icmp4.Code() != header.ICMPv4PortUnreachable {
		t.Fatalf("ICMPv4 type/code = %d/%d, want %d/%d", icmp4.Type(), icmp4.Code(), header.ICMPv4DstUnreachable, header.ICMPv4PortUnreachable)
	}
	if checksum.Checksum(icmp4, 0) != 0xffff {
		t.Fatal("ICMPv4 reply has invalid ICMP checksum")
	}

	// 2. IPv6 UDP :443 -> valid ICMPv6 Destination Unreachable (Type 1) / Port Unreachable (Code 4).
	v6Src := [16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	v6Dst := [16]byte{0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11}
	injectPacket(b, buildIPv6UDPPacket(v6Src, v6Dst, 50444, 443, []byte("QUIC-INITIAL-V6")))

	outV6 := readOutboundPacket(t, b, time.Second)
	if outV6 == nil {
		t.Fatal("expected ICMPv6 Port Unreachable reply for IPv6 UDP :443, got none")
	}
	if header.IPVersion(outV6) != 6 {
		t.Fatalf("expected IPv6 reply, got version %d", header.IPVersion(outV6))
	}
	ip6 := header.IPv6(outV6)
	if ip6.TransportProtocol() != header.ICMPv6ProtocolNumber {
		t.Fatalf("expected ICMPv6 protocol (%d), got %d", header.ICMPv6ProtocolNumber, ip6.TransportProtocol())
	}
	if ip6.SourceAddress() != tcpip.AddrFrom16(v6Dst) || ip6.DestinationAddress() != tcpip.AddrFrom16(v6Src) {
		t.Fatalf("unexpected ICMPv6 src/dst: %s -> %s", ip6.SourceAddress(), ip6.DestinationAddress())
	}
	icmp6 := header.ICMPv6(ip6.Payload())
	if icmp6.Type() != header.ICMPv6DstUnreachable || icmp6.Code() != header.ICMPv6PortUnreachable {
		t.Fatalf("ICMPv6 type/code = %d/%d, want %d/%d", icmp6.Type(), icmp6.Code(), header.ICMPv6DstUnreachable, header.ICMPv6PortUnreachable)
	}
	wantV6Sum := header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header:      icmp6,
		Src:         ip6.SourceAddress(),
		Dst:         ip6.DestinationAddress(),
		PayloadCsum: 0,
		PayloadLen:  0,
	})
	// Checksum over header+payload including pseudo-header must fold to 0xffff.
	pseudo := header.PseudoHeaderChecksum(header.ICMPv6ProtocolNumber, ip6.SourceAddress(), ip6.DestinationAddress(), uint16(len(icmp6)))
	if checksum.Checksum(icmp6, pseudo) != 0xffff {
		t.Fatalf("ICMPv6 reply has invalid checksum (got=0x%x, expected calc=0x%x)", icmp6.Checksum(), wantV6Sum)
	}

	// 3. Burst of 2 is now exhausted -> 3rd UDP :443 packet must be rate-limited (no ICMP reply).
	injectPacket(b, buildIPv4UDPPacket(v4Src, v4Dst, 50445, 443, []byte("QUIC-FLOOD")))
	if out := readOutboundPacket(t, b, 100*time.Millisecond); out != nil {
		t.Fatalf("expected rate-limited UDP :443 to be dropped, got %d-byte reply", len(out))
	}

	// 4. Advance clock by 1s -> token refills, next UDP :443 receives ICMP again.
	advance(time.Second)
	injectPacket(b, buildIPv4UDPPacket(v4Src, v4Dst, 50446, 443, []byte("QUIC-AFTER-REFILL")))
	if out := readOutboundPacket(t, b, time.Second); out == nil {
		t.Fatal("expected ICMPv4 reply after rate limiter refill, got none")
	}

	// 5. Non-53, non-443 UDP packet (e.g. port 1234) is silently dropped (no ICMP).
	advance(5 * time.Second)
	injectPacket(b, buildIPv4UDPPacket(v4Src, v4Dst, 50999, 1234, []byte("NON-QUIC-UDP")))
	if out := readOutboundPacket(t, b, 100*time.Millisecond); out != nil {
		t.Fatalf("expected non-443/non-53 UDP to be silently dropped, got %d-byte reply", len(out))
	}

	// 6. UDP :53 still resolves DNS through handleDNS!
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	wireQ, err := q.Pack()
	if err != nil {
		t.Fatalf("pack DNS query: %v", err)
	}
	injectPacket(b, buildIPv4UDPPacket(v4Src, [4]byte{8, 8, 8, 8}, 53001, 53, wireQ))

	outDNS := readOutboundPacket(t, b, time.Second)
	if outDNS == nil {
		t.Fatal("expected DNS UDP reply on port 53, got none")
	}
	dnsIP := header.IPv4(outDNS)
	if dnsIP.TransportProtocol() != header.UDPProtocolNumber {
		t.Fatalf("expected UDP reply for DNS, got proto %d", dnsIP.TransportProtocol())
	}
	dnsUDP := header.UDP(dnsIP.Payload())
	if dnsUDP.SourcePort() != 53 || dnsUDP.DestinationPort() != 53001 {
		t.Fatalf("unexpected DNS UDP ports: %d -> %d", dnsUDP.SourcePort(), dnsUDP.DestinationPort())
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(dnsUDP.Payload()); err != nil {
		t.Fatalf("unpack DNS reply: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("unexpected DNS reply: rcode=%d answers=%d", resp.Rcode, len(resp.Answer))
	}
	aRec, ok := resp.Answer[0].(*dns.A)
	if !ok || !aRec.A.Equal(net.IPv4(93, 184, 216, 34)) {
		t.Fatalf("unexpected DNS A record: %+v (id=%d)", resp.Answer[0], binary.BigEndian.Uint16(wireQ[:2]))
	}
}

func TestPacketBytes_MultiSliceMatchesToView(t *testing.T) {
	part1 := []byte{0x45, 0x00, 0x00, 0x3c, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 10, 0, 0, 2, 1, 2, 3, 4}
	part2 := []byte{0x04, 0xd2, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0x00, 0, 0, 0, 0}
	part3 := []byte("hello-gvisor-multi-view-payload-chunk-A")
	part4 := []byte("-and-chunk-B-0123456789")

	payloadBuf := buffer.MakeWithData(append([]byte(nil), part3...))
	payloadBuf.Append(buffer.NewViewWithData(part4))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: len(part1) + len(part2),
		Payload:            payloadBuf,
	})
	defer pkt.DecRef()

	copy(pkt.TransportHeader().Push(len(part2)), part2)
	copy(pkt.NetworkHeader().Push(len(part1)), part1)

	tv := pkt.ToView()
	defer tv.Release()
	want := tv.AsSlice()

	// Normal scratch capacity.
	scratch := make([]byte, 65536+14)
	got, scratchOut := packetBytes(pkt, scratch)
	if !bytes.Equal(got, want) {
		t.Fatalf("multi-slice mismatch: got %x, want %x", got, want)
	}
	if len(scratchOut) != len(scratch) {
		t.Fatalf("unexpected scratch growth: got %d, want %d", len(scratchOut), len(scratch))
	}

	// Undersized scratch grows cleanly without truncating.
	smallScratch := make([]byte, 8)
	gotGrown, grownOut := packetBytes(pkt, smallScratch)
	if !bytes.Equal(gotGrown, want) {
		t.Fatalf("grown multi-slice mismatch: got %x, want %x", gotGrown, want)
	}
	if len(grownOut) < len(want) {
		t.Fatalf("scratch did not grow: len=%d < %d", len(grownOut), len(want))
	}

	// Single-slice packet returns the slice directly without copying into scratch.
	single := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData([]byte("single-slice-packet")),
	})
	defer single.DecRef()
	for i := range scratch[:32] {
		scratch[i] = 0xAA
	}
	gotSingle, _ := packetBytes(single, scratch)
	if string(gotSingle) != "single-slice-packet" {
		t.Fatalf("single-slice got %q", string(gotSingle))
	}
	if scratch[0] != 0xAA {
		t.Fatalf("single-slice unexpectedly wrote into scratch")
	}

	// Empty packet (no views at all).
	empty := stack.NewPacketBuffer(stack.PacketBufferOptions{})
	defer empty.DecRef()
	if gotEmpty, _ := packetBytes(empty, scratch); len(gotEmpty) != 0 {
		t.Fatalf("empty packet got %d bytes, want 0", len(gotEmpty))
	}

	// Reserved header bytes with nothing pushed and no payload (offset == view size).
	emptyReserved := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: 64,
	})
	defer emptyReserved.DecRef()
	if gotEmptyRes, _ := packetBytes(emptyReserved, scratch); len(gotEmptyRes) != 0 {
		t.Fatalf("empty reserved packet got %d bytes, want 0", len(gotEmptyRes))
	}

	// Reserved header bytes spanning the first view completely (offset >= first view size),
	// followed by a single payload view (zero-copy single-view return).
	resOnlyPayload := []byte("payload-after-unpushed-header")
	resSingle := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: 64,
		Payload:            buffer.MakeWithData(append([]byte(nil), resOnlyPayload...)),
	})
	defer resSingle.DecRef()
	scratch[0] = 0xBB
	gotResSingle, _ := packetBytes(resSingle, scratch)
	if !bytes.Equal(gotResSingle, resOnlyPayload) {
		t.Fatalf("reserved-offset single payload mismatch: got %q, want %q", gotResSingle, resOnlyPayload)
	}
	if scratch[0] != 0xBB {
		t.Fatalf("reserved-offset single payload unexpectedly wrote into scratch")
	}

	// Reserved header bytes spanning the first view completely, followed by multiple payload views.
	resMultiPayload := buffer.MakeWithData(append([]byte(nil), part3...))
	resMultiPayload.Append(buffer.NewViewWithData(part4))
	resMulti := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: 64,
		Payload:            resMultiPayload,
	})
	defer resMulti.DecRef()
	resMultiTV := resMulti.ToView()
	defer resMultiTV.Release()
	gotResMulti, _ := packetBytes(resMulti, scratch)
	if !bytes.Equal(gotResMulti, resMultiTV.AsSlice()) {
		t.Fatalf("reserved-offset multi payload mismatch: got %x, want %x", gotResMulti, resMultiTV.AsSlice())
	}

	// Trailing empty view after a single non-empty view stays zero-copy and matches payload.
	trailingEmptyPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData([]byte("single-with-trailing-empty")),
	})
	defer trailingEmptyPkt.DecRef()
	vl, _ := trailingEmptyPkt.AsViewList()
	emptyTail := buffer.NewView(0)
	vl.PushBack(emptyTail)
	scratch[0] = 0xCC
	gotTrailingEmpty, _ := packetBytes(trailingEmptyPkt, scratch)
	vl.Remove(emptyTail)
	emptyTail.Release()
	if string(gotTrailingEmpty) != "single-with-trailing-empty" {
		t.Fatalf("trailing empty view got %q", string(gotTrailingEmpty))
	}
	if scratch[0] != 0xCC {
		t.Fatalf("trailing empty view unexpectedly wrote into scratch")
	}
}

func TestPacketBytes_ZeroAllocs(t *testing.T) {
	scratch := make([]byte, 65536+14)

	single := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData([]byte("single-view-zero-alloc-packet")),
	})
	defer single.DecRef()

	var sink []byte
	singleAllocs := testing.AllocsPerRun(100, func() {
		sink, scratch = packetBytes(single, scratch)
	})
	if len(sink) != single.Size() {
		t.Fatalf("single-view len=%d, want %d", len(sink), single.Size())
	}
	if singleAllocs != 0 {
		t.Fatalf("single-view packetBytes allocated %.2f allocs/op, want 0", singleAllocs)
	}

	payloadBuf := buffer.MakeWithData(bytes.Repeat([]byte{'a'}, 512))
	payloadBuf.Append(buffer.NewViewWithData(bytes.Repeat([]byte{'b'}, 512)))
	multi := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: 40,
		Payload:            payloadBuf,
	})
	defer multi.DecRef()
	copy(multi.TransportHeader().Push(20), bytes.Repeat([]byte{'t'}, 20))
	copy(multi.NetworkHeader().Push(20), bytes.Repeat([]byte{'n'}, 20))

	multiAllocs := testing.AllocsPerRun(100, func() {
		sink, scratch = packetBytes(multi, scratch)
	})
	if len(sink) != multi.Size() {
		t.Fatalf("multi-view len=%d, want %d", len(sink), multi.Size())
	}
	if multiAllocs != 0 {
		t.Fatalf("multi-view packetBytes allocated %.2f allocs/op, want 0", multiAllocs)
	}
}

func BenchmarkPacketBytes(b *testing.B) {
	scratch := make([]byte, 65536+14)

	b.Run("SingleView", func(b *testing.B) {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(bytes.Repeat([]byte{'s'}, 1400)),
		})
		defer pkt.DecRef()
		var data []byte
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			data, scratch = packetBytes(pkt, scratch)
		}
		if len(data) != pkt.Size() {
			b.Fatalf("len=%d, want %d", len(data), pkt.Size())
		}
	})

	b.Run("MultiView", func(b *testing.B) {
		payloadBuf := buffer.MakeWithData(bytes.Repeat([]byte{'a'}, 700))
		payloadBuf.Append(buffer.NewViewWithData(bytes.Repeat([]byte{'b'}, 700)))
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: 40,
			Payload:            payloadBuf,
		})
		defer pkt.DecRef()
		copy(pkt.TransportHeader().Push(20), bytes.Repeat([]byte{'t'}, 20))
		copy(pkt.NetworkHeader().Push(20), bytes.Repeat([]byte{'n'}, 20))
		var data []byte
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			data, scratch = packetBytes(pkt, scratch)
		}
		if len(data) != pkt.Size() {
			b.Fatalf("len=%d, want %d", len(data), pkt.Size())
		}
	})
}

type captureDNSConn struct {
	req  []byte
	resp []byte
	read bool
}

func (c *captureDNSConn) Read(p []byte) (int, error) {
	if c.read {
		return 0, io.EOF
	}
	c.read = true
	return copy(p, c.req), nil
}

func (c *captureDNSConn) Write(p []byte) (int, error) {
	c.resp = append([]byte(nil), p...)
	return len(p), nil
}

func (c *captureDNSConn) Close() error                       { return nil }
func (c *captureDNSConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (c *captureDNSConn) RemoteAddr() net.Addr               { return &net.UDPAddr{} }
func (c *captureDNSConn) SetDeadline(t time.Time) error      { return nil }
func (c *captureDNSConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *captureDNSConn) SetWriteDeadline(t time.Time) error { return nil }

func TestHandleDNS_StaticHostOverrideAndAAAA(t *testing.T) {
	r := rules.NewRules()
	r.Hosts["example.com"] = "93.184.216.34"
	r.Init()
	bridge := &netstackBridge{rules: r}

	// TypeA static host override strips trailing dot and constructs direct &dns.A{}.
	qA := new(dns.Msg)
	qA.SetQuestion("example.com.", dns.TypeA)
	wireA, err := qA.Pack()
	if err != nil {
		t.Fatalf("pack A query: %v", err)
	}
	connA := &captureDNSConn{req: wireA}
	bridge.handleDNS(connA)
	respA := new(dns.Msg)
	if err := respA.Unpack(connA.resp); err != nil {
		t.Fatalf("unpack A reply: %v", err)
	}
	if respA.Rcode != dns.RcodeSuccess || len(respA.Answer) != 1 {
		t.Fatalf("A reply unexpected: rcode=%d answers=%d", respA.Rcode, len(respA.Answer))
	}
	aRec, ok := respA.Answer[0].(*dns.A)
	if !ok || !aRec.A.Equal(net.IPv4(93, 184, 216, 34)) || aRec.Hdr.Ttl != 300 || aRec.Hdr.Name != "example.com." {
		t.Fatalf("unexpected A record: %+v", respA.Answer[0])
	}

	// TypeAAAA when IPv6 disabled returns empty NOERROR.
	qAAAA := new(dns.Msg)
	qAAAA.SetQuestion("example.com.", dns.TypeAAAA)
	wireAAAA, err := qAAAA.Pack()
	if err != nil {
		t.Fatalf("pack AAAA query: %v", err)
	}
	connAAAA := &captureDNSConn{req: wireAAAA}
	bridge.handleDNS(connAAAA)
	respAAAA := new(dns.Msg)
	if err := respAAAA.Unpack(connAAAA.resp); err != nil {
		t.Fatalf("unpack AAAA reply: %v", err)
	}
	if respAAAA.Rcode != dns.RcodeSuccess || len(respAAAA.Answer) != 0 {
		t.Fatalf("AAAA reply unexpected: rcode=%d answers=%d", respAAAA.Rcode, len(respAAAA.Answer))
	}
}

type benchDNSConn struct {
	req  []byte
	read bool
}

func (c *benchDNSConn) Read(p []byte) (int, error) {
	if c.read {
		return 0, io.EOF
	}
	c.read = true
	n := copy(p, c.req)
	return n, nil
}

func (c *benchDNSConn) Write(p []byte) (int, error)        { return len(p), nil }
func (c *benchDNSConn) Close() error                       { return nil }
func (c *benchDNSConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (c *benchDNSConn) RemoteAddr() net.Addr               { return &net.UDPAddr{} }
func (c *benchDNSConn) SetDeadline(t time.Time) error      { return nil }
func (c *benchDNSConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *benchDNSConn) SetWriteDeadline(t time.Time) error { return nil }

func BenchmarkHandleDNS_StaticHostOverride(b *testing.B) {
	r := rules.NewRules()
	r.Hosts["example.com"] = "93.184.216.34"
	r.Init()

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	reqWire, err := q.Pack()
	if err != nil {
		b.Fatalf("pack query: %v", err)
	}

	bridge := &netstackBridge{rules: r}
	conn := &benchDNSConn{req: reqWire}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conn.read = false
		bridge.handleDNS(conn)
	}
}

func TestResolveCertRejectUID(t *testing.T) {
	type call struct {
		srcIP   string
		srcPort uint16
		dstIP   string
		dstPort uint16
	}
	var gotCalls []call
	prev := certRejectUIDLookup
	certRejectUIDLookup = func(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16) int {
		gotCalls = append(gotCalls, call{
			srcIP:   srcIP.String(),
			srcPort: srcPort,
			dstIP:   dstIP.String(),
			dstPort: dstPort,
		})
		return 10456
	}
	t.Cleanup(func() { certRejectUIDLookup = prev })

	// Already attributed UID passes through without querying netlink.
	if uid := resolveCertRejectUID(10999, "10.0.0.1:38428", "20.205.243.168"); uid != 10999 {
		t.Fatalf("existing uid: got %d, want 10999", uid)
	}
	if len(gotCalls) != 0 {
		t.Fatalf("expected 0 lookups when uid already set, got %d", len(gotCalls))
	}

	// IPv4 src and bare IPv4 host default to port 443.
	if uid := resolveCertRejectUID(0, "10.0.0.1:38428", "20.205.243.168"); uid != 10456 {
		t.Fatalf("ipv4 uid: got %d, want 10456", uid)
	}
	if len(gotCalls) != 1 || gotCalls[0] != (call{"10.0.0.1", 38428, "20.205.243.168", 443}) {
		t.Fatalf("unexpected ipv4 lookup args: %+v", gotCalls)
	}

	// Bracketed IPv6 src and bare IPv6 host.
	gotCalls = nil
	if uid := resolveCertRejectUID(0, "[fd00::1]:54321", "2001:db8::1"); uid != 10456 {
		t.Fatalf("ipv6 uid: got %d, want 10456", uid)
	}
	if len(gotCalls) != 1 || gotCalls[0] != (call{"fd00::1", 54321, "2001:db8::1", 443}) {
		t.Fatalf("unexpected ipv6 lookup args: %+v", gotCalls)
	}

	// Bracketed IPv6 host with explicit port.
	gotCalls = nil
	if uid := resolveCertRejectUID(0, "[fd00::1]:54321", "[2001:db8::1]:8443"); uid != 10456 {
		t.Fatalf("ipv6 host:port uid: got %d, want 10456", uid)
	}
	if len(gotCalls) != 1 || gotCalls[0] != (call{"fd00::1", 54321, "2001:db8::1", 8443}) {
		t.Fatalf("unexpected ipv6 host:port lookup args: %+v", gotCalls)
	}

	// Malformed or non-IP inputs return 0 without calling netlink.
	gotCalls = nil
	for _, tc := range []struct{ src, host string }{
		{"", "20.205.243.168"},
		{"10.0.0.1:38428", ""},
		{"10.0.0.1", "20.205.243.168"},
		{"10.0.0.1:0", "20.205.243.168"},
		{"10.0.0.1:70000", "20.205.243.168"},
		{"not-an-ip:38428", "20.205.243.168"},
		{"10.0.0.1:38428", "example.com"},
	} {
		if uid := resolveCertRejectUID(0, tc.src, tc.host); uid != 0 {
			t.Fatalf("resolveCertRejectUID(0, %q, %q) = %d, want 0", tc.src, tc.host, uid)
		}
	}
	if len(gotCalls) != 0 {
		t.Fatalf("expected 0 lookups for invalid inputs, got %+v", gotCalls)
	}
}

func startTestTCPDNSServer(t *testing.T, handler func(req *dns.Msg) *dns.Msg) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var count atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				dc := &dns.Conn{Conn: raw}
				var writeMu sync.Mutex
				var wg sync.WaitGroup
				defer func() {
					wg.Wait()
					_ = dc.Close()
				}()
				for {
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					count.Add(1)
					wg.Add(1)
					go func(r *dns.Msg) {
						defer wg.Done()
						resp := handler(r)
						if resp == nil {
							return
						}
						writeMu.Lock()
						_ = dc.WriteMsg(resp)
						writeMu.Unlock()
					}(req)
				}
			}(c)
		}
	}()
	return ln.Addr().String(), &count
}

func queryHandleDNS(t *testing.T, bridge *netstackBridge, name string, qtype uint16) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	wire, err := q.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	conn := &captureDNSConn{req: wire}
	bridge.handleDNS(conn)
	resp := new(dns.Msg)
	if err := resp.Unpack(conn.resp); err != nil {
		t.Fatalf("unpack reply: %v", err)
	}
	return resp
}

func TestHandleDNS_SharedCacheAndSingleflight(t *testing.T) {
	addr, upstreamCount := startTestTCPDNSServer(t, func(req *dns.Msg) *dns.Msg {
		// Brief delay so concurrent requests overlap in singleflight.
		time.Sleep(25 * time.Millisecond)
		resp := new(dns.Msg)
		resp.SetReply(req)
		if len(req.Question) == 0 {
			return resp
		}
		q := req.Question[0]
		switch q.Qtype {
		case dns.TypeA:
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 180},
				A:   net.IPv4(198, 51, 100, 42).To4(),
			})
		case dns.TypeAAAA:
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 240},
				AAAA: net.ParseIP("2001:db8::42"),
			})
		case dns.TypeTXT:
			resp.Answer = append(resp.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{"hello-txt"},
			})
		}
		return resp
	})

	cfg := &coreconfig.Config{
		IPv6: true,
		DNS: coreconfig.DNSConfig{
			Nameserver: []string{"tcp://" + addr},
		},
		Timeout: coreconfig.TimeoutConfig{DNS: 5},
	}
	resolver := coredns.NewResolver(cfg, nil)
	defer resolver.Close()

	bridge := &netstackBridge{
		cfg:      cfg,
		resolver: resolver,
	}

	// 1. Concurrent TypeA lookups coalesce through Resolver.lookupSF singleflight.
	const concurrent = 6
	var wg sync.WaitGroup
	wg.Add(concurrent)
	for i := 0; i < concurrent; i++ {
		go func() {
			defer wg.Done()
			resp := queryHandleDNS(t, bridge, "shared.example.com.", dns.TypeA)
			if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
				t.Errorf("concurrent A reply unexpected: rcode=%d answers=%d", resp.Rcode, len(resp.Answer))
				return
			}
			a, ok := resp.Answer[0].(*dns.A)
			if !ok || !a.A.Equal(net.IPv4(198, 51, 100, 42)) || a.Hdr.Ttl == 0 || a.Hdr.Ttl > 180 {
				t.Errorf("unexpected concurrent A record: %+v", resp.Answer[0])
			}
		}()
	}
	wg.Wait()

	if got := upstreamCount.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced upstream exchange for %d concurrent A queries, got %d", concurrent, got)
	}

	// 2. Repeated TypeA lookup hits Resolver cache with 0 additional upstream exchanges.
	respA2 := queryHandleDNS(t, bridge, "shared.example.com.", dns.TypeA)
	if respA2.Rcode != dns.RcodeSuccess || len(respA2.Answer) != 1 {
		t.Fatalf("cached A reply unexpected: rcode=%d answers=%d", respA2.Rcode, len(respA2.Answer))
	}
	if a := respA2.Answer[0].(*dns.A); a.Hdr.Ttl == 0 || a.Hdr.Ttl > 180 {
		t.Fatalf("expected remaining TTL in 1..180, got %d", a.Hdr.Ttl)
	}
	if got := upstreamCount.Load(); got != 1 {
		t.Fatalf("expected 0 extra upstream exchanges on cached A lookup, total=%d", got)
	}

	// 3. Repeated TypeAAAA lookups (with IPv6 enabled) hit Resolver cache.
	respAAAA1 := queryHandleDNS(t, bridge, "v6.example.com.", dns.TypeAAAA)
	if respAAAA1.Rcode != dns.RcodeSuccess || len(respAAAA1.Answer) != 1 {
		t.Fatalf("first AAAA reply unexpected: rcode=%d answers=%d", respAAAA1.Rcode, len(respAAAA1.Answer))
	}
	if aaaa, ok := respAAAA1.Answer[0].(*dns.AAAA); !ok || !aaaa.AAAA.Equal(net.ParseIP("2001:db8::42")) || aaaa.Hdr.Ttl == 0 || aaaa.Hdr.Ttl > 240 {
		t.Fatalf("unexpected AAAA record: %+v", respAAAA1.Answer[0])
	}
	respAAAA2 := queryHandleDNS(t, bridge, "v6.example.com.", dns.TypeAAAA)
	if respAAAA2.Rcode != dns.RcodeSuccess || len(respAAAA2.Answer) != 1 {
		t.Fatalf("cached AAAA reply unexpected: rcode=%d answers=%d", respAAAA2.Rcode, len(respAAAA2.Answer))
	}
	if got := upstreamCount.Load(); got != 2 {
		t.Fatalf("expected 2 total upstream exchanges (1 A + 1 AAAA), got %d", got)
	}

	// 4. Non-A/AAAA record types fall back to Backend().Exchange.
	respTXT := queryHandleDNS(t, bridge, "txt.example.com.", dns.TypeTXT)
	if respTXT.Rcode != dns.RcodeSuccess || len(respTXT.Answer) != 1 {
		t.Fatalf("TXT reply unexpected: rcode=%d answers=%d", respTXT.Rcode, len(respTXT.Answer))
	}
	if txt, ok := respTXT.Answer[0].(*dns.TXT); !ok || len(txt.Txt) != 1 || txt.Txt[0] != "hello-txt" {
		t.Fatalf("unexpected TXT record: %+v", respTXT.Answer[0])
	}
	if got := upstreamCount.Load(); got != 3 {
		t.Fatalf("expected 3 total upstream exchanges after TXT fallback, got %d", got)
	}
}

func TestHandleDNS_FailureReturnsServfailWithoutRetry(t *testing.T) {
	addr, upstreamCount := startTestTCPDNSServer(t, func(req *dns.Msg) *dns.Msg {
		// Return SERVFAIL to simulate hard upstream failure.
		resp := new(dns.Msg)
		resp.SetRcode(req, dns.RcodeServerFailure)
		return resp
	})

	cfg := &coreconfig.Config{
		DNS: coreconfig.DNSConfig{
			Nameserver: []string{"tcp://" + addr},
		},
		Timeout: coreconfig.TimeoutConfig{DNS: 5},
	}
	resolver := coredns.NewResolver(cfg, nil)
	defer resolver.Close()

	bridge := &netstackBridge{
		cfg:      cfg,
		resolver: resolver,
	}

	start := time.Now()
	resp := queryHandleDNS(t, bridge, "fail.example.com.", dns.TypeA)
	elapsed := time.Since(start)
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL, got rcode=%d", resp.Rcode)
	}
	if elapsed >= 90*time.Millisecond {
		t.Fatalf("expected SERVFAIL without 100ms retry sleep, took %v", elapsed)
	}
	if got := upstreamCount.Load(); got != 1 {
		t.Fatalf("expected 1 upstream attempt without blind retry, got %d", got)
	}
}

func TestHandleDNS_SuppressesHTTPSAndSVCB(t *testing.T) {
	addr, upstreamCount := startTestTCPDNSServer(t, func(req *dns.Msg) *dns.Msg {
		resp := new(dns.Msg)
		resp.SetReply(req)
		return resp
	})

	for _, ipv6 := range []bool{false, true} {
		cfg := &coreconfig.Config{
			IPv6: ipv6,
			DNS: coreconfig.DNSConfig{
				Nameserver: []string{"tcp://" + addr},
			},
			Timeout: coreconfig.TimeoutConfig{DNS: 5},
		}
		resolver := coredns.NewResolver(cfg, nil)
		defer resolver.Close()

		bridge := &netstackBridge{
			cfg:      cfg,
			resolver: resolver,
		}

		for _, qtype := range []uint16{dns.TypeHTTPS, dns.TypeSVCB} {
			resp := queryHandleDNS(t, bridge, "quic.example.com.", qtype)
			if resp.Rcode != dns.RcodeSuccess {
				t.Fatalf("ipv6=%v qtype=%d: expected NOERROR, got rcode=%d", ipv6, qtype, resp.Rcode)
			}
			if !resp.RecursionAvailable {
				t.Fatalf("ipv6=%v qtype=%d: expected RecursionAvailable=true", ipv6, qtype)
			}
			if len(resp.Answer) != 0 {
				t.Fatalf("ipv6=%v qtype=%d: expected empty Answer, got %d records", ipv6, qtype, len(resp.Answer))
			}
		}
	}

	if got := upstreamCount.Load(); got != 0 {
		t.Fatalf("expected 0 upstream exchanges for suppressed HTTPS/SVCB queries, got %d", got)
	}
}

func TestHandleDNS_NonAAAAACacheSingleflightAndFlush(t *testing.T) {
	addr, upstreamCount := startTestTCPDNSServer(t, func(req *dns.Msg) *dns.Msg {
		time.Sleep(25 * time.Millisecond)
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.RecursionAvailable = true
		if len(req.Question) > 0 && req.Question[0].Qtype == dns.TypeTXT {
			resp.Answer = append(resp.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 120},
				Txt: []string{"cached-txt"},
			})
		}
		return resp
	})

	cfg := &coreconfig.Config{
		DNS: coreconfig.DNSConfig{
			Nameserver: []string{"tcp://" + addr},
		},
		Timeout: coreconfig.TimeoutConfig{DNS: 5},
	}
	resolver := coredns.NewResolver(cfg, nil)
	defer resolver.Close()

	bridge := &netstackBridge{
		cfg:      cfg,
		resolver: resolver,
	}

	// Concurrent TXT queries coalesce via singleflight.
	const concurrent = 6
	var wg sync.WaitGroup
	wg.Add(concurrent)
	for i := 0; i < concurrent; i++ {
		go func() {
			defer wg.Done()
			resp := queryHandleDNS(t, bridge, "txt-sf.example.com.", dns.TypeTXT)
			if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
				t.Errorf("concurrent TXT reply unexpected: rcode=%d answers=%d", resp.Rcode, len(resp.Answer))
				return
			}
			txt, ok := resp.Answer[0].(*dns.TXT)
			if !ok || len(txt.Txt) != 1 || txt.Txt[0] != "cached-txt" {
				t.Errorf("unexpected concurrent TXT record: %+v", resp.Answer[0])
			}
		}()
	}
	wg.Wait()

	if got := upstreamCount.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced upstream exchange for %d concurrent TXT queries, got %d", concurrent, got)
	}

	// Repeated TXT query hits cache with 0 additional upstream exchanges.
	resp2 := queryHandleDNS(t, bridge, "TXT-SF.EXAMPLE.COM.", dns.TypeTXT)
	if resp2.Rcode != dns.RcodeSuccess || len(resp2.Answer) != 1 {
		t.Fatalf("cached TXT reply unexpected: rcode=%d answers=%d", resp2.Rcode, len(resp2.Answer))
	}
	if got := upstreamCount.Load(); got != 1 {
		t.Fatalf("expected 0 extra upstream exchanges on cached TXT lookup, total=%d", got)
	}

	// FlushCache clears msgCache so subsequent TXT query hits upstream again.
	resolver.FlushCache()
	resp3 := queryHandleDNS(t, bridge, "txt-sf.example.com.", dns.TypeTXT)
	if resp3.Rcode != dns.RcodeSuccess || len(resp3.Answer) != 1 {
		t.Fatalf("post-flush TXT reply unexpected: rcode=%d answers=%d", resp3.Rcode, len(resp3.Answer))
	}
	if got := upstreamCount.Load(); got != 2 {
		t.Fatalf("expected 2 total upstream exchanges after FlushCache, got %d", got)
	}
}

func TestUDP53_BoundedConcurrencySemaphore(t *testing.T) {
	const (
		dnsCap     = 4
		burstCount = 24
	)

	var (
		inFlight atomic.Int32
		peak     atomic.Int32
		total    atomic.Int32
	)
	capReached := make(chan struct{})
	var capReachedOnce sync.Once
	release := make(chan struct{})
	released := false
	releaseAll := func() {
		if !released {
			released = true
			close(release)
		}
	}
	t.Cleanup(releaseAll)

	addr, _ := startTestTCPDNSServer(t, func(req *dns.Msg) *dns.Msg {
		cur := inFlight.Add(1)
		total.Add(1)
		for {
			prev := peak.Load()
			if cur <= prev || peak.CompareAndSwap(prev, cur) {
				break
			}
		}
		if cur >= dnsCap {
			capReachedOnce.Do(func() { close(capReached) })
		}
		<-release
		inFlight.Add(-1)

		resp := new(dns.Msg)
		resp.SetReply(req)
		if len(req.Question) > 0 {
			q := req.Question[0]
			resp.Answer = append(resp.Answer, &dns.TXT{
				Hdr: dns.RR_Header{
					Name:   q.Name,
					Rrtype: dns.TypeTXT,
					Class:  dns.ClassINET,
					Ttl:    60,
				},
				Txt: []string{"burst-ok"},
			})
		}
		return resp
	})

	cfg := &coreconfig.Config{
		DNS: coreconfig.DNSConfig{
			Nameserver: []string{"tcp://" + addr},
		},
		Timeout: coreconfig.TimeoutConfig{DNS: 5},
	}
	resolver := coredns.NewResolver(cfg, nil)
	defer resolver.Close()

	srv := proxy.NewProxyServer(cfg, rules.NewRules(), nil, &staticProxyResolver{})
	b, err := newNetstackBridge(newNoopTunFile(), srv, 1500, cfg, resolver, rules.NewRules())
	if err != nil {
		t.Fatalf("newNetstackBridge: %v", err)
	}
	defer b.Close()

	// Use a small deterministic cap so burst shedding is exercised cleanly.
	b.dnsSem = make(chan struct{}, dnsCap)

	srcIP := [4]byte{10, 0, 0, 1}
	dstIP := [4]byte{8, 8, 8, 8}
	for i := 0; i < burstCount; i++ {
		q := new(dns.Msg)
		q.SetQuestion(fmt.Sprintf("q%d.burst.example.", i), dns.TypeTXT)
		wire, err := q.Pack()
		if err != nil {
			t.Fatalf("pack query %d: %v", i, err)
		}
		injectPacket(b, buildIPv4UDPPacket(srcIP, dstIP, uint16(54000+i), 53, wire))
	}

	select {
	case <-capReached:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %d concurrent DNS queries (inFlight=%d, total=%d)", dnsCap, inFlight.Load(), total.Load())
	}

	// Give any erroneously admitted goroutines a brief chance to reach upstream.
	time.Sleep(50 * time.Millisecond)

	if got := peak.Load(); got > dnsCap {
		t.Fatalf("peak concurrent DNS handlers = %d, want <= %d", got, dnsCap)
	}
	if got := total.Load(); got > dnsCap {
		t.Fatalf("total admitted DNS queries during stalled burst = %d, want <= %d", got, dnsCap)
	}
	if got := len(b.dnsSem); got != dnsCap {
		t.Fatalf("semaphore occupancy = %d, want %d", got, dnsCap)
	}

	// Release the upstream and verify all admitted queries receive answers and release slots.
	releaseAll()
	gotReplies := 0
	for i := 0; i < dnsCap; i++ {
		out := readOutboundPacket(t, b, 2*time.Second)
		if out == nil {
			t.Fatalf("expected %d DNS replies after release, got %d", dnsCap, gotReplies)
		}
		ip4 := header.IPv4(out)
		udpHdr := header.UDP(ip4.Payload())
		resp := new(dns.Msg)
		if err := resp.Unpack(udpHdr.Payload()); err != nil {
			t.Fatalf("unpack DNS reply %d: %v", i, err)
		}
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("unexpected DNS reply %d: rcode=%d answers=%d", i, resp.Rcode, len(resp.Answer))
		}
		gotReplies++
	}

	deadline := time.Now().Add(time.Second)
	for len(b.dnsSem) != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := len(b.dnsSem); got != 0 {
		t.Fatalf("semaphore slots leaked after burst completion: len=%d, want 0", got)
	}

	// Subsequent query succeeds now that semaphore slots have been released.
	qAfter := new(dns.Msg)
	qAfter.SetQuestion("after.burst.example.", dns.TypeTXT)
	wireAfter, err := qAfter.Pack()
	if err != nil {
		t.Fatalf("pack follow-up query: %v", err)
	}
	injectPacket(b, buildIPv4UDPPacket(srcIP, dstIP, 55000, 53, wireAfter))
	if out := readOutboundPacket(t, b, time.Second); out == nil {
		t.Fatal("expected follow-up DNS reply after burst slots released, got none")
	}

	// After Close(), UDP :53 packets must be shed immediately without hitting upstream.
	beforeCloseTotal := total.Load()
	_ = b.Close()
	injectPacket(b, buildIPv4UDPPacket(srcIP, dstIP, 55001, 53, wireAfter))
	time.Sleep(30 * time.Millisecond)
	if got := total.Load(); got != beforeCloseTotal {
		t.Fatalf("expected no upstream queries after Close, got %d new", got-beforeCloseTotal)
	}
}

func TestHandleDNS_CloseCancelsInFlightQueries(t *testing.T) {
	started := make(chan uint16, 4)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	addr, _ := startTestTCPDNSServer(t, func(req *dns.Msg) *dns.Msg {
		if len(req.Question) > 0 {
			started <- req.Question[0].Qtype
		}
		<-release
		return nil
	})

	cfg := &coreconfig.Config{
		DNS: coreconfig.DNSConfig{
			Nameserver: []string{"tcp://" + addr},
		},
		Timeout: coreconfig.TimeoutConfig{DNS: 5},
	}

	t.Run("direct_handleDNS_skips_SERVFAIL", func(t *testing.T) {
		resolver := coredns.NewResolver(cfg, nil)
		defer resolver.Close()

		srv := proxy.NewProxyServer(cfg, rules.NewRules(), nil, &staticProxyResolver{})
		b, err := newNetstackBridge(newNoopTunFile(), srv, 1500, cfg, resolver, rules.NewRules())
		if err != nil {
			t.Fatalf("newNetstackBridge: %v", err)
		}
		defer b.Close()

		qA := new(dns.Msg)
		qA.SetQuestion("stall-a.example.", dns.TypeA)
		wireA, err := qA.Pack()
		if err != nil {
			t.Fatalf("pack A: %v", err)
		}
		qTXT := new(dns.Msg)
		qTXT.SetQuestion("stall-txt.example.", dns.TypeTXT)
		wireTXT, err := qTXT.Pack()
		if err != nil {
			t.Fatalf("pack TXT: %v", err)
		}

		connA := &captureDNSConn{req: wireA}
		connTXT := &captureDNSConn{req: wireTXT}
		doneA := make(chan struct{})
		doneTXT := make(chan struct{})

		go func() {
			defer close(doneA)
			b.handleDNS(connA)
		}()
		go func() {
			defer close(doneTXT)
			b.handleDNS(connTXT)
		}()

		for i := 0; i < 2; i++ {
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatalf("timed out waiting for stalled upstream query %d/2", i+1)
			}
		}

		closeStart := time.Now()
		_ = b.Close()

		for name, ch := range map[string]chan struct{}{"A": doneA, "TXT": doneTXT} {
			select {
			case <-ch:
			case <-time.After(500 * time.Millisecond):
				t.Fatalf("%s handleDNS goroutine did not exit promptly after Close (waited >500ms vs 5s timeout)", name)
			}
		}
		if elapsed := time.Since(closeStart); elapsed >= 500*time.Millisecond {
			t.Fatalf("teardown took %v, want < 500ms", elapsed)
		}
		if len(connA.resp) != 0 {
			t.Fatalf("expected no SERVFAIL reply for canceled A query, got %d bytes", len(connA.resp))
		}
		if len(connTXT.resp) != 0 {
			t.Fatalf("expected no SERVFAIL reply for canceled TXT query, got %d bytes", len(connTXT.resp))
		}
	})

	t.Run("udp53_forwarder_releases_semaphore_on_close", func(t *testing.T) {
		resolver := coredns.NewResolver(cfg, nil)
		defer resolver.Close()

		srv := proxy.NewProxyServer(cfg, rules.NewRules(), nil, &staticProxyResolver{})
		b, err := newNetstackBridge(newNoopTunFile(), srv, 1500, cfg, resolver, rules.NewRules())
		if err != nil {
			t.Fatalf("newNetstackBridge: %v", err)
		}
		defer b.Close()

		srcIP := [4]byte{10, 0, 0, 1}
		dstIP := [4]byte{8, 8, 8, 8}

		qA := new(dns.Msg)
		qA.SetQuestion("udp-stall-a.example.", dns.TypeA)
		wireA, _ := qA.Pack()
		qTXT := new(dns.Msg)
		qTXT.SetQuestion("udp-stall-txt.example.", dns.TypeTXT)
		wireTXT, _ := qTXT.Pack()

		injectPacket(b, buildIPv4UDPPacket(srcIP, dstIP, 56001, 53, wireA))
		injectPacket(b, buildIPv4UDPPacket(srcIP, dstIP, 56002, 53, wireTXT))

		for i := 0; i < 2; i++ {
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatalf("timed out waiting for UDP :53 stalled query %d/2", i+1)
			}
		}
		if got := len(b.dnsSem); got != 2 {
			t.Fatalf("expected 2 held DNS semaphore slots before Close, got %d", got)
		}

		closeStart := time.Now()
		_ = b.Close()

		deadline := time.Now().Add(500 * time.Millisecond)
		for len(b.dnsSem) != 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if got := len(b.dnsSem); got != 0 {
			t.Fatalf("DNS semaphore slots did not release promptly after Close: len=%d", got)
		}
		if elapsed := time.Since(closeStart); elapsed >= 500*time.Millisecond {
			t.Fatalf("semaphore release after Close took %v, want < 500ms", elapsed)
		}
	})
}

func TestHandleDNS_LifecycleHooksCancelInFlightQueries(t *testing.T) {
	hooks := []struct {
		name string
		call func()
	}{
		{name: "OnSleep", call: OnSleep},
		{name: "OnWake", call: OnWake},
		{name: "OnNetworkChange", call: OnNetworkChange},
	}

	for _, tc := range hooks {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan string, 8)
			var block atomic.Bool
			block.Store(true)
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })

			primaryAddr, _ := startTestTCPDNSServer(t, func(req *dns.Msg) *dns.Msg {
				if len(req.Question) > 0 {
					started <- req.Question[0].Name
				}
				if block.Load() {
					<-release
					return nil
				}
				resp := new(dns.Msg)
				resp.SetReply(req)
				if len(req.Question) > 0 && req.Question[0].Qtype == dns.TypeA {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{
							Name:   req.Question[0].Name,
							Rrtype: dns.TypeA,
							Class:  dns.ClassINET,
							Ttl:    60,
						},
						A: net.ParseIP("198.51.100.77").To4(),
					})
				}
				return resp
			})

			var secondaryHits atomic.Int32
			secondaryAddr, _ := startTestTCPDNSServer(t, func(req *dns.Msg) *dns.Msg {
				secondaryHits.Add(1)
				<-release
				return nil
			})

			cfg := &coreconfig.Config{
				DNS: coreconfig.DNSConfig{
					Nameserver: []string{"tcp://" + primaryAddr, "tcp://" + secondaryAddr},
				},
				Timeout: coreconfig.TimeoutConfig{DNS: 5},
			}

			resolver := coredns.NewResolver(cfg, nil)
			defer resolver.Close()

			srv := proxy.NewProxyServer(cfg, rules.NewRules(), nil, resolver)
			b, err := newNetstackBridge(newNoopTunFile(), srv, 1500, cfg, resolver, rules.NewRules())
			if err != nil {
				t.Fatalf("newNetstackBridge: %v", err)
			}
			defer b.Close()

			appState.mu.Lock()
			prevEngine := appState.engine
			appState.engine = engineParts{proxyServer: srv, bridge: b}
			appState.mu.Unlock()
			t.Cleanup(func() {
				appState.mu.Lock()
				appState.engine = prevEngine
				appState.mu.Unlock()
			})

			srcIP := [4]byte{10, 0, 0, 1}
			dstIP := [4]byte{8, 8, 8, 8}

			// 1. LookupRecord path (single-question TypeA)
			qA := new(dns.Msg)
			qA.SetQuestion("hook-a.example.", dns.TypeA)
			wireA, err := qA.Pack()
			if err != nil {
				t.Fatalf("pack A: %v", err)
			}

			// 2. ExchangeCached path (single-question ClassINET TypeTXT)
			qTXT := new(dns.Msg)
			qTXT.SetQuestion("hook-txt.example.", dns.TypeTXT)
			wireTXT, err := qTXT.Pack()
			if err != nil {
				t.Fatalf("pack TXT: %v", err)
			}

			// 3. ExchangeContext path (non-ClassINET query)
			qChaos := new(dns.Msg)
			qChaos.Id = dns.Id()
			qChaos.RecursionDesired = true
			qChaos.Question = []dns.Question{{
				Name:   "version.bind.",
				Qtype:  dns.TypeTXT,
				Qclass: dns.ClassCHAOS,
			}}
			wireChaos, err := qChaos.Pack()
			if err != nil {
				t.Fatalf("pack CHAOS: %v", err)
			}

			injectPacket(b, buildIPv4UDPPacket(srcIP, dstIP, 57001, 53, wireA))
			injectPacket(b, buildIPv4UDPPacket(srcIP, dstIP, 57002, 53, wireTXT))
			injectPacket(b, buildIPv4UDPPacket(srcIP, dstIP, 57003, 53, wireChaos))

			for i := 0; i < 3; i++ {
				select {
				case <-started:
				case <-time.After(time.Second):
					t.Fatalf("timed out waiting for stalled query %d/3", i+1)
				}
			}
			if got := len(b.dnsSem); got != 3 {
				t.Fatalf("expected 3 held dnsSem slots before %s, got %d", tc.name, got)
			}

			hookStart := time.Now()
			tc.call()

			// All 3 dnsSem slots must be released promptly.
			deadline := time.Now().Add(500 * time.Millisecond)
			for len(b.dnsSem) != 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if got := len(b.dnsSem); got != 0 {
				t.Fatalf("dnsSem did not release promptly after %s: len=%d", tc.name, got)
			}
			if elapsed := time.Since(hookStart); elapsed >= 500*time.Millisecond {
				t.Fatalf("dnsSem release after %s took %v, want < 500ms", tc.name, elapsed)
			}

			// Wait past the 200ms hedge delay to ensure neither SERVFAIL replies
			// nor secondary hedged retries fire after the lifecycle hook.
			quietCtx, quietCancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
			defer quietCancel()
			if pkt := b.ep.ReadContext(quietCtx); pkt != nil {
				pkt.DecRef()
				t.Fatalf("unexpected outbound DNS reply (e.g. SERVFAIL) after %s", tc.name)
			}
			if got := secondaryHits.Load(); got != 0 {
				t.Fatalf("expected 0 secondary hedged retries after %s, got %d", tc.name, got)
			}

			// Subsequent queries must still succeed on the rotated epoch.
			block.Store(false)
			qAfter := new(dns.Msg)
			qAfter.SetQuestion("after-hook.example.", dns.TypeA)
			wireAfter, err := qAfter.Pack()
			if err != nil {
				t.Fatalf("pack after-hook: %v", err)
			}
			injectPacket(b, buildIPv4UDPPacket(srcIP, dstIP, 57004, 53, wireAfter))

			readCtx, readCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer readCancel()
			pkt := b.ep.ReadContext(readCtx)
			if pkt == nil {
				t.Fatalf("timed out waiting for DNS reply to subsequent query after %s", tc.name)
			}
			raw := pkt.ToView().AsSlice()
			pkt.DecRef()
			// Strip IPv4 (20B) + UDP (8B) headers.
			if len(raw) <= 28 {
				t.Fatalf("subsequent DNS reply packet too short: %d bytes", len(raw))
			}
			var reply dns.Msg
			if err := reply.Unpack(raw[28:]); err != nil {
				t.Fatalf("unpack subsequent DNS reply: %v", err)
			}
			if reply.Rcode != dns.RcodeSuccess || len(reply.Answer) == 0 {
				t.Fatalf("subsequent DNS query after %s failed: rcode=%d answers=%d", tc.name, reply.Rcode, len(reply.Answer))
			}
		})
	}

	t.Run("bridge_without_proxyServer", func(t *testing.T) {
		started := make(chan struct{}, 2)
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		addr, _ := startTestTCPDNSServer(t, func(req *dns.Msg) *dns.Msg {
			started <- struct{}{}
			<-release
			return nil
		})
		cfg := &coreconfig.Config{
			DNS:     coreconfig.DNSConfig{Nameserver: []string{"tcp://" + addr}},
			Timeout: coreconfig.TimeoutConfig{DNS: 5},
		}
		resolver := coredns.NewResolver(cfg, nil)
		defer resolver.Close()

		b, err := newNetstackBridge(newNoopTunFile(), nil, 1500, cfg, resolver, rules.NewRules())
		if err != nil {
			t.Fatalf("newNetstackBridge: %v", err)
		}
		defer b.Close()

		appState.mu.Lock()
		prevEngine := appState.engine
		appState.engine = engineParts{bridge: b}
		appState.mu.Unlock()
		t.Cleanup(func() {
			appState.mu.Lock()
			appState.engine = prevEngine
			appState.mu.Unlock()
		})

		q := new(dns.Msg)
		q.SetQuestion("bridge-only.example.", dns.TypeA)
		wire, _ := q.Pack()
		conn := &captureDNSConn{req: wire}
		done := make(chan struct{})
		go func() {
			defer close(done)
			b.handleDNS(conn)
		}()

		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for bridge-only stalled query")
		}

		OnNetworkChange()

		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("bridge-only handleDNS did not exit promptly after OnNetworkChange")
		}
		if len(conn.resp) != 0 {
			t.Fatalf("expected no SERVFAIL reply for bridge-only query, got %d bytes", len(conn.resp))
		}
	})
}

func BenchmarkUDP53Burst(b *testing.B) {
	const burstSize = 192

	var (
		gatePtr  atomic.Pointer[chan struct{}]
		inFlight atomic.Int32
	)
	initGate := make(chan struct{})
	close(initGate)
	gatePtr.Store(&initGate)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen tcp: %v", err)
	}
	b.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				dc := &dns.Conn{Conn: raw}
				defer dc.Close()
				for {
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					inFlight.Add(1)
					g := *gatePtr.Load()
					<-g
					inFlight.Add(-1)

					resp := new(dns.Msg)
					resp.SetReply(req)
					if len(req.Question) > 0 {
						q := req.Question[0]
						resp.Answer = append(resp.Answer, &dns.TXT{
							Hdr: dns.RR_Header{
								Name:   q.Name,
								Rrtype: dns.TypeTXT,
								Class:  dns.ClassINET,
								Ttl:    60,
							},
							Txt: []string{"ok"},
						})
					}
					if err := dc.WriteMsg(resp); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	srcIP := [4]byte{10, 0, 0, 1}
	dstIP := [4]byte{8, 8, 8, 8}
	packets := make([][]byte, burstSize)
	for i := 0; i < burstSize; i++ {
		q := new(dns.Msg)
		q.SetQuestion(fmt.Sprintf("b%d.bench.example.", i), dns.TypeTXT)
		wire, err := q.Pack()
		if err != nil {
			b.Fatalf("pack query %d: %v", i, err)
		}
		packets[i] = buildIPv4UDPPacket(srcIP, dstIP, uint16(40000+i), 53, wire)
	}

	runCase := func(b *testing.B, bounded bool) {
		cfg := &coreconfig.Config{
			DNS: coreconfig.DNSConfig{
				Nameserver: []string{"tcp://" + ln.Addr().String()},
			},
			Timeout: coreconfig.TimeoutConfig{DNS: 5},
		}
		resolver := coredns.NewResolver(cfg, nil)
		defer resolver.Close()

		srv := proxy.NewProxyServer(cfg, rules.NewRules(), nil, &staticProxyResolver{})
		bridge, err := newNetstackBridge(newNoopTunFile(), srv, 1500, cfg, resolver, rules.NewRules())
		if err != nil {
			b.Fatalf("newNetstackBridge: %v", err)
		}
		defer bridge.Close()

		expectedInFlight := int32(dnsMaxConcurrent)
		if !bounded {
			bridge.dnsSem = nil
			expectedInFlight = burstSize
		}

		// Drain outbound packets asynchronously so gVisor channel endpoint never fills.
		drainDone := make(chan struct{})
		go func() {
			defer close(drainDone)
			for {
				pkt := bridge.ep.ReadContext(bridge.ctx)
				if pkt == nil {
					return
				}
				pkt.DecRef()
			}
		}()
		defer func() {
			_ = bridge.Close()
			<-drainDone
		}()

		var maxDeltaG int
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			gate := make(chan struct{})
			gatePtr.Store(&gate)
			baseG := runtime.NumGoroutine()
			b.StartTimer()

			for _, raw := range packets {
				injectPacket(bridge, raw)
			}

			deadline := time.Now().Add(200 * time.Millisecond)
			for inFlight.Load() < expectedInFlight && time.Now().Before(deadline) {
				if d := runtime.NumGoroutine() - baseG; d > maxDeltaG {
					maxDeltaG = d
				}
				time.Sleep(time.Millisecond)
			}
			if d := runtime.NumGoroutine() - baseG; d > maxDeltaG {
				maxDeltaG = d
			}

			b.StopTimer()
			close(gate)
			waitDeadline := time.Now().Add(2 * time.Second)
			for (inFlight.Load() > 0 || len(bridge.dnsSem) > 0) && time.Now().Before(waitDeadline) {
				time.Sleep(time.Millisecond)
			}
			b.StartTimer()
		}
		b.ReportMetric(float64(maxDeltaG), "peak-goroutines")
	}

	b.Run("unbounded_before", func(b *testing.B) {
		runCase(b, false)
	})
	b.Run("bounded_after", func(b *testing.B) {
		runCase(b, true)
	})
}
