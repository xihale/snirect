package core

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	coreconfig "github.com/xihale/snirect/internal/config"
	coredns "github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/rules"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestRelayToProxy_PreservesBufferedBytes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	port := ln.Addr().(*net.TCPAddr).Port
	const earlyFlight = "EARLY-SERVER-FLIGHT-BYTES"
	const laterFlight = "-AND-STREAMED-PAYLOAD"
	const clientPayload = "CLIENT-HELLO-BYTES"

	proxyErrCh := make(chan error, 1)
	receivedFromClient := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			proxyErrCh <- err
			return
		}
		defer conn.Close()

		br := bufio.NewReader(conn)
		var hdrs strings.Builder
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				proxyErrCh <- err
				return
			}
			hdrs.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		if !strings.Contains(hdrs.String(), "CONNECT 1.2.3.4:8443 HTTP/1.1\r\n") {
			proxyErrCh <- io.ErrUnexpectedEOF
			return
		}
		if !strings.Contains(hdrs.String(), "X-Snirect-Src: 10.0.0.2:12345\r\n") {
			proxyErrCh <- io.ErrUnexpectedEOF
			return
		}

		// Write CONNECT response AND early server flight in a single Write so
		// relayToProxy's bufio.Reader buffers earlyFlight past the headers.
		resp := "HTTP/1.1 200 Connection Established\r\nX-Proxy: test\r\n\r\n" + earlyFlight
		if _, err := conn.Write([]byte(resp)); err != nil {
			proxyErrCh <- err
			return
		}
		if _, err := conn.Write([]byte(laterFlight)); err != nil {
			proxyErrCh <- err
			return
		}

		buf := make([]byte, len(clientPayload))
		if _, err := io.ReadFull(br, buf); err != nil {
			proxyErrCh <- err
			return
		}
		receivedFromClient <- string(buf)
		proxyErrCh <- nil
	}()

	clientSide, relayClient := net.Pipe()
	b := &netstackBridge{
		localPort:   port,
		proxyDialer: &net.Dialer{Timeout: 5 * time.Second},
	}
	flow := flowTuple{
		srcIP:   net.IPv4(10, 0, 0, 2).To4(),
		dstIP:   net.IPv4(1, 2, 3, 4).To4(),
		srcPort: 12345,
		dstPort: 8443,
	}

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		b.relayToProxy(relayClient, flow)
	}()

	if _, err := clientSide.Write([]byte(clientPayload)); err != nil {
		t.Fatalf("client write: %v", err)
	}
	wantServer := earlyFlight + laterFlight
	gotServer, err := io.ReadAll(clientSide)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	_ = clientSide.Close()
	<-relayDone

	if err := <-proxyErrCh; err != nil {
		t.Fatalf("mock proxy error: %v", err)
	}
	if gotClient := <-receivedFromClient; gotClient != clientPayload {
		t.Fatalf("proxy received %q, want %q", gotClient, clientPayload)
	}
	if string(gotServer) != wantServer {
		t.Fatalf("client received %q, want %q (port=%s)", string(gotServer), wantServer, strconv.Itoa(port))
	}
}

func TestRelayToProxy_SendsInternalAuthToken(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	hdrCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()

		br := bufio.NewReader(conn)
		var hdrs strings.Builder
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				errCh <- err
				return
			}
			hdrs.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		hdrCh <- hdrs.String()
		_, err = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		errCh <- err
	}()

	clientSide, relayClient := net.Pipe()
	b := &netstackBridge{
		localPort:         ln.Addr().(*net.TCPAddr).Port,
		proxyDialer:       &net.Dialer{Timeout: 5 * time.Second},
		internalAuthToken: token,
	}
	flow := flowTuple{
		srcIP:   net.IPv4(10, 0, 0, 2).To4(),
		dstIP:   net.IPv4(1, 2, 3, 4).To4(),
		srcPort: 54321,
		dstPort: 8443,
	}

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		b.relayToProxy(relayClient, flow)
	}()

	_ = clientSide.Close()
	<-relayDone

	if err := <-errCh; err != nil {
		t.Fatalf("mock proxy error: %v", err)
	}
	gotHdrs := <-hdrCh
	wantTokenLine := "X-Snirect-Token: " + token + "\r\n"
	if !strings.Contains(gotHdrs, wantTokenLine) {
		t.Fatalf("CONNECT headers missing %q:\n%s", wantTokenLine, gotHdrs)
	}
	if !strings.Contains(gotHdrs, "X-Snirect-Src: 10.0.0.2:54321\r\n") {
		t.Fatalf("CONNECT headers missing X-Snirect-Src:\n%s", gotHdrs)
	}
}

func TestGenerateInternalAuthToken(t *testing.T) {
	t1, err := generateInternalAuthToken()
	if err != nil {
		t.Fatalf("generateInternalAuthToken() error: %v", err)
	}
	t2, err := generateInternalAuthToken()
	if err != nil {
		t.Fatalf("generateInternalAuthToken() second call error: %v", err)
	}
	if len(t1) != 64 || len(t2) != 64 {
		t.Fatalf("token lengths = (%d, %d), want (64, 64)", len(t1), len(t2))
	}
	if t1 == t2 {
		t.Fatal("expected distinct per-session tokens across calls")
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
	gotSingle, _ := packetBytes(single, scratch)
	if string(gotSingle) != "single-slice-packet" {
		t.Fatalf("single-slice got %q", string(gotSingle))
	}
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

func BenchmarkNetstack_Pipe_CopyBuffer(b *testing.B) {
	const payloadSize = 256 * 1024
	const overread = 64
	header := []byte("HTTP/1.1 200 OK\r\n\r\n")
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte(i)
	}

	b.SetBytes(int64(payloadSize))
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		clientSide, client := net.Pipe()
		upstream, upstreamSide := net.Pipe()

		var wg sync.WaitGroup
		wg.Add(2)

		// Simulated proxy writing CONNECT response + over-read bytes + payload.
		go func() {
			defer wg.Done()
			defer upstreamSide.Close()
			_, _ = upstreamSide.Write(header)
			_, _ = upstreamSide.Write(payload[:overread])
			_, _ = upstreamSide.Write(payload[overread:])
		}()

		// Simulated client draining everything sent through pipe.
		go func() {
			defer wg.Done()
			defer clientSide.Close()
			_, _ = io.Copy(io.Discard, clientSide)
		}()

		br := bufio.NewReader(upstream)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				b.Fatalf("read response: %v", err)
			}
			if line == "\r\n" {
				break
			}
		}

		pipe(client, br, upstream, "bench")
		_ = client.Close()
		_ = upstream.Close()
		wg.Wait()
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

type stubLookupCallbacks struct {
	delay       time.Duration
	lookupCalls atomic.Int64
}

func (s *stubLookupCallbacks) OnStatusChanged(status string) {}
func (s *stubLookupCallbacks) Protect(fd int) bool           { return true }
func (s *stubLookupCallbacks) OnEngineStarted()              {}
func (s *stubLookupCallbacks) OnEngineError(reason string)   {}
func (s *stubLookupCallbacks) OnEngineStopped(reason string) {}
func (s *stubLookupCallbacks) OnCertRejected(payload string) {}
func (s *stubLookupCallbacks) LookupUID(srcIP string, srcPort int32, dstIP string, dstPort int32) int32 {
	s.lookupCalls.Add(1)
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	return 10123
}

func TestRelayToProxy_Port443SkipsUIDLookup(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	stub := &stubLookupCallbacks{}
	prev := setHostLookup(stub)
	t.Cleanup(func() { setHostLookup(prev) })

	hdrCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()

		br := bufio.NewReader(conn)
		var hdrs strings.Builder
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				errCh <- err
				return
			}
			hdrs.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		hdrCh <- hdrs.String()
		_, err = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		errCh <- err
	}()

	clientSide, relayClient := net.Pipe()
	b := &netstackBridge{
		localPort:   ln.Addr().(*net.TCPAddr).Port,
		proxyDialer: &net.Dialer{Timeout: 5 * time.Second},
	}
	flow := flowTuple{
		srcIP:   net.IPv4(10, 0, 0, 2).To4(),
		dstIP:   net.IPv4(1, 2, 3, 4).To4(),
		srcPort: 45678,
		dstPort: 443,
	}

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		b.relayToProxy(relayClient, flow)
	}()

	_, _ = io.Copy(io.Discard, clientSide)
	_ = clientSide.Close()
	<-relayDone

	if err := <-errCh; err != nil {
		t.Fatalf("mock proxy error: %v", err)
	}
	gotHdrs := <-hdrCh
	if !strings.Contains(gotHdrs, "CONNECT 1.2.3.4:443 HTTP/1.1\r\n") {
		t.Fatalf("missing CONNECT line in headers: %q", gotHdrs)
	}
	if !strings.Contains(gotHdrs, "X-Snirect-Src: 10.0.0.2:45678\r\n") {
		t.Fatalf("missing X-Snirect-Src header: %q", gotHdrs)
	}
	if strings.Contains(gotHdrs, "X-Snirect-Uid:") {
		t.Fatalf("unexpected X-Snirect-Uid header in port 443 CONNECT: %q", gotHdrs)
	}
	if calls := stub.lookupCalls.Load(); calls != 0 {
		t.Fatalf("expected 0 LookupUID calls during port 443 relayToProxy, got %d", calls)
	}
}

func BenchmarkRelayToProxy_Port443Burst32(b *testing.B) {
	const burst = 32

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var acceptWG sync.WaitGroup
	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			}(conn)
		}
	}()
	defer func() {
		_ = ln.Close()
		acceptWG.Wait()
	}()

	stub := &stubLookupCallbacks{delay: 5 * time.Millisecond}
	prev := setHostLookup(stub)
	defer setHostLookup(prev)

	bridge := &netstackBridge{
		localPort:   ln.Addr().(*net.TCPAddr).Port,
		proxyDialer: &net.Dialer{Timeout: 5 * time.Second},
	}

	b.ReportAllocs()
	b.ResetTimer()
	start := time.Now()
	for i := 0; i < b.N; i++ {
		var wg sync.WaitGroup
		wg.Add(burst)
		for j := 0; j < burst; j++ {
			flow := flowTuple{
				srcIP:   net.IPv4(10, 0, 0, 2).To4(),
				dstIP:   net.IPv4(1, 2, 3, 4).To4(),
				srcPort: uint16(40000 + j),
				dstPort: 443,
			}
			go func(f flowTuple) {
				defer wg.Done()
				clientSide, relayClient := net.Pipe()
				done := make(chan struct{})
				go func() {
					defer close(done)
					bridge.relayToProxy(relayClient, f)
				}()
				_, _ = io.Copy(io.Discard, clientSide)
				_ = clientSide.Close()
				<-done
			}(flow)
		}
		wg.Wait()
	}
	elapsed := time.Since(start)
	b.StopTimer()
	if elapsed > 0 {
		totalHandshakes := float64(b.N * burst)
		b.ReportMetric(totalHandshakes/elapsed.Seconds(), "handshakes/s")
	}
	b.ReportMetric(float64(stub.lookupCalls.Load())/float64(b.N), "lookups/burst")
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
				defer dc.Close()
				for {
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					count.Add(1)
					resp := handler(req)
					if resp == nil {
						return
					}
					if err := dc.WriteMsg(resp); err != nil {
						return
					}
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



