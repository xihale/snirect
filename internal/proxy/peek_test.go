package proxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/rules"
)

// testCert mints a throwaway self-signed pair for handshake tests.
func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "peek-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// TestPeekClientHelloSNI_AndReplay drives a real crypto/tls client into a
// listener that peeks the ClientHello: the SNI must be extracted, and the
// replayed stream must still carry a complete handshake for tls.Server.
func TestPeekClientHelloSNI_AndReplay(t *testing.T) {
	cert := testCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverDone := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		replay, sni, perr := peekClientHelloSNI(raw)
		if perr != nil {
			serverDone <- perr
			return
		}
		if sni != "example.org" {
			serverDone <- errUnexpected("sni: " + sni)
			return
		}
		// The replayed conn must satisfy a real server handshake — this is
		// what proves the peeked bytes are handed back intact.
		tc := tls.Server(replay, &tls.Config{
			Certificates: []tls.Certificate{cert},
		})
		if err := tc.Handshake(); err != nil {
			serverDone <- err
			return
		}
		line, err := bufio.NewReader(tc).ReadString('\n')
		if err != nil {
			serverDone <- err
			return
		}
		if line != "hello through replay\n" {
			serverDone <- errUnexpected("payload: " + line)
			return
		}
		serverDone <- nil
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		ServerName:         "example.org",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	if _, err := conn.Write([]byte("hello through replay\n")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	conn.Close()

	if err := <-serverDone; err != nil {
		t.Fatalf("server side: %v", err)
	}
}

// TestPeekClientHelloSNI_NoSNI covers the SNI-less ClientHello: sni comes
// back empty, peek reports success.
func TestPeekClientHelloSNI_NoSNI(t *testing.T) {
	cert := testCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type result struct {
		sni string
		err error
	}
	done := make(chan result, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			done <- result{err: err}
			return
		}
		replay, sni, perr := peekClientHelloSNI(raw)
		if perr == nil {
			// Prove replay integrity on the SNI-less path too.
			tc := tls.Server(replay, &tls.Config{Certificates: []tls.Certificate{cert}})
			if hsErr := tc.Handshake(); hsErr != nil {
				perr = hsErr
			} else {
				tc.Close()
			}
		}
		raw.Close()
		done <- result{sni: sni, err: perr}
	}()

	// tls.Dial to a loopback literal with no ServerName sends no SNI.
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	conn.Close()

	res := <-done
	if res.err != nil {
		t.Fatalf("peek/handshake: %v", res.err)
	}
	if res.sni != "" {
		t.Fatalf("expected empty SNI, got %q", res.sni)
	}
}

// TestPeekClientHelloSNI_NotTLS verifies non-TLS first bytes fail the peek
// (and would route to a raw tunnel with the bytes replayed).
func TestPeekClientHelloSNI_NotTLS(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()

	go func() {
		_, _ = c2.Write([]byte("GET /plain HTTP/1.1\r\nHost: x\r\n\r\n"))
	}()

	replay, _, err := peekClientHelloSNI(c1)
	if err == nil {
		t.Fatal("expected peek error for non-TLS input")
	}
	// The replay must hand the consumed bytes back.
	buf := make([]byte, 32)
	n, rerr := replay.Read(buf)
	if rerr != nil || string(buf[:n]) != "GET /" {
		t.Fatalf("replay lost bytes: n=%d err=%v %q", n, rerr, buf[:n])
	}
}

type stringErr string

func (e stringErr) Error() string { return string(e) }

func errUnexpected(got string) error { return stringErr("unexpected: " + got) }

func TestParseSNI_MalformedAndBoundary(t *testing.T) {
	// Must never panic on truncated, oversized-length, or garbage inputs.
	cases := [][]byte{
		nil,
		{},
		make([]byte, 34),
		make([]byte, 35), // sidLen=0, missing csLen
		// sidLen claims 200 bytes when buffer ends
		append(make([]byte, 34), 200, 1, 2, 3),
		// sidLen=0, csLen claims 500 bytes
		append(make([]byte, 34), 0, 0x01, 0xf4, 0, 0),
		// sidLen=0, csLen=0, compLen claims 99 bytes
		append(make([]byte, 34), 0, 0, 0, 99, 0),
		// sidLen=0, csLen=0, compLen=0, extLen claims 1000 bytes
		append(make([]byte, 34), 0, 0, 0, 0, 0x03, 0xe8, 0, 0),
		// valid header up to server_name extension with truncated listLen / nameLen
		append(make([]byte, 34), 0, 0, 0, 0, 0, 6, 0, 0, 0, 2, 0, 10),
		append(make([]byte, 34), 0, 0, 0, 0, 0, 9, 0, 0, 0, 5, 0, 3, 0, 0, 50),
	}
	for i, tc := range cases {
		if got := parseSNI(tc); got != "" {
			t.Errorf("case %d: expected empty SNI, got %q", i, got)
		}
	}

	// Valid ClientHello body truncated at every possible byte boundary must not panic.
	full := buildRealisticClientHello("sub.example.org", 512)
	body := full[9:] // skip 5-byte record hdr + 4-byte handshake hdr
	for i := 0; i < len(body); i++ {
		_ = parseSNI(body[:i])
	}
	if got := parseSNI(body); got != "sub.example.org" {
		t.Fatalf("full body parseSNI = %q, want sub.example.org", got)
	}
}

func FuzzParseSNI(f *testing.F) {
	f.Add(buildRealisticClientHello("example.org", 256)[9:])
	f.Add([]byte{})
	f.Add(append(make([]byte, 34), 255))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = parseSNI(data)
	})
}

func TestHandleConnect_IdlePeekTimesOutAndReleasesSemaphore(t *testing.T) {
	var dialCount atomic.Int32
	cfg := &config.Config{
		Server:  config.ServerConfig{Address: "127.0.0.1", Port: 0},
		Timeout: config.TimeoutConfig{Dial: 1},
		Limit:   config.LimitConfig{MaxConns: 2},
	}
	ps := NewProxyServer(cfg, rules.NewRules(), &mockCertificateManager{}, staticIPResolver{ip: "127.0.0.1"})
	ps.SetOutboundDialer(&net.Dialer{
		Timeout: time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			dialCount.Add(1)
			return nil
		},
	})
	if err := ps.Listen(); err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	go func() { _ = ps.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ps.Shutdown(ctx)
	}()

	addr := fmt.Sprintf("127.0.0.1:%d", ps.Config.Server.Port)
	connectReq := "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n"

	// Open 2 idle CONNECT sockets filling MaxConns = 2, sending zero TLS bytes.
	idleConns := make([]net.Conn, 2)
	for i := range idleConns {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		defer c.Close()
		if _, err := io.WriteString(c, connectReq); err != nil {
			t.Fatalf("write CONNECT %d: %v", i, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "HTTP/1.1 200") {
			t.Fatalf("CONNECT %d response = %q, err = %v", i, line, err)
		}
		idleConns[i] = c
	}

	// Wait for the 1s dialTimeout to expire on both idle sockets.
	for i, c := range idleConns {
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		// Drain remaining response header ("\r\n") and expect EOF/close.
		_, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("idle conn %d expected clean close, got err: %v", i, err)
		}
	}

	// A 3rd CONNECT must succeed immediately because semaphore slots were released.
	c3, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial 3rd: %v", err)
	}
	defer c3.Close()
	if _, err := io.WriteString(c3, connectReq); err != nil {
		t.Fatalf("write 3rd CONNECT: %v", err)
	}
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(c3).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 200") {
		t.Fatalf("3rd CONNECT response = %q, err = %v", line, err)
	}
	c3.Close()

	if dialCount.Load() != 0 {
		t.Fatalf("expected 0 upstream dial attempts on idle peek timeouts, got %d", dialCount.Load())
	}
}

func TestHandleConnect_PeekEmptyEOFClosesWithoutDial(t *testing.T) {
	var dialCount atomic.Int32
	cfg := &config.Config{
		Server:  config.ServerConfig{Address: "127.0.0.1", Port: 0},
		Timeout: config.TimeoutConfig{Dial: 5},
		Limit:   config.LimitConfig{MaxConns: 1},
	}
	ps := NewProxyServer(cfg, rules.NewRules(), &mockCertificateManager{}, staticIPResolver{ip: "127.0.0.1"})
	ps.SetOutboundDialer(&net.Dialer{
		Timeout: time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			dialCount.Add(1)
			return nil
		},
	})
	if err := ps.Listen(); err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	go func() { _ = ps.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ps.Shutdown(ctx)
	}()

	addr := fmt.Sprintf("127.0.0.1:%d", ps.Config.Server.Port)
	connectReq := "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n"

	// Connect, read 200 OK, and immediately close without sending any bytes.
	c1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	if _, err := io.WriteString(c1, connectReq); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	br := bufio.NewReader(c1)
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 200") {
		t.Fatalf("CONNECT 1 response = %q, err = %v", line, err)
	}
	_, _ = br.ReadString('\n') // blank line
	c1.Close()

	// Next CONNECT must immediately acquire the sole semaphore slot and succeed.
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial 2: %v", err)
	}
	defer c2.Close()
	if _, err := io.WriteString(c2, connectReq); err != nil {
		t.Fatalf("write 2: %v", err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err = bufio.NewReader(c2).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 200") {
		t.Fatalf("CONNECT 2 response = %q, err = %v", line, err)
	}
	c2.Close()

	if dialCount.Load() != 0 {
		t.Fatalf("expected 0 upstream dial attempts on empty EOF, got %d", dialCount.Load())
	}
}
