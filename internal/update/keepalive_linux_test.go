//go:build linux

package update

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/rules"
)

func startLoopbackTLSServer(t *testing.T) net.Listener {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if tc, ok := c.(*tls.Conn); ok {
			_ = tc.Handshake()
		}
		buf := make([]byte, 1)
		_, _ = c.Read(buf)
	}()

	return ln
}

func assertSocketKeepAliveDisabled(t *testing.T, conn net.Conn) {
	t.Helper()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		t.Fatalf("expected *tls.Conn, got %T", conn)
	}
	tcpConn, ok := tlsConn.NetConn().(*net.TCPConn)
	if !ok {
		t.Fatalf("expected underlying *net.TCPConn, got %T", tlsConn.NetConn())
	}
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var enabled int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		enabled, sockErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
	}); err != nil {
		t.Fatalf("raw.Control: %v", err)
	}
	if sockErr != nil {
		t.Fatalf("getsockopt(SO_KEEPALIVE): %v", sockErr)
	}
	if enabled != 0 {
		t.Fatalf("update client SO_KEEPALIVE = %d, want 0", enabled)
	}
}

func TestDialTLS_DisablesKeepAlive(t *testing.T) {
	ln := startLoopbackTLSServer(t)

	r := rules.NewRules()
	// Disable cert verification for this ephemeral self-signed loopback cert.
	r.CertVerify["127.0.0.1"] = false

	conn, err := dialTLS(context.Background(), r, ln.Addr().String())
	if err != nil {
		t.Fatalf("dialTLS: %v", err)
	}
	defer conn.Close()

	assertSocketKeepAliveDisabled(t, conn)
}

func TestDialTLSWithDialer_NilDialerDisablesKeepAlive(t *testing.T) {
	ln := startLoopbackTLSServer(t)

	r := rules.NewRules()
	// Disable cert verification for this ephemeral self-signed loopback cert.
	r.CertVerify["127.0.0.1"] = false

	conn, err := dialTLSWithDialer(context.Background(), r, nil, ln.Addr().String())
	if err != nil {
		t.Fatalf("dialTLSWithDialer: %v", err)
	}
	defer conn.Close()

	assertSocketKeepAliveDisabled(t, conn)
}
