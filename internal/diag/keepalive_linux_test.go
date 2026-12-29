//go:build linux

package diag

import (
	"context"
	"crypto/tls"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/keepalive"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"
)

func readDiagKeepAliveEnabled(t *testing.T, conn net.Conn) int {
	t.Helper()
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		t.Fatalf("expected *net.TCPConn, got %T", conn)
	}
	raw, err := tc.SyscallConn()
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
	return enabled
}

func TestTestHost_NilDialerDisablesKeepAlive(t *testing.T) {
	cert := generateSelfSignedCert(t, []string{"probe.example.test"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	dnsAddr := startMockUDPDNS(t, "127.0.0.1")

	origDialOutbound := dialOutboundFn
	defer func() { dialOutboundFn = origDialOutbound }()

	var (
		called            bool
		observedKeepAlive int
		observedDialerKA  time.Duration
	)
	dialOutboundFn = func(ctx context.Context, baseDialer *net.Dialer, upstream config.UpstreamConfig, targetAddr string, timeout time.Duration) (net.Conn, error) {
		called = true
		if baseDialer != nil {
			observedDialerKA = baseDialer.KeepAlive
		}
		conn, err := proxy.DialOutbound(ctx, baseDialer, upstream, targetAddr, timeout)
		if err == nil {
			observedKeepAlive = readDiagKeepAliveEnabled(t, conn)
		}
		return conn, err
	}

	cfg := &config.Config{
		CheckHostname: "off",
		DNS: config.DNSConfig{
			Nameserver: []string{"udp://" + dnsAddr},
		},
	}

	res := TestHost(context.Background(), "probe.example.test:"+port, cfg, &rules.Rules{}, Options{
		DNSTimeout:  2 * time.Second,
		DialTimeout: 2 * time.Second,
		TLSTimeout:  2 * time.Second,
	})

	if !res.OK {
		t.Fatalf("expected TestHost OK, got %+v", res)
	}
	if !called {
		t.Fatal("expected dialOutboundFn to be called")
	}
	if observedDialerKA != keepalive.Disabled {
		t.Fatalf("fallback baseDialer.KeepAlive = %v, want %v", observedDialerKA, keepalive.Disabled)
	}
	if observedKeepAlive != 0 {
		t.Fatalf("TestHost fallback socket SO_KEEPALIVE = %d, want 0", observedKeepAlive)
	}
}
