//go:build linux

package dns

import (
	"context"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/xihale/snirect/internal/keepalive"
)

func readDNSKeepAliveEnabled(t *testing.T, conn net.Conn) int {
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

func TestDialResolved_DisablesKeepAliveByDefault(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()

	conn, err := dialResolved(context.Background(), "tcp", ln.Addr().String(), nil, nil, 5*time.Second)
	if err != nil {
		t.Fatalf("dialResolved: %v", err)
	}
	defer conn.Close()
	if srv := <-accepted; srv != nil {
		defer srv.Close()
	}

	if got := readDNSKeepAliveEnabled(t, conn); got != 0 {
		t.Fatalf("dialResolved default SO_KEEPALIVE = %d, want 0", got)
	}
}

func TestDialResolved_PreservesCustomDialerControlAndNoKeepAlive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()

	var controls int32
	d := keepalive.NewNoKeepAliveDialer(5 * time.Second)
	d.Control = func(network, address string, c syscall.RawConn) error {
		atomic.AddInt32(&controls, 1)
		return nil
	}

	conn, err := dialResolved(context.Background(), "tcp", ln.Addr().String(), d, nil, 5*time.Second)
	if err != nil {
		t.Fatalf("dialResolved: %v", err)
	}
	defer conn.Close()
	if srv := <-accepted; srv != nil {
		defer srv.Close()
	}

	if atomic.LoadInt32(&controls) == 0 {
		t.Fatal("custom dialer Control hook was not invoked")
	}
	if got := readDNSKeepAliveEnabled(t, conn); got != 0 {
		t.Fatalf("dialResolved custom dialer SO_KEEPALIVE = %d, want 0", got)
	}
}

func TestDNSUpstreamTCP_DisablesKeepAliveByDefault(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srv := &mdns.Server{
		Listener: ln,
		Net:      "tcp",
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
			resp := new(mdns.Msg)
			resp.SetReply(r)
			resp.Answer = append(resp.Answer, &mdns.A{
				Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   net.ParseIP("1.2.3.4"),
			})
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()

	u := &dnsUpstream{
		addr:    ln.Addr().String(),
		network: "tcp",
		timeout: 5 * time.Second,
	}
	defer u.Close()

	q := new(mdns.Msg)
	q.SetQuestion("example.com.", mdns.TypeA)
	if _, err := u.ExchangeContext(context.Background(), q); err != nil {
		t.Fatalf("ExchangeContext: %v", err)
	}

	u.poolMu.Lock()
	defer u.poolMu.Unlock()
	if len(u.pool) != 1 {
		t.Fatalf("expected 1 pooled TCP DNS conn, got %d", len(u.pool))
	}
	if got := readDNSKeepAliveEnabled(t, u.pool[0].conn.Conn); got != 0 {
		t.Fatalf("pooled TCP DNS socket SO_KEEPALIVE = %d, want 0", got)
	}
}
