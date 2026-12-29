//go:build linux

package keepalive

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"
)

type tcpKeepAliveOpts struct {
	enabled  int
	idle     int
	interval int
	count    int
}

func readKeepAliveOpts(t *testing.T, conn net.Conn) tcpKeepAliveOpts {
	t.Helper()
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		t.Fatalf("expected *net.TCPConn, got %T", conn)
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var opts tcpKeepAliveOpts
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		opts.enabled, sockErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
		if sockErr != nil {
			return
		}
		opts.idle, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE)
		if sockErr != nil {
			return
		}
		opts.interval, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL)
		if sockErr != nil {
			return
		}
		opts.count, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT)
	}); err != nil {
		t.Fatalf("raw.Control: %v", err)
	}
	if sockErr != nil {
		t.Fatalf("getsockopt: %v", sockErr)
	}
	return opts
}

func TestKeepAliveProfiles_KernelSocketOptions(t *testing.T) {
	lc := NewNoKeepAliveListenConfig()
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	t.Run("OutboundDialer enables 10m/5m/3 keepalive", func(t *testing.T) {
		conn, err := NewOutboundDialer(5*time.Second).DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		srv := <-accepted
		defer srv.Close()

		opts := readKeepAliveOpts(t, conn)
		if opts.enabled != 1 {
			t.Fatalf("SO_KEEPALIVE = %d, want 1", opts.enabled)
		}
		if opts.idle != 600 {
			t.Fatalf("TCP_KEEPIDLE = %d, want 600", opts.idle)
		}
		if opts.interval != 300 {
			t.Fatalf("TCP_KEEPINTVL = %d, want 300", opts.interval)
		}
		if opts.count != 3 {
			t.Fatalf("TCP_KEEPCNT = %d, want 3", opts.count)
		}

		srvOpts := readKeepAliveOpts(t, srv)
		if srvOpts.enabled != 0 {
			t.Fatalf("listener accepted SO_KEEPALIVE = %d, want 0", srvOpts.enabled)
		}
	})

	t.Run("NoKeepAliveDialer disables SO_KEEPALIVE", func(t *testing.T) {
		conn, err := NewNoKeepAliveDialer(5*time.Second).DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		srv := <-accepted
		defer srv.Close()

		opts := readKeepAliveOpts(t, conn)
		if opts.enabled != 0 {
			t.Fatalf("SO_KEEPALIVE = %d, want 0", opts.enabled)
		}
	})
}
