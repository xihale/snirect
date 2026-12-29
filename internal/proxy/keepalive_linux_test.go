//go:build linux

package proxy

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
)

type proxyKeepAliveOpts struct {
	enabled  int
	idle     int
	interval int
	count    int
}

func readProxyKeepAliveOpts(t *testing.T, conn net.Conn) proxyKeepAliveOpts {
	t.Helper()
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		t.Fatalf("expected *net.TCPConn, got %T", conn)
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var opts proxyKeepAliveOpts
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

func TestDialOutbound_DefaultKeepAliveProfile(t *testing.T) {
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

	s := &ProxyServer{}
	conn, err := s.dialOutbound(context.Background(), ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dialOutbound: %v", err)
	}
	defer conn.Close()
	srv := <-accepted
	if srv != nil {
		defer srv.Close()
	}

	opts := readProxyKeepAliveOpts(t, conn)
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
}

func TestProxyListen_DisablesKeepAlive(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{
			Address: "127.0.0.1",
			Port:    0,
		},
	}
	s := NewProxyServer(cfg, nil, nil, nil)
	if err := s.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer s.listener.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := s.listener.Accept()
		accepted <- c
	}()

	client, err := net.DialTimeout("tcp", s.listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	defer client.Close()

	srv := <-accepted
	if srv == nil {
		t.Fatal("listener did not accept connection")
	}
	defer srv.Close()

	opts := readProxyKeepAliveOpts(t, srv)
	if opts.enabled != 0 {
		t.Fatalf("accepted proxy listener socket SO_KEEPALIVE = %d, want 0", opts.enabled)
	}
}
