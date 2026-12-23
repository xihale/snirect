//go:build linux

package core

import (
	"context"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/keepalive"
)

type fakeEngineCallbacks struct {
	protectResult bool
	protectCalls  atomic.Int32
	lastFD        atomic.Int64
}

func (f *fakeEngineCallbacks) OnStatusChanged(string) {}
func (f *fakeEngineCallbacks) Protect(fd int) bool {
	f.protectCalls.Add(1)
	f.lastFD.Store(int64(fd))
	return f.protectResult
}
func (f *fakeEngineCallbacks) OnEngineStarted()                             {}
func (f *fakeEngineCallbacks) OnEngineError(string)                         {}
func (f *fakeEngineCallbacks) OnEngineStopped(string)                       {}
func (f *fakeEngineCallbacks) OnCertRejected(string)                        {}
func (f *fakeEngineCallbacks) LookupUID(string, int32, string, int32) int32 { return 0 }

type androidKeepAliveOpts struct {
	enabled  int
	idle     int
	interval int
	count    int
}

func readAndroidKeepAliveOpts(t *testing.T, conn net.Conn) androidKeepAliveOpts {
	t.Helper()
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		t.Fatalf("expected *net.TCPConn, got %T", conn)
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var opts androidKeepAliveOpts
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

func startEchoListener(t *testing.T) (net.Listener, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1)
				_, _ = conn.Read(buf)
			}(c)
		}
	}()
	return ln, func() {
		_ = ln.Close()
		<-done
	}
}

func TestAndroidDialerKeepAliveProfiles(t *testing.T) {
	ln, cleanup := startEchoListener(t)
	defer cleanup()

	t.Run("bypassDialer uses long-idle 5m/60s/3 profile", func(t *testing.T) {
		conn, err := bypassDialer(nil).DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		opts := readAndroidKeepAliveOpts(t, conn)
		if opts.enabled != 1 || opts.idle != 300 || opts.interval != 60 || opts.count != 3 {
			t.Fatalf("bypassDialer opts = %+v, want {enabled:1 idle:300 interval:60 count:3}", opts)
		}
	})

	t.Run("dnsBypassDialer disables keepalive", func(t *testing.T) {
		conn, err := dnsBypassDialer(nil).DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		opts := readAndroidKeepAliveOpts(t, conn)
		if opts.enabled != 0 {
			t.Fatalf("dnsBypassDialer SO_KEEPALIVE = %d, want 0", opts.enabled)
		}
	})

	t.Run("loopbackDialer disables keepalive", func(t *testing.T) {
		conn, err := loopbackDialer().DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		opts := readAndroidKeepAliveOpts(t, conn)
		if opts.enabled != 0 {
			t.Fatalf("loopbackDialer SO_KEEPALIVE = %d, want 0", opts.enabled)
		}
	})
}

func TestNewProtectedDialer_RunsProtectAndPreservesKeepAlive(t *testing.T) {
	ln, cleanup := startEchoListener(t)
	defer cleanup()

	t.Run("proxy outbound protected dial", func(t *testing.T) {
		cb := &fakeEngineCallbacks{protectResult: true}
		d := newProtectedDialer(cb, keepalive.NewOutboundDialer(5*time.Second))
		conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		if cb.protectCalls.Load() != 1 {
			t.Fatalf("Protect calls = %d, want 1", cb.protectCalls.Load())
		}
		opts := readAndroidKeepAliveOpts(t, conn)
		if opts.enabled != 1 || opts.idle != 300 || opts.interval != 60 || opts.count != 3 {
			t.Fatalf("protected outbound opts = %+v, want {enabled:1 idle:300 interval:60 count:3}", opts)
		}
	})

	t.Run("dns protected dial disables keepalive", func(t *testing.T) {
		cb := &fakeEngineCallbacks{protectResult: true}
		d := newProtectedDialer(cb, keepalive.NewNoKeepAliveDialer(5*time.Second))
		conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		if cb.protectCalls.Load() != 1 {
			t.Fatalf("Protect calls = %d, want 1", cb.protectCalls.Load())
		}
		opts := readAndroidKeepAliveOpts(t, conn)
		if opts.enabled != 0 {
			t.Fatalf("protected dns SO_KEEPALIVE = %d, want 0", opts.enabled)
		}
	})

	t.Run("nil callbacks fail safely", func(t *testing.T) {
		d := newProtectedDialer(nil, keepalive.NewNoKeepAliveDialer(5*time.Second))
		if conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String()); err == nil {
			conn.Close()
			t.Fatal("expected error when callbacks are nil")
		}
	})

	t.Run("failed protect aborts dial", func(t *testing.T) {
		cb := &fakeEngineCallbacks{protectResult: false}
		d := newProtectedDialer(cb, keepalive.NewOutboundDialer(5*time.Second))
		if conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String()); err == nil {
			conn.Close()
			t.Fatal("expected error when Protect returns false")
		}
		if cb.protectCalls.Load() != 1 {
			t.Fatalf("Protect calls = %d, want 1", cb.protectCalls.Load())
		}
	})
}

func TestInitEngine_ReturnsOutboundKeepAliveBypassDialer(t *testing.T) {
	cfg := &Config{
		NameServers: []string{"1.1.1.1:53"},
		MTU:         1500,
	}
	_, resolver, _, proxyBypass, err := initEngine(cfg, nil)
	if err != nil {
		t.Fatalf("initEngine: %v", err)
	}
	defer resolver.Close()

	if proxyBypass == nil {
		t.Fatal("expected non-nil proxy bypass dialer")
	}
	if proxyBypass.KeepAliveConfig != keepalive.OutboundProxy {
		t.Fatalf("proxyBypass.KeepAliveConfig = %+v, want %+v", proxyBypass.KeepAliveConfig, keepalive.OutboundProxy)
	}
}
