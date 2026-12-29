//go:build linux

package core

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/keepalive"
	"golang.org/x/sys/unix"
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
func (f *fakeEngineCallbacks) OnEngineStarted()       {}
func (f *fakeEngineCallbacks) OnEngineError(string)   {}
func (f *fakeEngineCallbacks) OnEngineStopped(string) {}
func (f *fakeEngineCallbacks) OnCertRejected(string)  {}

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
		opts.enabled, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_KEEPALIVE)
		if sockErr != nil {
			return
		}
		opts.idle, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPIDLE)
		if sockErr != nil {
			return
		}
		opts.interval, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPINTVL)
		if sockErr != nil {
			return
		}
		opts.count, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPCNT)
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

	t.Run("bypassDialer disables keepalive", func(t *testing.T) {
		conn, err := bypassDialer(nil).DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		opts := readAndroidKeepAliveOpts(t, conn)
		if opts.enabled != 0 {
			t.Fatalf("bypassDialer SO_KEEPALIVE = %d, want 0", opts.enabled)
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
}

func TestNewProtectedDialer_RunsProtectAndPreservesKeepAlive(t *testing.T) {
	ln, cleanup := startEchoListener(t)
	defer cleanup()

	t.Run("proxy outbound protected dial disables keepalive", func(t *testing.T) {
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
			t.Fatalf("protected outbound SO_KEEPALIVE = %d, want 0", opts.enabled)
		}
	})

	t.Run("preserves custom keepalive config", func(t *testing.T) {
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
		if opts.enabled != 1 || opts.idle != 600 || opts.interval != 300 || opts.count != 3 {
			t.Fatalf("protected custom opts = %+v, want {enabled:1 idle:600 interval:300 count:3}", opts)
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
		d := newProtectedDialer(cb, keepalive.NewNoKeepAliveDialer(5*time.Second))
		if conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String()); err == nil {
			conn.Close()
			t.Fatal("expected error when Protect returns false")
		}
		if cb.protectCalls.Load() != 1 {
			t.Fatalf("Protect calls = %d, want 1", cb.protectCalls.Load())
		}
	})
}

func TestInitEngine_DisablesOutboundKeepAlive(t *testing.T) {
	ln, cleanup := startEchoListener(t)
	defer cleanup()

	modes := []struct {
		name      string
		proxyOnly bool
		cfg       *Config
	}{
		{
			name:      "VPN mode",
			proxyOnly: false,
			cfg: &Config{
				NameServers: []string{"1.1.1.1:53"},
				MTU:         1500,
			},
		},
		{
			name:      "proxy-only mode",
			proxyOnly: true,
			cfg: &Config{
				NameServers: []string{"1.1.1.1:53"},
				ProxyPort:   1080,
			},
		},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			_, resolver, _, proxyDialer, err := initEngineWithMode(tc.cfg, nil, tc.proxyOnly)
			if err != nil {
				t.Fatalf("initEngineWithMode: %v", err)
			}
			defer resolver.Close()

			if proxyDialer == nil {
				t.Fatal("expected non-nil proxy dialer")
			}
			if proxyDialer.KeepAlive != keepalive.Disabled {
				t.Fatalf("proxyDialer.KeepAlive = %v, want %v", proxyDialer.KeepAlive, keepalive.Disabled)
			}

			conn, err := proxyDialer.DialContext(context.Background(), "tcp", ln.Addr().String())
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.Close()

			opts := readAndroidKeepAliveOpts(t, conn)
			if opts.enabled != 0 {
				t.Fatalf("%s proxyDialer SO_KEEPALIVE = %d, want 0", tc.name, opts.enabled)
			}
		})
	}
}
