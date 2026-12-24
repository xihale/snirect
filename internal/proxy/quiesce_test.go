package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/rules"
)

type quiesceTrackingResolver struct {
	resolveFn  func(ctx context.Context, host string, clientIP net.IP) (string, error)
	flushCount atomic.Int32
	idleCount  atomic.Int32
}

func (r *quiesceTrackingResolver) Resolve(ctx context.Context, host string, clientIP net.IP) (string, error) {
	if r.resolveFn != nil {
		return r.resolveFn(ctx, host, clientIP)
	}
	return "127.0.0.1", nil
}

func (r *quiesceTrackingResolver) Invalidate(string) {}
func (r *quiesceTrackingResolver) Close() error      { return nil }
func (r *quiesceTrackingResolver) FlushCache()       { r.flushCount.Add(1) }
func (r *quiesceTrackingResolver) CloseIdleConnections() {
	r.idleCount.Add(1)
}

func TestProxyServer_QuiesceHooks_CancelStalledDialAndKeepListenerBound(t *testing.T) {
	started := make(chan struct{})
	res := &quiesceTrackingResolver{
		resolveFn: func(ctx context.Context, host string, _ net.IP) (string, error) {
			if host == "stalled.example.com" {
				select {
				case <-started:
				default:
					close(started)
				}
				<-ctx.Done()
				return "", ctx.Err()
			}
			return "127.0.0.1", nil
		},
	}

	cfg := &config.Config{
		Server: config.ServerConfig{
			Address: "127.0.0.1",
			Port:    0,
			PACHost: "127.0.0.1",
		},
		Timeout: config.TimeoutConfig{Dial: 10},
	}
	ps := NewProxyServer(cfg, rules.NewRules(), &mockCertificateManager{}, res)
	if err := ps.Listen(); err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	go func() { _ = ps.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ps.Shutdown(ctx)
	}()

	// Verify OnNetworkChange cancels an in-flight stalled resolve/dial immediately.
	errCh := make(chan error, 1)
	go func() {
		_, err := ps.connectToRemote(context.Background(), "stalled.example.com", "443", "127.0.0.1:12345", "stalled.example.com", "stalled.example.com", []string{"http/1.1"})
		errCh <- err
	}()

	<-started
	ps.OnNetworkChange()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled after OnNetworkChange, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight dial was not cancelled promptly by OnNetworkChange")
	}

	if res.idleCount.Load() != 1 || res.flushCount.Load() != 1 {
		t.Fatalf("expected OnNetworkChange to call CloseIdleConnections(1) and FlushCache(1), got idle=%d flush=%d", res.idleCount.Load(), res.flushCount.Load())
	}

	// Verify a fresh dial immediately succeeds after OnNetworkChange.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	conn, err := ps.dialOutbound(context.Background(), ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("new dialOutbound after OnNetworkChange failed: %v", err)
	}
	_ = conn.Close()

	// Verify OnSleep cancels dial epoch and closes idle connections, while OnWake also flushes cache.
	sleepCtx, sleepCancel := ps.withDialEpoch(context.Background())
	defer sleepCancel()
	ps.OnSleep()
	select {
	case <-sleepCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("OnSleep did not cancel active dial epoch context")
	}
	if res.idleCount.Load() != 2 || res.flushCount.Load() != 1 {
		t.Fatalf("expected OnSleep to call CloseIdleConnections without FlushCache, got idle=%d flush=%d", res.idleCount.Load(), res.flushCount.Load())
	}

	wakeCtx, wakeCancel := ps.withDialEpoch(context.Background())
	defer wakeCancel()
	ps.OnWake()
	select {
	case <-wakeCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("OnWake did not cancel active dial epoch context")
	}
	if res.idleCount.Load() != 3 || res.flushCount.Load() != 2 {
		t.Fatalf("expected OnWake to call CloseIdleConnections and FlushCache, got idle=%d flush=%d", res.idleCount.Load(), res.flushCount.Load())
	}

	// Verify the proxy HTTP listener remained bound and serving throughout.
	resp, err := http.Get("http://" + ps.listener.Addr().String() + "/pac/test")
	if err != nil {
		t.Fatalf("proxy listener should remain bound after quiesce hooks: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /pac/test, got %d", resp.StatusCode)
	}
}

func TestProxyServer_ConcurrentQuiesceHooks(t *testing.T) {
	res := &quiesceTrackingResolver{}
	ps := NewProxyServer(&config.Config{}, rules.NewRules(), &mockCertificateManager{}, res)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				ctx, cancel := ps.withDialEpoch(context.Background())
				_ = ctx.Err()
				cancel()
			}
		}()
	}
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				ps.OnSleep()
				ps.OnWake()
				ps.OnNetworkChange()
			}
		}()
	}
	wg.Wait()
}

func TestProxyServer_QuiesceHooks_CloseActiveTunnelsAndAcceptNewConnections(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()

	var upClosedMu sync.Mutex
	var upClosedCh chan struct{}
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() {
					_ = conn.Close()
					upClosedMu.Lock()
					ch := upClosedCh
					upClosedMu.Unlock()
					if ch != nil {
						select {
						case ch <- struct{}{}:
						default:
						}
					}
				}()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	cfg := &config.Config{
		Server: config.ServerConfig{
			Address: "127.0.0.1",
			Port:    0,
			PACHost: "127.0.0.1",
		},
		Timeout: config.TimeoutConfig{Dial: 5},
	}
	ps := NewProxyServer(cfg, rules.NewRules(), &mockCertificateManager{}, &quiesceTrackingResolver{})
	ps.SetIdleTimeout(5 * time.Minute)
	if err := ps.Listen(); err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	go func() { _ = ps.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ps.Shutdown(ctx)
	}()

	openTunnel := func(t *testing.T) (net.Conn, *bufio.Reader) {
		t.Helper()
		c, err := net.DialTimeout("tcp", ps.listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upLn.Addr().String(), upLn.Addr().String()); err != nil {
			_ = c.Close()
			t.Fatalf("write CONNECT: %v", err)
		}
		br := bufio.NewReader(c)
		statusLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "200") {
			_ = c.Close()
			t.Fatalf("unexpected CONNECT response %q (err=%v)", statusLine, err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				_ = c.Close()
				t.Fatalf("read CONNECT headers: %v", err)
			}
			if line == "\r\n" {
				break
			}
		}
		if _, err := c.Write([]byte("ping")); err != nil {
			_ = c.Close()
			t.Fatalf("write tunnel ping: %v", err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
			_ = c.Close()
			t.Fatalf("read tunnel echo: got %q err=%v", string(buf), err)
		}
		return c, br
	}

	hooks := []struct {
		name string
		fn   func()
	}{
		{"OnSleep", ps.OnSleep},
		{"OnWake", ps.OnWake},
		{"OnNetworkChange", ps.OnNetworkChange},
	}

	for _, h := range hooks {
		t.Run(h.name, func(t *testing.T) {
			closed := make(chan struct{}, 1)
			upClosedMu.Lock()
			upClosedCh = closed
			upClosedMu.Unlock()

			clientConn, br := openTunnel(t)
			defer clientConn.Close()

			ps.mu.Lock()
			trackedBefore := len(ps.hijackedConns)
			ps.mu.Unlock()
			if trackedBefore != 1 {
				t.Fatalf("expected 1 tracked hijacked conn before %s, got %d", h.name, trackedBefore)
			}

			h.fn()

			// Client side must see EOF/close immediately (not wait for 5m idle timeout).
			_ = clientConn.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := br.Read(make([]byte, 1)); err == nil {
				t.Fatalf("expected client tunnel conn to be closed by %s", h.name)
			}

			// Upstream side must also be closed as tunnelWithIdle tears down both ends.
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Fatalf("upstream tunnel conn was not closed promptly by %s", h.name)
			}

			// All tunnelWithIdle goroutines and hijackedWG tracking must release cleanly.
			wgDone := make(chan struct{})
			go func() {
				ps.hijackedWG.Wait()
				close(wgDone)
			}()
			select {
			case <-wgDone:
			case <-time.After(time.Second):
				t.Fatalf("hijackedWG did not drain promptly after %s", h.name)
			}

			ps.mu.Lock()
			trackedAfter := len(ps.hijackedConns)
			shuttingDown := ps.shuttingDown
			ps.mu.Unlock()
			if trackedAfter != 0 {
				t.Fatalf("expected 0 tracked hijacked conns after %s, got %d", h.name, trackedAfter)
			}
			if shuttingDown {
				t.Fatalf("%s must not set shuttingDown", h.name)
			}
		})
	}

	// Subsequent CONNECT tunnel on the same listener must succeed after all lifecycle hooks.
	upClosedMu.Lock()
	upClosedCh = nil
	upClosedMu.Unlock()
	nextConn, _ := openTunnel(t)
	_ = nextConn.Close()
}
