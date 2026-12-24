package cli

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/cert"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/logger"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"
)

func TestSkipPrivilegedCAInstall(t *testing.T) {
	t.Setenv("INVOCATION_ID", "")
	if skipPrivilegedCAInstall() {
		t.Fatal("empty INVOCATION_ID must not skip")
	}

	t.Setenv("INVOCATION_ID", "00000000000000000000000000000000")
	if os.Geteuid() == 0 {
		if skipPrivilegedCAInstall() {
			t.Fatal("root systemd unit must not skip")
		}
		return
	}
	if !skipPrivilegedCAInstall() {
		t.Fatal("non-root systemd unit must skip")
	}

	// Must not invoke sudo. Missing cert file is enough: CheckCertStatus
	// returns false and we only warn.
	installCA(&config.Config{CAInstall: "auto"}, t.TempDir())
	installCA(&config.Config{CAInstall: "always"}, t.TempDir())
}

type fakeLifecycleProxy struct {
	sleepCalls   atomic.Int32
	wakeCalls    atomic.Int32
	networkCalls atomic.Int32
	reloadCalls  atomic.Int32
	shutdowns    atomic.Int32
	swapCalls    atomic.Int32
	lastRules    atomic.Pointer[rules.Rules]
}

func (f *fakeLifecycleProxy) Listen() error                  { return nil }
func (f *fakeLifecycleProxy) Serve() error                   { return nil }
func (f *fakeLifecycleProxy) Shutdown(context.Context) error { f.shutdowns.Add(1); return nil }
func (f *fakeLifecycleProxy) OnSleep()                       { f.sleepCalls.Add(1) }
func (f *fakeLifecycleProxy) OnWake()                        { f.wakeCalls.Add(1) }
func (f *fakeLifecycleProxy) OnNetworkChange()               { f.networkCalls.Add(1) }
func (f *fakeLifecycleProxy) OnReload()                      { f.reloadCalls.Add(1) }
func (f *fakeLifecycleProxy) SwapRules(r *rules.Rules)       { f.lastRules.Store(r); f.swapCalls.Add(1) }

func waitForCount(t *testing.T, counter *atomic.Int32, want int32, label string) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for counter.Load() < want && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := counter.Load(); got != want {
		t.Fatalf("%s: expected %d calls, got %d", label, want, got)
	}
}

func TestRunProxyLoop_DispatchesLifecycleEventsAndSignals(t *testing.T) {
	srv := &fakeLifecycleProxy{}
	proxyErr := make(chan error, 1)
	stopSig := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)
	events := make(chan LifecycleEvent, 8)

	done := make(chan error, 1)
	go func() {
		done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, events, 20*time.Millisecond)
	}()

	// SIGHUP must call OnReload (not OnNetworkChange, which closes active
	// tunnels) without stopping the loop.
	reloadSig <- syscall.SIGHUP
	waitForCount(t, &srv.reloadCalls, 1, "OnReload on SIGHUP")
	if got := srv.networkCalls.Load(); got != 0 {
		t.Fatalf("SIGHUP must not call OnNetworkChange, got %d calls", got)
	}

	// EventSleep -> OnSleep immediately.
	events <- EventSleep
	waitForCount(t, &srv.sleepCalls, 1, "OnSleep on EventSleep")

	// EventWake -> OnWake immediately.
	events <- EventWake
	waitForCount(t, &srv.wakeCalls, 1, "OnWake on EventWake")

	// EventNetworkChange -> OnNetworkChange after debounce.
	events <- EventNetworkChange
	waitForCount(t, &srv.networkCalls, 1, "OnNetworkChange on EventNetworkChange")

	// Closing the watcher channel must not exit or busy-spin the loop.
	close(events)
	time.Sleep(30 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("runProxyLoop exited unexpectedly after events channel close: %v", err)
	default:
	}

	// SIGTERM cleanly terminates the loop.
	stopSig <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil error on SIGTERM, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runProxyLoop did not exit on SIGTERM")
	}

	// Verify proxyErr propagation.
	proxyErr <- errors.New("listener closed")
	err := runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, nil, 20*time.Millisecond)
	if err == nil {
		t.Fatal("expected error when proxyErr fires")
	}
}

func TestRunProxyLoop_DebouncesNetworkChangeBursts(t *testing.T) {
	srv := &fakeLifecycleProxy{}
	proxyErr := make(chan error, 1)
	stopSig := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)
	events := make(chan LifecycleEvent, 32)

	const debounce = 40 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, events, debounce)
	}()

	// Rapid burst of 10 network-change events must coalesce into a single call.
	for range 10 {
		events <- EventNetworkChange
		time.Sleep(5 * time.Millisecond)
	}
	waitForCount(t, &srv.networkCalls, 1, "coalesced first burst")
	time.Sleep(2 * debounce)
	if got := srv.networkCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 OnNetworkChange call for first burst, got %d", got)
	}

	// A second distinct transition after the debounce window must trigger again.
	events <- EventNetworkChange
	events <- EventNetworkChange
	waitForCount(t, &srv.networkCalls, 2, "coalesced second burst")

	// SIGHUP arriving during a pending debounce window triggers OnReload
	// immediately without cancelling the pending OnNetworkChange debounce.
	events <- EventNetworkChange
	time.Sleep(5 * time.Millisecond)
	reloadSig <- syscall.SIGHUP
	waitForCount(t, &srv.reloadCalls, 1, "SIGHUP triggers OnReload during pending debounce")
	waitForCount(t, &srv.networkCalls, 3, "pending OnNetworkChange still fires after SIGHUP")
	time.Sleep(2 * debounce)
	if got := srv.networkCalls.Load(); got != 3 {
		t.Fatalf("expected exactly 3 OnNetworkChange calls, got %d", got)
	}

	stopSig <- syscall.SIGINT
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil error on SIGINT, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runProxyLoop did not exit on SIGINT")
	}
}

type fakeLifecycleWatcher struct {
	events chan LifecycleEvent
	closed atomic.Int32
}

func (w *fakeLifecycleWatcher) Events() <-chan LifecycleEvent { return w.events }
func (w *fakeLifecycleWatcher) Close() error {
	if w.closed.Add(1) == 1 {
		close(w.events)
	}
	return nil
}

func TestStartLifecycleWatcherSafe_ShutdownAndGracefulDegradation(t *testing.T) {
	orig := newLifecycleWatcherFn
	t.Cleanup(func() { newLifecycleWatcherFn = orig })

	t.Run("closes watcher cleanly on shutdown", func(t *testing.T) {
		fw := &fakeLifecycleWatcher{events: make(chan LifecycleEvent, 2)}
		var observedCtx context.Context
		newLifecycleWatcherFn = func(ctx context.Context) (lifecycleWatcher, error) {
			observedCtx = ctx
			return fw, nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		evCh, closeWatcher := startLifecycleWatcherSafe(ctx)
		if evCh == nil {
			t.Fatal("expected non-nil events channel")
		}
		if observedCtx == nil {
			t.Fatal("expected context to be passed to watcher")
		}

		cancel()
		closeWatcher()
		if fw.closed.Load() != 1 {
			t.Fatalf("expected Close() to be called once, got %d", fw.closed.Load())
		}
		select {
		case <-observedCtx.Done():
		default:
			t.Fatal("expected watcher context to be cancelled")
		}
	})

	t.Run("gracefully degrades when watcher startup fails", func(t *testing.T) {
		newLifecycleWatcherFn = func(context.Context) (lifecycleWatcher, error) {
			return nil, errors.New("dbus unavailable in container")
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		evCh, closeWatcher := startLifecycleWatcherSafe(ctx)
		if evCh != nil {
			t.Fatal("expected nil events channel on watcher startup failure")
		}
		defer closeWatcher()

		// runProxyLoop must keep running cleanly with nil events and still handle SIGHUP + SIGTERM.
		srv := &fakeLifecycleProxy{}
		proxyErr := make(chan error, 1)
		stopSig := make(chan os.Signal, 1)
		reloadSig := make(chan os.Signal, 1)

		done := make(chan error, 1)
		go func() {
			done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, evCh, 20*time.Millisecond)
		}()

		reloadSig <- syscall.SIGHUP
		waitForCount(t, &srv.reloadCalls, 1, "SIGHUP with nil watcher")

		stopSig <- syscall.SIGTERM
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("expected nil error on SIGTERM, got %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("runProxyLoop did not exit on SIGTERM")
		}
	})
}

type spyLifecycleResolver struct {
	closeIdleCalls atomic.Int32
	flushCalls     atomic.Int32
}

func (r *spyLifecycleResolver) Resolve(context.Context, string, net.IP) (string, error) {
	return "127.0.0.1", nil
}
func (r *spyLifecycleResolver) Invalidate(string)     {}
func (r *spyLifecycleResolver) Close() error          { return nil }
func (r *spyLifecycleResolver) CloseIdleConnections() { r.closeIdleCalls.Add(1) }
func (r *spyLifecycleResolver) FlushCache()           { r.flushCalls.Add(1) }

func TestRunProxyLoop_RealProxyServer_LifecycleHooksAndZeroIdleWakeups(t *testing.T) {
	tmp := t.TempDir()
	cm, err := cert.NewCertificateManager(tmp+"/root.crt", tmp+"/root.key")
	if err != nil {
		t.Fatalf("NewCertificateManager: %v", err)
	}
	defer cm.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{
			Address: "127.0.0.1",
			Port:    0,
		},
	}

	res := &spyLifecycleResolver{}
	srv := proxy.NewProxyServer(cfg, &rules.Rules{}, cm, res)
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	proxyErr := make(chan error, 1)
	go func() { proxyErr <- srv.Serve() }()
	defer func() {
		sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer scancel()
		_ = srv.Shutdown(sctx)
	}()

	stopSig := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)
	events := make(chan LifecycleEvent, 8)

	done := make(chan error, 1)
	go func() {
		done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, events, 20*time.Millisecond)
	}()

	// Idle window: zero lifecycle callbacks must fire without OS events.
	time.Sleep(150 * time.Millisecond)
	if res.closeIdleCalls.Load() != 0 || res.flushCalls.Load() != 0 {
		t.Fatalf("expected 0 idle callbacks, got closeIdle=%d flush=%d",
			res.closeIdleCalls.Load(), res.flushCalls.Load())
	}

	// Sleep: closes idle DNS pools without flushing cache.
	events <- EventSleep
	waitForCount(t, &res.closeIdleCalls, 1, "CloseIdleConnections on EventSleep")
	if res.flushCalls.Load() != 0 {
		t.Fatalf("OnSleep must not flush DNS cache, got %d", res.flushCalls.Load())
	}

	// Wake: closes idle DNS pools and flushes cache.
	events <- EventWake
	waitForCount(t, &res.closeIdleCalls, 2, "CloseIdleConnections on EventWake")
	waitForCount(t, &res.flushCalls, 1, "FlushCache on EventWake")

	// Network change: closes idle DNS pools and flushes cache.
	events <- EventNetworkChange
	waitForCount(t, &res.closeIdleCalls, 3, "CloseIdleConnections on EventNetworkChange")
	waitForCount(t, &res.flushCalls, 2, "FlushCache on EventNetworkChange")

	// Listener must remain open across OnSleep, OnWake, and OnNetworkChange.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.Server.Port)), time.Second)
	if err != nil {
		t.Fatalf("proxy listener closed unexpectedly after lifecycle events: %v", err)
	}
	_ = conn.Close()

	stopSig <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil error on SIGTERM, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runProxyLoop did not exit on SIGTERM")
	}
}

func TestProxyEnvCleanup_FlushesShutdownLogs(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "shutdown.log")
	logger.SetConsoleEnabled(false)
	t.Cleanup(func() {
		_ = logger.Close()
		logger.SetConsoleEnabled(true)
	})
	if err := logger.SetOutput(logPath); err != nil {
		t.Fatalf("logger.SetOutput() error = %v", err)
	}

	srv := &fakeLifecycleProxy{}
	proxyErr := make(chan error, 1)
	stopSig := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)

	stopSig <- syscall.SIGTERM
	if err := runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, nil, 0); err != nil {
		t.Fatalf("runProxyLoop() error = %v", err)
	}

	env := &ProxyEnv{}
	env.Cleanup()

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile(%s) error = %v", logPath, err)
	}
	if !strings.Contains(string(data), "shutting down") {
		t.Fatalf("expected shutdown log line to be flushed to %s, got %q", logPath, string(data))
	}
}
