package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/cert"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/logger"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/update"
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
	origFP := networkFingerprintFn
	t.Cleanup(func() { networkFingerprintFn = origFP })
	var fpSeq atomic.Int32
	networkFingerprintFn = func() (networkFingerprint, error) {
		n := fpSeq.Add(1)
		return networkFingerprint{
			IPv4: defaultRouteState{Interface: "eth0", SourceIP: fmt.Sprintf("192.0.2.%d", n)},
		}, nil
	}

	srv := &fakeLifecycleProxy{}
	proxyErr := make(chan error, 1)
	stopSig := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)
	events := make(chan LifecycleEvent, 8)

	done := make(chan error, 1)
	go func() {
		done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, events, 20*time.Millisecond, 0)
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
	err := runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, nil, 20*time.Millisecond, 0)
	if err == nil {
		t.Fatal("expected error when proxyErr fires")
	}
}

func TestRunProxyLoop_DebouncesNetworkChangeBursts(t *testing.T) {
	origFP := networkFingerprintFn
	t.Cleanup(func() { networkFingerprintFn = origFP })
	var fpSeq atomic.Int32
	networkFingerprintFn = func() (networkFingerprint, error) {
		n := fpSeq.Add(1)
		return networkFingerprint{
			IPv4: defaultRouteState{Interface: "eth0", SourceIP: fmt.Sprintf("192.0.2.%d", n)},
		}, nil
	}

	srv := &fakeLifecycleProxy{}
	proxyErr := make(chan error, 1)
	stopSig := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)
	events := make(chan LifecycleEvent, 32)

	const debounce = 40 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, events, debounce, 0)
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

func TestRunProxyLoop_SleepCancelsPendingDebounceAndSuppressesNetworkChanges(t *testing.T) {
	if defaultWakeCooldown != 2500*time.Millisecond {
		t.Fatalf("defaultWakeCooldown = %v, want 2.5s", defaultWakeCooldown)
	}

	t.Run("debounced network change before and during sleep", func(t *testing.T) {
		srv := &fakeLifecycleProxy{}
		proxyErr := make(chan error, 1)
		stopSig := make(chan os.Signal, 1)
		reloadSig := make(chan os.Signal, 1)
		events := make(chan LifecycleEvent, 16)

		const debounce = 60 * time.Millisecond
		const cooldown = 80 * time.Millisecond
		done := make(chan error, 1)
		go func() {
			done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, events, debounce, cooldown)
		}()

		// Interface teardown emits EventNetworkChange shortly before EventSleep.
		events <- EventNetworkChange
		time.Sleep(10 * time.Millisecond)
		events <- EventSleep
		waitForCount(t, &srv.sleepCalls, 1, "OnSleep on EventSleep")

		// Wait past the original debounce window; pending timer must have been cancelled.
		time.Sleep(2 * debounce)
		if got := srv.networkCalls.Load(); got != 0 {
			t.Fatalf("expected 0 OnNetworkChange calls after EventNetworkChange -> EventSleep, got %d", got)
		}

		// Further EventNetworkChange events while asleep must be suppressed.
		events <- EventNetworkChange
		events <- EventNetworkChange
		time.Sleep(2 * debounce)
		if got := srv.networkCalls.Load(); got != 0 {
			t.Fatalf("expected 0 OnNetworkChange calls while asleep, got %d", got)
		}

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

	t.Run("zero-debounce network change suppressed while asleep", func(t *testing.T) {
		srv := &fakeLifecycleProxy{}
		proxyErr := make(chan error, 1)
		stopSig := make(chan os.Signal, 1)
		reloadSig := make(chan os.Signal, 1)
		events := make(chan LifecycleEvent, 8)

		done := make(chan error, 1)
		go func() {
			done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, events, 0, 80*time.Millisecond)
		}()

		events <- EventSleep
		waitForCount(t, &srv.sleepCalls, 1, "OnSleep on EventSleep")

		events <- EventNetworkChange
		time.Sleep(30 * time.Millisecond)
		if got := srv.networkCalls.Load(); got != 0 {
			t.Fatalf("expected 0 OnNetworkChange calls while asleep with zero debounce, got %d", got)
		}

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

func TestRunProxyLoop_WakeCancelsPendingDebounceAndCoalescesCooldownBursts(t *testing.T) {
	origFP := networkFingerprintFn
	t.Cleanup(func() { networkFingerprintFn = origFP })
	var fpSeq atomic.Int32
	networkFingerprintFn = func() (networkFingerprint, error) {
		n := fpSeq.Add(1)
		return networkFingerprint{
			IPv4: defaultRouteState{Interface: "eth0", SourceIP: fmt.Sprintf("192.0.2.%d", n)},
		}, nil
	}

	srv := &fakeLifecycleProxy{}
	proxyErr := make(chan error, 1)
	stopSig := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)
	events := make(chan LifecycleEvent, 16)

	const debounce = 40 * time.Millisecond
	const cooldown = 120 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, events, debounce, cooldown)
	}()

	// EventWake arriving while a debounce timer is armed must cancel it.
	events <- EventNetworkChange
	time.Sleep(10 * time.Millisecond)
	events <- EventWake
	waitForCount(t, &srv.wakeCalls, 1, "OnWake on EventWake")

	// Post-wake DHCP/routing EventNetworkChange bursts within cooldown must be suppressed.
	for range 3 {
		events <- EventNetworkChange
		time.Sleep(15 * time.Millisecond)
	}

	// Wait past the cooldown and debounce windows; still zero OnNetworkChange calls.
	time.Sleep(cooldown + debounce)
	if got := srv.wakeCalls.Load(); got != 1 {
		t.Fatalf("expected 1 OnWake call, got %d", got)
	}
	if got := srv.networkCalls.Load(); got != 0 {
		t.Fatalf("expected 0 OnNetworkChange calls during post-wake cooldown, got %d", got)
	}

	// After cooldown expires, a real network switch must still trigger one debounced OnNetworkChange.
	events <- EventNetworkChange
	events <- EventNetworkChange
	waitForCount(t, &srv.networkCalls, 1, "OnNetworkChange after wake cooldown expiry")
	time.Sleep(2 * debounce)
	if got := srv.networkCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 OnNetworkChange call after cooldown, got %d", got)
	}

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
			done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, evCh, 20*time.Millisecond, 0)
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
	origFP := networkFingerprintFn
	t.Cleanup(func() { networkFingerprintFn = origFP })
	var fpSeq atomic.Int32
	networkFingerprintFn = func() (networkFingerprint, error) {
		n := fpSeq.Add(1)
		return networkFingerprint{
			IPv4: defaultRouteState{Interface: "eth0", SourceIP: fmt.Sprintf("192.0.2.%d", n)},
		}, nil
	}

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
		done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, events, 20*time.Millisecond, 0)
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

func TestRunProxyLoop_RealProxyServer_SleepAndWakeCoalescing(t *testing.T) {
	origFP := networkFingerprintFn
	t.Cleanup(func() { networkFingerprintFn = origFP })
	var fpSeq atomic.Int32
	networkFingerprintFn = func() (networkFingerprint, error) {
		n := fpSeq.Add(1)
		return networkFingerprint{
			IPv4: defaultRouteState{Interface: "eth0", SourceIP: fmt.Sprintf("192.0.2.%d", n)},
		}, nil
	}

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
	events := make(chan LifecycleEvent, 16)

	const debounce = 40 * time.Millisecond
	const cooldown = 120 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, events, debounce, cooldown)
	}()

	// Scenario 1: EventNetworkChange -> EventSleep must preserve DNS cache
	// (CloseIdleConnections=1, FlushCache=0).
	events <- EventNetworkChange
	time.Sleep(10 * time.Millisecond)
	events <- EventSleep
	waitForCount(t, &res.closeIdleCalls, 1, "CloseIdleConnections on EventSleep")
	time.Sleep(2 * debounce)
	if gotClose, gotFlush := res.closeIdleCalls.Load(), res.flushCalls.Load(); gotClose != 1 || gotFlush != 0 {
		t.Fatalf("after EventNetworkChange -> EventSleep: got closeIdle=%d flush=%d, want 1 and 0", gotClose, gotFlush)
	}

	// Scenario 2: EventWake -> EventNetworkChange burst within cooldown must not
	// double-reset (CloseIdleConnections=2, FlushCache=1).
	events <- EventWake
	waitForCount(t, &res.closeIdleCalls, 2, "CloseIdleConnections on EventWake")
	waitForCount(t, &res.flushCalls, 1, "FlushCache on EventWake")
	events <- EventNetworkChange
	time.Sleep(15 * time.Millisecond)
	events <- EventNetworkChange
	time.Sleep(cooldown + debounce)
	if gotClose, gotFlush := res.closeIdleCalls.Load(), res.flushCalls.Load(); gotClose != 2 || gotFlush != 1 {
		t.Fatalf("after EventWake -> cooldown burst: got closeIdle=%d flush=%d, want 2 and 1", gotClose, gotFlush)
	}

	// Scenario 3: EventNetworkChange after cooldown expires triggers a normal reset.
	events <- EventNetworkChange
	waitForCount(t, &res.closeIdleCalls, 3, "CloseIdleConnections after cooldown")
	waitForCount(t, &res.flushCalls, 2, "FlushCache after cooldown")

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
	if err := runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, nil, 0, 0); err != nil {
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

type spyCloseIdleTransport struct {
	closeIdleCalls atomic.Int32
}

func (s *spyCloseIdleTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("unexpected direct RoundTrip")
}

func (s *spyCloseIdleTransport) CloseIdleConnections() {
	s.closeIdleCalls.Add(1)
}

func setupAutoUpdateProxyTestEnv(t *testing.T, upstreamURL string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	config.SetAppDataDirForTest(t, dir)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve ephemeral port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cfgPath := filepath.Join(dir, "config.toml")
	cachePath := filepath.Join(dir, defaultUpstreamCacheFile)
	cfgBody := fmt.Sprintf(`ca_install = "never"
set_proxy = false

[server]
address = "127.0.0.1"
port = %d
pac_host = "127.0.0.1"

[rules]
auto_update = true
cache_file = %q
upstream_urls = [%q]
`, port, defaultUpstreamCacheFile, upstreamURL)
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}

	origConfigFile := configFile
	origPortFlag := portFlag
	origSetProxy := setProxy
	origVerbose := verboseFlag
	origLogLevel := logLevel
	origLifecycleWatcher := newLifecycleWatcherFn
	origRuleFileWatcher := newRuleFileWatcherFn
	origRuleSyncClient := newRuleSyncClientFn
	origLoadActiveRules := loadActiveRulesFn
	origInstallSystemCert := installSystemCertFn
	origCheckSystemCert := checkSystemCertFn
	origHasChrome := hasChromeNSSDBFn
	origHasFirefox := hasFirefoxProfilesFn
	t.Cleanup(func() {
		configFile = origConfigFile
		portFlag = origPortFlag
		setProxy = origSetProxy
		verboseFlag = origVerbose
		logLevel = origLogLevel
		newLifecycleWatcherFn = origLifecycleWatcher
		newRuleFileWatcherFn = origRuleFileWatcher
		newRuleSyncClientFn = origRuleSyncClient
		loadActiveRulesFn = origLoadActiveRules
		installSystemCertFn = origInstallSystemCert
		checkSystemCertFn = origCheckSystemCert
		hasChromeNSSDBFn = origHasChrome
		hasFirefoxProfilesFn = origHasFirefox
	})

	configFile = cfgPath
	portFlag = 0
	setProxy = false
	verboseFlag = false
	logLevel = ""
	newLifecycleWatcherFn = func(context.Context) (lifecycleWatcher, error) {
		return nil, errors.New("disabled in unit test")
	}
	installSystemCertFn = func(string) (bool, error) { return false, nil }
	checkSystemCertFn = func(string) (bool, error) { return true, nil }
	hasChromeNSSDBFn = func() bool { return false }
	hasFirefoxProfilesFn = func() bool { return false }

	return dir, cachePath
}

func TestBootstrapProxy_LoadsRulesOnceAndDoesNotSync(t *testing.T) {
	setupAutoUpdateProxyTestEnv(t, "https://stalled.test/Cealing-Host.json")

	var loadCalls atomic.Int32
	origLoad := loadActiveRulesFn
	loadActiveRulesFn = func(cfg *config.Config, appDir string) (*rules.Rules, error) {
		loadCalls.Add(1)
		return origLoad(cfg, appDir)
	}

	var syncCalls atomic.Int32
	newRuleSyncClientFn = func(r *rules.Rules) *update.RuleSyncClient {
		syncCalls.Add(1)
		c := update.NewRuleSyncClient(r, nil)
		c.Do = func(req *http.Request) (*http.Response, error) {
			<-req.Context().Done()
			return nil, req.Context().Err()
		}
		return c
	}

	cmd := &cobra.Command{}
	start := time.Now()
	env, err := BootstrapProxy(cmd)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("BootstrapProxy() error = %v", err)
	}
	defer env.Cleanup()

	if got := loadCalls.Load(); got != 1 {
		t.Fatalf("BootstrapProxy called loadActiveRules %d times, want 1", got)
	}
	if got := syncCalls.Load(); got != 0 {
		t.Fatalf("BootstrapProxy called newRuleSyncClientFn %d times, want 0", got)
	}
	if env.activeRules == nil {
		t.Fatal("BootstrapProxy returned nil activeRules")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("BootstrapProxy took %v, expected immediate local initialization", elapsed)
	}
}

func TestRunProxy_AsyncStartupSync_ReadyImmediatelyWhenUpstreamStalled(t *testing.T) {
	setupAutoUpdateProxyTestEnv(t, "https://stalled.test/Cealing-Host.json")
	newRuleFileWatcherFn = func([]string, time.Duration) (*ruleFileWatcher, error) {
		return nil, errors.New("watcher disabled in unit test")
	}

	syncStarted := make(chan struct{}, 1)
	newRuleSyncClientFn = func(r *rules.Rules) *update.RuleSyncClient {
		c := update.NewRuleSyncClient(r, nil)
		c.Do = func(req *http.Request) (*http.Response, error) {
			select {
			case syncStarted <- struct{}{}:
			default:
			}
			<-req.Context().Done()
			return nil, req.Context().Err()
		}
		return c
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := &cobra.Command{}
	cmd.SetContext(ctx)

	var syncBeforeReady atomic.Bool
	readyCh := make(chan int, 1)
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- RunProxy(cmd, RunOptions{
			OnReady: func(port int) {
				select {
				case <-syncStarted:
					syncBeforeReady.Store(true)
				default:
				}
				readyCh <- port
			},
		})
	}()

	select {
	case port := <-readyCh:
		elapsed := time.Since(start)
		if port <= 0 {
			t.Fatalf("expected bound ephemeral port > 0, got %d", port)
		}
		if syncBeforeReady.Load() {
			t.Fatal("startup rule sync must not start before OnReady")
		}
		if elapsed > 2*time.Second {
			t.Fatalf("OnReady took %v with stalled upstream, want immediate local readiness", elapsed)
		}
	case err := <-done:
		t.Fatalf("RunProxy exited before OnReady: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OnReady with stalled upstream")
	}

	select {
	case <-syncStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("expected background startup sync to start after OnReady")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunProxy() error = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RunProxy to stop")
	}
}

func TestRunProxy_AsyncStartupSync_SwapsRulesWithoutFileWatcher(t *testing.T) {
	_, cachePath := setupAutoUpdateProxyTestEnv(t, "https://mirror.test/Cealing-Host.json")
	newRuleFileWatcherFn = func([]string, time.Duration) (*ruleFileWatcher, error) {
		return nil, errors.New("watcher disabled in unit test")
	}

	spyTransport := &spyCloseIdleTransport{}
	var receivedSeed atomic.Pointer[rules.Rules]
	newRuleSyncClientFn = func(r *rules.Rules) *update.RuleSyncClient {
		receivedSeed.Store(r)
		return &update.RuleSyncClient{
			Rules: r,
			HTTP:  &http.Client{Transport: spyTransport},
			Do: func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`[[["async-sync-updated.example"], "front.async", "198.51.100.42"]]`)),
				}, nil
			},
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := &cobra.Command{}
	cmd.SetContext(ctx)

	readyCh := make(chan int, 1)
	done := make(chan error, 1)
	go func() {
		done <- RunProxy(cmd, RunOptions{
			OnReady: func(port int) {
				readyCh <- port
			},
		})
	}()

	var port int
	select {
	case port = <-readyCh:
	case err := <-done:
		t.Fatalf("RunProxy exited before OnReady: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OnReady")
	}

	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)
	httpClient := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(3 * time.Second)
	var lastBody string
	found := false
	for time.Now().Before(deadline) {
		resp, err := httpClient.Get("http://" + proxyAddr + "/pac/")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			lastBody = string(b)
			if strings.Contains(lastBody, `"async-sync-updated.example": 1`) {
				found = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !found {
		t.Fatalf("timed out waiting for swapped rules in /pac/ without file watcher; last PAC:\n%s", lastBody)
	}

	if receivedSeed.Load() == nil {
		t.Fatal("expected non-nil active rules snapshot passed to newRuleSyncClientFn")
	}
	waitForCount(t, &spyTransport.closeIdleCalls, 1, "CloseIdleConnections after async sync")

	if _, err := os.Stat(cachePath); err != nil {
		t.Fatalf("expected cache file %s to exist after sync: %v", cachePath, err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunProxy() error = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RunProxy to stop")
	}
}

func TestRunProxy_AsyncStartupSync_CancelStopsInFlightSyncCleanly(t *testing.T) {
	_, cachePath := setupAutoUpdateProxyTestEnv(t, "https://stalled.test/Cealing-Host.json")
	newRuleFileWatcherFn = func([]string, time.Duration) (*ruleFileWatcher, error) {
		return nil, errors.New("watcher disabled in unit test")
	}

	spyTransport := &spyCloseIdleTransport{}
	syncInFlight := make(chan struct{}, 1)
	var syncCanceled atomic.Bool
	newRuleSyncClientFn = func(r *rules.Rules) *update.RuleSyncClient {
		return &update.RuleSyncClient{
			Rules: r,
			HTTP:  &http.Client{Transport: spyTransport},
			Do: func(req *http.Request) (*http.Response, error) {
				select {
				case syncInFlight <- struct{}{}:
				default:
				}
				<-req.Context().Done()
				syncCanceled.Store(true)
				return nil, req.Context().Err()
			},
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := &cobra.Command{}
	cmd.SetContext(ctx)

	readyCh := make(chan int, 1)
	done := make(chan error, 1)
	go func() {
		done <- RunProxy(cmd, RunOptions{
			OnReady: func(port int) {
				readyCh <- port
			},
		})
	}()

	select {
	case <-readyCh:
	case err := <-done:
		t.Fatalf("RunProxy exited before OnReady: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OnReady")
	}

	select {
	case <-syncInFlight:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for background startup sync to start")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunProxy() error = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunProxy did not return promptly after canceling during in-flight sync")
	}

	if !syncCanceled.Load() {
		t.Fatal("expected in-flight startup sync context to be canceled on shutdown")
	}
	if got := spyTransport.closeIdleCalls.Load(); got != 1 {
		t.Fatalf("expected CloseIdleConnections to be called once on shutdown, got %d", got)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatalf("expected no cache file written after canceled sync, stat err = %v", err)
	}
}

type testFingerprintState struct {
	fp  networkFingerprint
	err error
}

func TestRunProxyLoop_GatesNetworkResetsOnFingerprint(t *testing.T) {
	origFP := networkFingerprintFn
	t.Cleanup(func() { networkFingerprintFn = origFP })

	var state atomic.Pointer[testFingerprintState]
	var probeCalls atomic.Int32
	setState := func(fp networkFingerprint, err error) {
		state.Store(&testFingerprintState{fp: fp, err: err})
	}
	networkFingerprintFn = func() (networkFingerprint, error) {
		probeCalls.Add(1)
		s := state.Load()
		return s.fp, s.err
	}

	baseline := networkFingerprint{
		IPv4: defaultRouteState{Interface: "wlan0", SourceIP: "192.168.1.10"},
		IPv6: defaultRouteState{Interface: "wlan0", SourceIP: "2001:db8::10"},
		DNS:  []string{"ns:1.1.1.1", "search:home.arpa"},
	}
	setState(baseline, nil)

	srv := &fakeLifecycleProxy{}
	proxyErr := make(chan error, 1)
	stopSig := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)
	events := make(chan LifecycleEvent, 16)

	const debounce = 20 * time.Millisecond
	done := make(chan error, 1)
	var loopExited atomic.Bool
	go func() {
		defer loopExited.Store(true)
		done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, events, debounce, 0)
	}()
	t.Cleanup(func() {
		if !loopExited.Load() {
			select {
			case stopSig <- syscall.SIGTERM:
			default:
			}
			<-done
		}
	})

	// Initial baseline must be captured on startup.
	waitForCount(t, &probeCalls, 1, "initial baseline fingerprint capture")

	// 1. Identical fingerprint suppresses OnNetworkChange (e.g., Docker/WSL churn).
	events <- EventNetworkChange
	waitForCount(t, &probeCalls, 2, "probe after unchanged network event")
	time.Sleep(2 * debounce)
	if got := srv.networkCalls.Load(); got != 0 {
		t.Fatalf("expected unchanged fingerprint to suppress OnNetworkChange, got %d calls", got)
	}

	// 2. Changed egress IP invokes OnNetworkChange once.
	changedIP := baseline
	changedIP.IPv4.SourceIP = "192.168.1.25"
	setState(changedIP, nil)
	events <- EventNetworkChange
	waitForCount(t, &srv.networkCalls, 1, "OnNetworkChange after egress IP change")

	// 3. Repeat event with same committed IP is suppressed.
	events <- EventNetworkChange
	waitForCount(t, &probeCalls, 4, "probe after repeat IP event")
	time.Sleep(2 * debounce)
	if got := srv.networkCalls.Load(); got != 1 {
		t.Fatalf("expected unchanged committed IP to suppress OnNetworkChange, got %d calls", got)
	}

	// 4. Changed egress interface invokes OnNetworkChange once.
	changedIface := changedIP
	changedIface.IPv4.Interface = "utun3"
	setState(changedIface, nil)
	events <- EventNetworkChange
	waitForCount(t, &srv.networkCalls, 2, "OnNetworkChange after egress interface change")

	// 5. Changed DNS servers invokes OnNetworkChange once.
	changedDNS := changedIface
	changedDNS.DNS = []string{"ns:9.9.9.9", "search:corp.example"}
	setState(changedDNS, nil)
	events <- EventNetworkChange
	waitForCount(t, &srv.networkCalls, 3, "OnNetworkChange after DNS server change")

	// 6. Offline transition (loss of all default routes) invokes OnNetworkChange once.
	offline := networkFingerprint{DNS: changedDNS.DNS}
	if !offline.Offline() {
		t.Fatal("expected empty IPv4/IPv6 fingerprint to report Offline() == true")
	}
	setState(offline, nil)
	events <- EventNetworkChange
	waitForCount(t, &srv.networkCalls, 4, "OnNetworkChange after offline transition")

	// 7. Recovery transition (return of default route, even to the previous IP/interface)
	// invokes OnNetworkChange once.
	setState(changedDNS, nil)
	events <- EventNetworkChange
	waitForCount(t, &srv.networkCalls, 5, "OnNetworkChange after offline recovery")

	// 8. Fingerprint collection error fails open and invokes OnNetworkChange.
	setState(networkFingerprint{}, errors.New("netlink query failed"))
	events <- EventNetworkChange
	waitForCount(t, &srv.networkCalls, 6, "OnNetworkChange fail-open on fingerprint error")

	// Restore valid state; because error invalidated baseline, next event commits cleanly.
	setState(changedDNS, nil)
	events <- EventNetworkChange
	waitForCount(t, &srv.networkCalls, 7, "OnNetworkChange after recovering from fingerprint error")

	// 9. EventWake bypasses fingerprint suppression even when fingerprint is unchanged.
	events <- EventWake
	waitForCount(t, &srv.wakeCalls, 1, "OnWake bypasses fingerprint suppression")

	// 10. EventNetworkForceReset (Linux netlink ENOBUFS) bypasses fingerprint suppression
	// even when the fingerprint is identical to the last committed state.
	events <- EventNetworkForceReset
	waitForCount(t, &srv.networkCalls, 8, "OnNetworkChange on EventNetworkForceReset with unchanged fingerprint")

	stopSig <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runProxyLoop() error = %v, want nil", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runProxyLoop did not exit on SIGTERM")
	}
}

func TestParseResolvConfAndFingerprintHelpers(t *testing.T) {
	raw := []byte(`
# comment line
; semicolon comment
nameserver 1.1.1.1 # inline comment
nameserver 2606:4700:4700::1111
search Example.COM corp.local
domain Corp.Local
options edns0
`)
	got := parseResolvConf(raw)
	want := []string{
		"ns:1.1.1.1",
		"ns:2606:4700:4700::1111",
		"search:example.com,corp.local",
		"domain:corp.local",
	}
	if len(got) != len(want) {
		t.Fatalf("parseResolvConf() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("parseResolvConf()[%d] = %q, want %q", i, got[i], want[i])
		}
	}

	a := networkFingerprint{
		IPv4: defaultRouteState{Interface: "eth0", SourceIP: "192.0.2.10"},
		DNS:  []string{"ns:1.1.1.1"},
	}
	b := networkFingerprint{
		IPv4: defaultRouteState{Interface: "eth0", SourceIP: "192.0.2.10"},
		DNS:  []string{"ns:1.1.1.1"},
	}
	if !a.Equal(b) {
		t.Fatal("expected identical fingerprints to be equal")
	}
	if a.Offline() {
		t.Fatal("expected fingerprint with IPv4 route not to be offline")
	}
	if !strings.Contains(a.String(), "eth0/192.0.2.10") {
		t.Fatalf("unexpected fingerprint String(): %q", a.String())
	}
	if got := (networkFingerprint{}).String(); !strings.HasPrefix(got, "offline") {
		t.Fatalf("expected offline prefix for empty fingerprint, got %q", got)
	}
}

func TestComputeNetworkFingerprint_LocalSmoke(t *testing.T) {
	fp1, err := computeNetworkFingerprint()
	if err != nil {
		t.Fatalf("computeNetworkFingerprint() first call error = %v", err)
	}
	fp2, err := computeNetworkFingerprint()
	if err != nil {
		t.Fatalf("computeNetworkFingerprint() second call error = %v", err)
	}
	if !fp1.Equal(fp2) {
		t.Fatalf("expected deterministic back-to-back fingerprints, got %q vs %q", fp1.String(), fp2.String())
	}
}
