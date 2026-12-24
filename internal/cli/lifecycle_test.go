package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/logger"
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

func TestDetectWakeJump(t *testing.T) {
	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	if detectWakeJump(base, base.Add(5*time.Second), 5*time.Second, 15*time.Second) {
		t.Fatal("normal 5s tick must not trigger wake jump")
	}
	if detectWakeJump(base, base.Add(19*time.Second), 5*time.Second, 15*time.Second) {
		t.Fatal("delta below expectedInterval+threshold must not trigger wake jump")
	}
	if !detectWakeJump(base, base.Add(20*time.Second), 5*time.Second, 15*time.Second) {
		t.Fatal("delta at expectedInterval+threshold must trigger wake jump")
	}
	if detectWakeJump(base, base.Add(-30*time.Second), 5*time.Second, 15*time.Second) {
		t.Fatal("backward wall-clock step must not trigger wake jump")
	}
}

type fakeLifecycleProxy struct {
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
func (f *fakeLifecycleProxy) OnWake()                        { f.wakeCalls.Add(1) }
func (f *fakeLifecycleProxy) OnNetworkChange()               { f.networkCalls.Add(1) }
func (f *fakeLifecycleProxy) OnReload()                      { f.reloadCalls.Add(1) }
func (f *fakeLifecycleProxy) SwapRules(r *rules.Rules)       { f.lastRules.Store(r); f.swapCalls.Add(1) }

func TestRunProxyLoop_SIGHUPAndWakeJumpDoNotShutdown(t *testing.T) {
	srv := &fakeLifecycleProxy{}
	proxyErr := make(chan error, 1)
	stopSig := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)
	wakeTick := make(chan time.Time, 4)

	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	now := base

	done := make(chan error, 1)
	go func() {
		done <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, wakeTick, 5*time.Second, 15*time.Second, func() time.Time {
			return now
		})
	}()

	// SIGHUP must call OnReload (not OnNetworkChange, which closes active
	// tunnels) without stopping the loop.
	reloadSig <- syscall.SIGHUP
	deadline := time.Now().Add(time.Second)
	for srv.reloadCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if srv.reloadCalls.Load() != 1 {
		t.Fatalf("expected 1 OnReload call on SIGHUP, got %d", srv.reloadCalls.Load())
	}
	if got := srv.networkCalls.Load(); got != 0 {
		t.Fatalf("SIGHUP must not call OnNetworkChange, got %d calls", got)
	}

	// Normal tick must not trigger OnWake.
	wakeTick <- base.Add(5 * time.Second)
	// Clock jump tick (+30s from previous tick) must trigger OnWake without exiting.
	wakeTick <- base.Add(35 * time.Second)
	deadline = time.Now().Add(time.Second)
	for srv.wakeCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if srv.wakeCalls.Load() != 1 {
		t.Fatalf("expected 1 OnWake call after clock jump, got %d", srv.wakeCalls.Load())
	}

	// Loop must still be running (no premature exit).
	select {
	case err := <-done:
		t.Fatalf("runProxyLoop exited unexpectedly: %v", err)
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
	err := runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, wakeTick, 5*time.Second, 15*time.Second, time.Now)
	if err == nil {
		t.Fatal("expected error when proxyErr fires")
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
	wakeTick := make(chan time.Time, 1)

	stopSig <- syscall.SIGTERM
	if err := runProxyLoop(srv, proxyErr, stopSig, reloadSig, nil, nil, wakeTick, 5*time.Second, 15*time.Second, time.Now); err != nil {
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
