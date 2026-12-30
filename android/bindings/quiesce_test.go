package core

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"
)

type quiesceMockResolver struct {
	flushCalls atomic.Int32
	idleCalls  atomic.Int32
}

func (r *quiesceMockResolver) Resolve(context.Context, string, net.IP) (string, error) {
	return "127.0.0.1", nil
}
func (r *quiesceMockResolver) Invalidate(string)     {}
func (r *quiesceMockResolver) Close() error          { return nil }
func (r *quiesceMockResolver) FlushCache()           { r.flushCalls.Add(1) }
func (r *quiesceMockResolver) CloseIdleConnections() { r.idleCalls.Add(1) }

func TestQuiesceHooks_NoOpWhenStoppedAndForwardWhenRunning(t *testing.T) {
	// Ensure clean state before and after test.
	appState.mu.Lock()
	prevEngine := appState.engine
	appState.engine = engineParts{}
	appState.mu.Unlock()
	t.Cleanup(func() {
		appState.mu.Lock()
		appState.engine = prevEngine
		appState.mu.Unlock()
	})

	// Safe no-ops when no engine is running.
	OnSleep()
	OnWake()
	OnNetworkChange()

	res := &quiesceMockResolver{}
	ps := proxy.NewProxyServer(&config.Config{}, rules.NewRules(), nil, res)

	appState.mu.Lock()
	appState.engine.proxyServer = ps
	appState.mu.Unlock()

	OnSleep()
	if res.idleCalls.Load() != 1 || res.flushCalls.Load() != 0 {
		t.Fatalf("after OnSleep: idle=%d flush=%d, want 1 and 0", res.idleCalls.Load(), res.flushCalls.Load())
	}

	OnWake()
	if res.idleCalls.Load() != 2 || res.flushCalls.Load() != 1 {
		t.Fatalf("after OnWake: idle=%d flush=%d, want 2 and 1", res.idleCalls.Load(), res.flushCalls.Load())
	}

	OnNetworkChange()
	if res.idleCalls.Load() != 3 || res.flushCalls.Load() != 2 {
		t.Fatalf("after OnNetworkChange: idle=%d flush=%d, want 3 and 2", res.idleCalls.Load(), res.flushCalls.Load())
	}
}

func TestOnSleep_ReleasesOSMemoryAfterProxyQuiesceAndNoOpsWhenStopped(t *testing.T) {
	appState.mu.Lock()
	prevEngine := appState.engine
	prevFree := appState.freeOSMemory
	appState.engine = engineParts{}
	appState.mu.Unlock()
	t.Cleanup(func() {
		appState.mu.Lock()
		appState.engine = prevEngine
		appState.freeOSMemory = prevFree
		appState.mu.Unlock()
	})

	var freeCalls atomic.Int32
	var idleAtFree atomic.Int32
	res := &quiesceMockResolver{}

	appState.mu.Lock()
	appState.freeOSMemory = func() {
		idleAtFree.Store(res.idleCalls.Load())
		freeCalls.Add(1)
	}
	appState.mu.Unlock()

	// Stopped engine: OnSleep must be a no-op and must not call freeOSMemory.
	OnSleep()
	if got := freeCalls.Load(); got != 0 {
		t.Fatalf("expected 0 freeOSMemory calls when stopped, got %d", got)
	}

	ps := proxy.NewProxyServer(&config.Config{}, rules.NewRules(), nil, res)
	appState.mu.Lock()
	appState.engine.proxyServer = ps
	appState.mu.Unlock()

	// Running engine: OnSleep calls ps.OnSleep() first, then freeOSMemory().
	OnSleep()
	if got := res.idleCalls.Load(); got != 1 {
		t.Fatalf("after OnSleep: idle=%d, want 1", got)
	}
	if got := freeCalls.Load(); got != 1 {
		t.Fatalf("after OnSleep: freeOSMemory calls=%d, want 1", got)
	}
	if got := idleAtFree.Load(); got != 1 {
		t.Fatalf("expected ps.OnSleep() to complete before freeOSMemory(): idle seen in hook=%d, want 1", got)
	}

	// OnWake and OnNetworkChange must not trigger freeOSMemory.
	OnWake()
	OnNetworkChange()
	if got := freeCalls.Load(); got != 1 {
		t.Fatalf("expected freeOSMemory calls to remain 1 after wake/network change, got %d", got)
	}
}

func TestOnLightSleep_ReleasesOSMemoryAfterProxyQuiesceAndPreservesDNSFlights(t *testing.T) {
	appState.mu.Lock()
	prevEngine := appState.engine
	prevFree := appState.freeOSMemory
	appState.engine = engineParts{}
	appState.mu.Unlock()
	t.Cleanup(func() {
		appState.mu.Lock()
		appState.engine = prevEngine
		appState.freeOSMemory = prevFree
		appState.mu.Unlock()
	})

	var freeCalls atomic.Int32
	var idleAtFree atomic.Int32
	res := &quiesceMockResolver{}

	appState.mu.Lock()
	appState.freeOSMemory = func() {
		idleAtFree.Store(res.idleCalls.Load())
		freeCalls.Add(1)
	}
	appState.mu.Unlock()

	// Stopped engine: OnLightSleep must be a no-op and must not call freeOSMemory.
	OnLightSleep()
	if got := freeCalls.Load(); got != 0 {
		t.Fatalf("expected 0 freeOSMemory calls when stopped, got %d", got)
	}

	ps := proxy.NewProxyServer(&config.Config{}, rules.NewRules(), nil, res)
	bridge := &netstackBridge{}
	dnsCtx := bridge.dnsFlightContext()

	appState.mu.Lock()
	appState.engine.proxyServer = ps
	appState.engine.bridge = bridge
	appState.mu.Unlock()

	// Running engine: OnLightSleep calls ps.OnLightSleep() first, then freeOSMemory(),
	// without flushing DNS cache or resetting in-flight TUN DNS queries.
	OnLightSleep()
	if got := res.idleCalls.Load(); got != 1 {
		t.Fatalf("after OnLightSleep: idle=%d, want 1", got)
	}
	if got := res.flushCalls.Load(); got != 0 {
		t.Fatalf("after OnLightSleep: flush=%d, want 0", got)
	}
	if got := freeCalls.Load(); got != 1 {
		t.Fatalf("after OnLightSleep: freeOSMemory calls=%d, want 1", got)
	}
	if got := idleAtFree.Load(); got != 1 {
		t.Fatalf("expected ps.OnLightSleep() to complete before freeOSMemory(): idle seen in hook=%d, want 1", got)
	}
	if err := dnsCtx.Err(); err != nil {
		t.Fatalf("OnLightSleep must not reset in-flight TUN DNS queries, got %v", err)
	}

	// Deep Doze (OnSleep) still resets in-flight TUN DNS queries.
	OnSleep()
	if err := dnsCtx.Err(); err == nil {
		t.Fatal("expected OnSleep to reset in-flight TUN DNS queries")
	}
}
