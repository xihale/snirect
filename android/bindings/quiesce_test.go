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
