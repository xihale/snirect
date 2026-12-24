package dns

import (
	"context"
	"errors"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
)

type blockingRoundTripper struct {
	started  chan struct{}
	requests atomic.Int32
	canceled atomic.Int32
}

func (b *blockingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	b.requests.Add(1)
	select {
	case b.started <- struct{}{}:
	default:
	}

	<-req.Context().Done()
	if errors.Is(req.Context().Err(), context.Canceled) {
		b.canceled.Add(1)
	}
	return nil, req.Context().Err()
}

func TestResolver_AutoECSCancelOnClose(t *testing.T) {
	rt := &blockingRoundTripper{started: make(chan struct{}, 8)}
	r := NewResolver(&config.Config{ECS: "auto"}, nil, withAutoECSTransport(rt))

	// Wait for both IPv4 and IPv6 detectPublicIP goroutines to enter RoundTrip.
	deadline := time.After(2 * time.Second)
	for i := 0; i < 2; i++ {
		select {
		case <-rt.started:
		case <-deadline:
			t.Fatalf("timed out waiting for Auto-ECS requests to start (started=%d)", rt.requests.Load())
		}
	}

	closeStart := time.Now()
	if err := r.Close(); err != nil {
		t.Fatalf("Close() returned error: %v", err)
	}

	done := make(chan struct{})
	go func() {
		r.autoECSWg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatalf("Auto-ECS goroutines did not exit promptly after Close()")
	}

	if elapsed := time.Since(closeStart); elapsed > 1*time.Second {
		t.Fatalf("Auto-ECS cancellation took too long: %v", elapsed)
	}
	if got := rt.canceled.Load(); got != 2 {
		t.Fatalf("expected 2 canceled requests (IPv4 + IPv6), got %d", got)
	}
	if got := rt.requests.Load(); got != 2 {
		t.Fatalf("expected no fallback endpoints attempted after Close, got %d requests", got)
	}

	// Verify Close is idempotent and nil-safe.
	if err := r.Close(); err != nil {
		t.Fatalf("second Close() returned error: %v", err)
	}
	var nilResolver *Resolver
	if err := nilResolver.Close(); err != nil {
		t.Fatalf("nil Resolver.Close() returned error: %v", err)
	}
}

func TestResolver_WithDisableAutoECS(t *testing.T) {
	rt := &blockingRoundTripper{started: make(chan struct{}, 8)}
	r := NewResolver(&config.Config{ECS: "auto"}, nil, WithDisableAutoECS(), withAutoECSTransport(rt))
	defer func() { _ = r.Close() }()

	// Give any erroneously spawned goroutine a brief window to start.
	time.Sleep(25 * time.Millisecond)

	if got := rt.requests.Load(); got != 0 {
		t.Fatalf("expected 0 Auto-ECS HTTP requests when WithDisableAutoECS is set, got %d", got)
	}

	buf := make([]byte, 1<<16)
	n := runtime.Stack(buf, true)
	stack := string(buf[:n])
	if strings.Contains(stack, "initAutoECS") || strings.Contains(stack, "detectPublicIP") {
		t.Fatalf("unexpected Auto-ECS goroutine running when WithDisableAutoECS is set")
	}
}
