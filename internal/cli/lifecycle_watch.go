package cli

import (
	"context"
	"time"

	"github.com/xihale/snirect/internal/logger"
)

// LifecycleEvent represents an OS-level power or network transition relevant
// to the desktop proxy lifecycle.
type LifecycleEvent uint8

const (
	EventSleep LifecycleEvent = iota + 1
	EventWake
	EventNetworkChange
)

// String returns a human-readable name for the lifecycle event.
func (e LifecycleEvent) String() string {
	switch e {
	case EventSleep:
		return "sleep"
	case EventWake:
		return "wake"
	case EventNetworkChange:
		return "network_change"
	default:
		return "unknown"
	}
}

const (
	defaultNetworkDebounce = 300 * time.Millisecond
	defaultWakeCooldown    = 2500 * time.Millisecond
)

// lifecycleWatcher emits OS power and network events until closed or until its
// context is cancelled.
type lifecycleWatcher interface {
	Events() <-chan LifecycleEvent
	Close() error
}

// newLifecycleWatcherFn is overridden in unit tests to inject fake watchers or
// simulate initialization failures.
var newLifecycleWatcherFn = startLifecycleWatcher

// startLifecycleWatcherSafe starts the platform lifecycle watcher and returns
// its event channel alongside a cleanup function. If watcher initialization
// fails (for example, in a restricted container without D-Bus), it logs a
// warning and returns a nil channel so the proxy continues serving without any
// polling fallback.
func startLifecycleWatcherSafe(ctx context.Context) (<-chan LifecycleEvent, func()) {
	w, err := newLifecycleWatcherFn(ctx)
	if err != nil {
		logger.Control().Warn("OS lifecycle event watcher unavailable; continuing without automatic sleep/network notifications", "error", err)
		return nil, func() {}
	}
	return w.Events(), func() {
		if closeErr := w.Close(); closeErr != nil {
			logger.Control().Debug("failed to close lifecycle watcher cleanly", "error", closeErr)
		}
	}
}

// sendLifecycleEvent performs a non-blocking send to ch so OS callbacks and
// socket readers never stall if the consumer is busy or shutting down.
func sendLifecycleEvent(ch chan<- LifecycleEvent, ev LifecycleEvent) {
	select {
	case ch <- ev:
	default:
	}
}
