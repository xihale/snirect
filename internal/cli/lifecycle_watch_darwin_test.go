//go:build darwin

package cli

import (
	"context"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinLifecycleWatcher_PartialStartFallback(t *testing.T) {
	t.Run("power failure falls back to route watcher", func(t *testing.T) {
		var routeStopped atomic.Bool
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		w, err := startDarwinLifecycleWatcher(
			ctx,
			func(_ context.Context, _ *darwinLifecycleWatcher) (func() error, error) {
				return func() error {
					routeStopped.Store(true)
					return nil
				}, nil
			},
			func(_ *darwinLifecycleWatcher) (func() error, func() error, error) {
				return nil, nil, errors.New("IOKit unavailable")
			},
		)
		if err != nil {
			t.Fatalf("expected watcher to succeed with route fallback, got error: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if !routeStopped.Load() {
			t.Fatal("expected route stop function to be called on Close")
		}
		// Second Close must be a safe no-op.
		if err := w.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
	})

	t.Run("route failure falls back to power watcher", func(t *testing.T) {
		var powerStopped, powerCleaned atomic.Bool
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		w, err := startDarwinLifecycleWatcher(
			ctx,
			func(_ context.Context, _ *darwinLifecycleWatcher) (func() error, error) {
				return nil, errors.New("AF_ROUTE denied")
			},
			func(_ *darwinLifecycleWatcher) (func() error, func() error, error) {
				return func() error {
						powerStopped.Store(true)
						return nil
					}, func() error {
						powerCleaned.Store(true)
						return nil
					}, nil
			},
		)
		if err != nil {
			t.Fatalf("expected watcher to succeed with power fallback, got error: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if !powerStopped.Load() || !powerCleaned.Load() {
			t.Fatalf("expected power stop (%v) and cleanup (%v) on Close", powerStopped.Load(), powerCleaned.Load())
		}
	})

	t.Run("both watchers failing returns error", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		_, err := startDarwinLifecycleWatcher(
			ctx,
			func(_ context.Context, _ *darwinLifecycleWatcher) (func() error, error) {
				return nil, errors.New("AF_ROUTE denied")
			},
			func(_ *darwinLifecycleWatcher) (func() error, func() error, error) {
				return nil, nil, errors.New("IOKit unavailable")
			},
		)
		if err == nil {
			t.Fatal("expected error when both route and power watchers fail")
		}
	})
}

func TestHasRelevantDarwinRouteEvent(t *testing.T) {
	makeMsg := func(version, msgType byte) []byte {
		buf := make([]byte, 8)
		binary.LittleEndian.PutUint16(buf[0:2], uint16(len(buf)))
		buf[2] = version
		buf[3] = msgType
		return buf
	}

	for _, tc := range []struct {
		name string
		raw  []byte
		want bool
	}{
		{"RTM_ADD", makeMsg(unix.RTM_VERSION, unix.RTM_ADD), true},
		{"RTM_DELETE", makeMsg(unix.RTM_VERSION, unix.RTM_DELETE), true},
		{"RTM_CHANGE", makeMsg(unix.RTM_VERSION, unix.RTM_CHANGE), true},
		{"RTM_NEWADDR", makeMsg(unix.RTM_VERSION, unix.RTM_NEWADDR), true},
		{"RTM_DELADDR", makeMsg(unix.RTM_VERSION, unix.RTM_DELADDR), true},
		{"RTM_IFINFO", makeMsg(unix.RTM_VERSION, unix.RTM_IFINFO), true},
		{"RTM_IFINFO2 dropped", makeMsg(unix.RTM_VERSION, unix.RTM_IFINFO2), false},
		{"RTM_GET dropped", makeMsg(unix.RTM_VERSION, unix.RTM_GET), false},
		{"wrong RTM_VERSION", makeMsg(unix.RTM_VERSION+1, unix.RTM_ADD), false},
		{"truncated", []byte{4, 0, unix.RTM_VERSION}, false},
		{"short", []byte{1, 2}, false},
		{"RTM_IFINFO2 followed by RTM_NEWADDR", append(makeMsg(unix.RTM_VERSION, unix.RTM_IFINFO2), makeMsg(unix.RTM_VERSION, unix.RTM_NEWADDR)...), true},
		{"two RTM_IFINFO2 messages", append(makeMsg(unix.RTM_VERSION, unix.RTM_IFINFO2), makeMsg(unix.RTM_VERSION, unix.RTM_IFINFO2)...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasRelevantDarwinRouteEvent(tc.raw); got != tc.want {
				t.Fatalf("hasRelevantDarwinRouteEvent(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}
