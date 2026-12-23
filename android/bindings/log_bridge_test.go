package core

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/logger"
)

type recordingCallbacks struct {
	ch chan string
}

func (c *recordingCallbacks) OnStatusChanged(status string)                { c.ch <- status }
func (c *recordingCallbacks) Protect(int) bool                             { return true }
func (c *recordingCallbacks) OnEngineStarted()                             {}
func (c *recordingCallbacks) OnEngineError(string)                         {}
func (c *recordingCallbacks) OnEngineStopped(string)                       {}
func (c *recordingCallbacks) OnCertRejected(string)                        {}
func (c *recordingCallbacks) LookupUID(string, int32, string, int32) int32 { return 0 }

func TestMobileSink_DeliversPerSideTags(t *testing.T) {
	cb := &recordingCallbacks{ch: make(chan string, 32)}

	cbMutex.Lock()
	prevCb := lastCb
	lastCb = cb
	cbMutex.Unlock()

	t.Cleanup(func() {
		SetLogLevel("info")
		cbMutex.Lock()
		lastCb = prevCb
		cbMutex.Unlock()
	})

	SetLogLevel("debug")
	installMobileSink()

	logger.Upstream().Info("android-upstream-marker", "host", "example.com", "err", "timeout")
	logger.DNS().Warn("android-dns-marker", "target", "dns.example.com")
	logger.Client().Info("android-client-marker", "process", "com.example.browser", "host", "site.test")
	logger.System().Error("android-system-marker")
	logger.Control().Debug("android-control-marker")

	wants := []struct {
		marker string
		prefix string
		substr string
	}{
		{"android-upstream-marker", "[INFO] [upstream] ", "host=example.com err=timeout"},
		{"android-dns-marker", "[WARN] [dns] ", "host=dns.example.com"},
		{"android-client-marker", "[INFO] [client] [com.example.browser] ", "host=site.test"},
		{"android-system-marker", "[ERROR] [system] ", "android-system-marker"},
		{"android-control-marker", "[DEBUG] [control] ", "android-control-marker"},
	}

	found := make(map[string]string, len(wants))
	deadline := time.After(2 * time.Second)
	for len(found) < len(wants) {
		select {
		case msg := <-cb.ch:
			for _, w := range wants {
				if strings.Contains(msg, w.marker) {
					found[w.marker] = msg
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for mobile sink logs; received %v", found)
		}
	}

	for _, w := range wants {
		got := found[w.marker]
		if !strings.HasPrefix(got, w.prefix) {
			t.Errorf("marker %q: got %q, want prefix %q", w.marker, got, w.prefix)
		}
		if !strings.Contains(got, w.substr) {
			t.Errorf("marker %q: got %q, want substring %q", w.marker, got, w.substr)
		}
	}
}

func TestMobileSink_RespectsLogLevel(t *testing.T) {
	t.Cleanup(func() {
		SetLogLevel("info")
	})

	h := newMobileSinkHandler()
	SetLogLevel("warn")

	if h.Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("Debug should be disabled at warn level")
	}
	if h.Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("Info should be disabled at warn level")
	}
	if !h.Enabled(context.Background(), slog.LevelWarn) {
		t.Fatal("Warn should be enabled at warn level")
	}
	if !h.Enabled(context.Background(), slog.LevelError) {
		t.Fatal("Error should be enabled at warn level")
	}
}
