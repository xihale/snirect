package logger

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

// Ensure MultiHandler.Enabled respects the level.
func TestMultiHandler_Enabled(t *testing.T) {
	mh := &MultiHandler{console: &consoleHandler{w: io.Discard}, level: logLevel}
	logLevel.Set(slog.LevelInfo)
	if !mh.Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("Info should be enabled")
	}
	if mh.Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("Debug should be disabled at Info level")
	}
}

type sharedCaptureSink struct {
	mu      *sync.Mutex
	records *[]string
	attrs   []slog.Attr
	groups  []string
}

func newSharedCaptureSink() *sharedCaptureSink {
	var records []string
	return &sharedCaptureSink{
		mu:      &sync.Mutex{},
		records: &records,
	}
}

func (s *sharedCaptureSink) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (s *sharedCaptureSink) Handle(_ context.Context, r slog.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	if len(s.groups) > 0 {
		b.WriteString(strings.Join(s.groups, "."))
		b.WriteByte(':')
	}
	b.WriteString(r.Message)
	for _, a := range s.attrs {
		b.WriteByte(' ')
		b.WriteString(a.Key)
		b.WriteByte('=')
		b.WriteString(a.Value.String())
	}
	r.Attrs(func(a slog.Attr) bool {
		b.WriteByte(' ')
		b.WriteString(a.Key)
		b.WriteByte('=')
		b.WriteString(a.Value.String())
		return true
	})
	*s.records = append(*s.records, b.String())
	return nil
}

func (s *sharedCaptureSink) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &sharedCaptureSink{
		mu:      s.mu,
		records: s.records,
		attrs:   append(append([]slog.Attr(nil), s.attrs...), attrs...),
		groups:  s.groups,
	}
}

func (s *sharedCaptureSink) WithGroup(name string) slog.Handler {
	return &sharedCaptureSink{
		mu:      s.mu,
		records: s.records,
		attrs:   s.attrs,
		groups:  append(append([]string(nil), s.groups...), name),
	}
}

func TestMultiHandler_NilConsoleSkipsConsoleAndDeliversToSinks(t *testing.T) {
	sink := newSharedCaptureSink()
	mh := &MultiHandler{
		console: nil,
		level:   logLevel,
		sinks:   []slog.Handler{sink},
	}

	log := slog.New(mh).With("side", "upstream").WithGroup("tls")
	log.Info("handshake ok", "host", "example.com")

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(*sink.records) != 1 {
		t.Fatalf("expected 1 sink record, got %d", len(*sink.records))
	}
	got := (*sink.records)[0]
	if !strings.Contains(got, "tls:handshake ok") || !strings.Contains(got, "side=upstream") || !strings.Contains(got, "host=example.com") {
		t.Fatalf("unexpected sink record: %q", got)
	}
}

func TestSetConsoleEnabled_TogglesConsoleHandler(t *testing.T) {
	prevSnap := currentSnapshot.Load()
	prevEnabled := consoleEnabled.Load()
	t.Cleanup(func() {
		mu.Lock()
		consoleEnabled.Store(prevEnabled)
		currentSnapshot.Store(prevSnap)
		mu.Unlock()
	})

	var consoleBuf bytes.Buffer
	sink := newSharedCaptureSink()
	initialMH := &MultiHandler{
		console: &consoleHandler{w: &consoleBuf, wMu: &sync.Mutex{}},
		level:   logLevel,
		sinks:   []slog.Handler{sink},
	}
	mu.Lock()
	consoleEnabled.Store(true)
	currentSnapshot.Store(buildSnapshot(initialMH))
	mu.Unlock()

	Default().Info("before-disable")
	if !strings.Contains(consoleBuf.String(), "before-disable") {
		t.Fatalf("expected console output when enabled, got %q", consoleBuf.String())
	}

	SetConsoleEnabled(false)
	snap := currentSnapshot.Load()
	if snap.handler.console != nil {
		t.Fatalf("expected console handler to be nil when disabled")
	}

	consoleBuf.Reset()
	Upstream().WithGroup("net").Info("while-disabled", "host", "example.com")
	if consoleBuf.Len() != 0 {
		t.Fatalf("expected no console output while disabled, got %q", consoleBuf.String())
	}

	sink.mu.Lock()
	recordCount := len(*sink.records)
	lastRecord := ""
	if recordCount > 0 {
		lastRecord = (*sink.records)[recordCount-1]
	}
	sink.mu.Unlock()
	if recordCount != 2 || !strings.Contains(lastRecord, "while-disabled") || !strings.Contains(lastRecord, "side=upstream") {
		t.Fatalf("expected sink to receive record while console disabled, got count=%d last=%q", recordCount, lastRecord)
	}

	SetConsoleEnabled(true)
	snap = currentSnapshot.Load()
	if snap.handler.console == nil {
		t.Fatalf("expected console handler to be restored when re-enabled")
	}
}
