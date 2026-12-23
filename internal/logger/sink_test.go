package logger

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

type testLogValuer string

func (v testLogValuer) LogValue() slog.Value {
	return slog.StringValue(string(v))
}

func TestSinkHandler_AndroidPreset(t *testing.T) {
	type emitted struct {
		level slog.Level
		line  string
	}
	var got []emitted

	base := NewSinkHandler(SinkOptions{
		ExtractProcess: true,
		Emit: func(lvl slog.Level, line string) {
			got = append(got, emitted{level: lvl, line: line})
		},
	})

	// Derive child handlers to verify immutable WithAttrs / WithGroup state and
	// that empty group names are ignored.
	withSide := base.WithAttrs([]slog.Attr{slog.String("side", "upstream")})
	withGroup := withSide.WithGroup("").WithGroup("conn").WithGroup("")

	rec := slog.NewRecord(time.Date(2026, 11, 21, 9, 8, 7, 0, time.UTC), slog.LevelWarn, "dial failed", 0)
	rec.AddAttrs(
		slog.Attr{}, // empty attr must be skipped
		slog.Any("process", testLogValuer("com.example.app")),
		slog.String("target", "example.com"),
		slog.String("err", "timeout"),
		slog.Group("net", slog.Int("port", 443)),
	)

	if err := withGroup.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle() error = %v", err)
	}

	// Ensure parent handler was not mutated by child WithAttrs / WithGroup.
	parentRec := slog.NewRecord(time.Date(2026, 11, 21, 9, 8, 8, 0, time.UTC), slog.LevelInfo, "plain message", 0)
	parentRec.AddAttrs(
		slog.String("host", "primary.test"),
		slog.String("target", "fallback.test"),
	)
	if err := base.Handle(context.Background(), parentRec); err != nil {
		t.Fatalf("parent Handle() error = %v", err)
	}

	if len(got) != 2 {
		t.Fatalf("got %d emitted lines, want 2", len(got))
	}

	wantChild := "[upstream] [com.example.app] dial failed host=example.com conn.err=timeout conn.net.port=443"
	if got[0].level != slog.LevelWarn || got[0].line != wantChild {
		t.Fatalf("child emit:\n got: (%v) %q\nwant: (%v) %q", got[0].level, got[0].line, slog.LevelWarn, wantChild)
	}

	// When host is already set, target must remain in trailing attributes.
	wantParent := "plain message host=primary.test target=fallback.test"
	if got[1].level != slog.LevelInfo || got[1].line != wantParent {
		t.Fatalf("parent emit:\n got: (%v) %q\nwant: (%v) %q", got[1].level, got[1].line, slog.LevelInfo, wantParent)
	}
}

func TestSinkHandler_IOSPreset(t *testing.T) {
	var got []string

	base := NewSinkHandler(SinkOptions{
		TimeFormat:   "15:04:05",
		IncludeLevel: true,
		Emit: func(_ slog.Level, line string) {
			got = append(got, line)
		},
	})

	h := base.WithAttrs([]slog.Attr{slog.String("side", "control")}).WithGroup("").WithGroup("req")

	ts := time.Date(2026, 11, 21, 9, 8, 7, 0, time.UTC)
	rec1 := slog.NewRecord(ts, slog.LevelInfo, "tunnel started", 0)
	rec1.AddAttrs(
		slog.Attr{},
		slog.Any("target", testLogValuer("example.com")),
		slog.String("process", "neagent"), // ExtractProcess is false -> stays in trailing attrs
	)
	if err := h.Handle(context.Background(), rec1); err != nil {
		t.Fatalf("Handle(rec1) error = %v", err)
	}

	// Zero timestamp omits timestamp while keeping [LEVEL] as first bracketed token.
	rec2 := slog.NewRecord(time.Time{}, slog.LevelError, "dns timeout", 0)
	rec2.AddAttrs(slog.String("side", "dns"), slog.String("host", "dns.google"))
	if err := base.Handle(context.Background(), rec2); err != nil {
		t.Fatalf("Handle(rec2) error = %v", err)
	}

	if len(got) != 2 {
		t.Fatalf("got %d lines, want 2", len(got))
	}

	want1 := "09:08:07 [INFO] [control] tunnel started host=example.com req.process=neagent"
	if got[0] != want1 {
		t.Fatalf("rec1:\n got: %q\nwant: %q", got[0], want1)
	}

	want2 := "[ERROR] [dns] dns timeout host=dns.google"
	if got[1] != want2 {
		t.Fatalf("rec2:\n got: %q\nwant: %q", got[1], want2)
	}
}

func TestSinkHandler_EnabledAndNilEmit(t *testing.T) {
	hDefault := NewSinkHandler(SinkOptions{})
	if !hDefault.Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("nil Enabled should enable all levels")
	}
	if err := hDefault.Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelInfo, "noop", 0)); err != nil {
		t.Fatalf("nil Emit Handle() error = %v", err)
	}

	hFiltered := NewSinkHandler(SinkOptions{
		Enabled: func(lvl slog.Level) bool {
			return lvl >= slog.LevelWarn
		},
	})
	if hFiltered.Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("Info should be disabled when Enabled requires >= Warn")
	}
	if !hFiltered.Enabled(context.Background(), slog.LevelWarn) {
		t.Fatal("Warn should be enabled when Enabled requires >= Warn")
	}
}

func TestInstallSink_PerSideTags(t *testing.T) {
	t.Cleanup(func() {
		SetLevel("INFO")
		_ = updateLogger("")
	})

	mu.Lock()
	snap := currentSnapshot.Load()
	mh := &MultiHandler{
		console: &consoleHandler{w: io.Discard, wMu: &sync.Mutex{}},
		level:   snap.handler.level,
	}
	currentSnapshot.Store(buildSnapshot(mh))
	mu.Unlock()

	var (
		linesMu sync.Mutex
		lines   []string
	)
	sink := NewSinkHandler(SinkOptions{
		ExtractProcess: true,
		Emit: func(_ slog.Level, line string) {
			linesMu.Lock()
			lines = append(lines, line)
			linesMu.Unlock()
		},
	})
	if !InstallSink(sink) {
		t.Fatal("InstallSink returned false")
	}

	Client().Info("c-msg", "host", "c.test")
	Upstream().Info("u-msg", "host", "u.test")
	DNS().Warn("d-msg", "target", "d.test")
	System().Error("s-msg")
	Control().Info("ctrl-msg")

	want := []string{
		"[client] c-msg host=c.test",
		"[upstream] u-msg host=u.test",
		"[dns] d-msg host=d.test",
		"[system] s-msg",
		"[control] ctrl-msg",
	}

	linesMu.Lock()
	defer linesMu.Unlock()
	if len(lines) != len(want) {
		t.Fatalf("got %d lines (%v), want %d", len(lines), lines, len(want))
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("line[%d]: got %q, want %q", i, lines[i], want[i])
		}
	}
}
