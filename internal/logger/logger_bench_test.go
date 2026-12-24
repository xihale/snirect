package logger

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func BenchmarkLogger_DisabledDebug(b *testing.B) {
	SetLevel("INFO")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Upstream().Debug("tls handshake", "host", "www.google.com", "alpn", "h2")
	}
}

func BenchmarkLogger_EnabledInfo(b *testing.B) {
	ch := &consoleHandler{w: io.Discard}
	mh := &MultiHandler{
		console: ch,
		level:   logLevel,
	}
	l := slog.New(mh).With("side", string(SideUpstream))
	ctx := context.Background()
	SetLevel("INFO")

	b.Run("consoleHandler", func(b *testing.B) {
		rec := slog.NewRecord(time.Unix(1700000000, 0), slog.LevelInfo, "connected upstream", 0)
		rec.AddAttrs(
			slog.String("side", "upstream"),
			slog.String("host", "www.google.com"),
			slog.String("ip", "64.233.160.142"),
			slog.Int("port", 443),
			slog.Duration("rtt", 12*time.Millisecond),
		)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := ch.Handle(ctx, rec); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("MultiHandler_WithSide", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			l.Info("connected upstream", "host", "www.google.com", "ip", "64.233.160.142", "port", 443)
		}
	})
}

func newBenchTextHandler(w io.Writer) slog.Handler {
	return slog.NewTextHandler(w, &slog.HandlerOptions{
		Level: logLevel,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.String(a.Key, a.Value.Time().Format("2006/01/02 15:04:05"))
			}
			return a
		},
	})
}

func BenchmarkLogger_ParallelFile(b *testing.B) {
	SetLevel("INFO")

	b.Run("Unbuffered", func(b *testing.B) {
		f, err := os.Create(filepath.Join(b.TempDir(), "unbuffered.log"))
		if err != nil {
			b.Fatal(err)
		}
		defer func() { _ = f.Close() }()

		mh := &MultiHandler{
			file:  newBenchTextHandler(f),
			level: logLevel,
		}
		l := slog.New(mh).With("side", string(SideUpstream))

		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				l.Info("connected upstream", "host", "www.google.com", "ip", "64.233.160.142", "port", 443)
			}
		})
	})

	b.Run("AsyncBuffered", func(b *testing.B) {
		f, err := os.Create(filepath.Join(b.TempDir(), "async.log"))
		if err != nil {
			b.Fatal(err)
		}
		defer func() { _ = f.Close() }()

		aw := newAsyncBufferedWriter(f, asyncLogBufSize, asyncFlushInterval)
		mh := &MultiHandler{
			file:  newBenchTextHandler(aw),
			level: logLevel,
		}
		l := slog.New(mh).With("side", string(SideUpstream))

		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				l.Info("connected upstream", "host", "www.google.com", "ip", "64.233.160.142", "port", 443)
			}
		})
		b.StopTimer()
		if err := aw.Close(); err != nil {
			b.Fatal(err)
		}
	})
}

func BenchmarkLogger_ParallelRedirectedStdout(b *testing.B) {
	SetLevel("INFO")

	b.Run("Unbuffered", func(b *testing.B) {
		f, err := os.Create(filepath.Join(b.TempDir(), "stdout-unbuffered.log"))
		if err != nil {
			b.Fatal(err)
		}
		defer func() { _ = f.Close() }()

		mh := &MultiHandler{
			console: &consoleHandler{w: f, wMu: &sync.Mutex{}},
			level:   logLevel,
		}
		l := slog.New(mh).With("side", string(SideUpstream))

		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				l.Info("connected upstream", "host", "www.google.com", "ip", "64.233.160.142", "port", 443)
			}
		})
	})

	b.Run("AsyncBuffered", func(b *testing.B) {
		f, err := os.Create(filepath.Join(b.TempDir(), "stdout-async.log"))
		if err != nil {
			b.Fatal(err)
		}
		defer func() { _ = f.Close() }()

		aw := newAsyncBufferedWriter(f, asyncLogBufSize, asyncFlushInterval)
		mh := &MultiHandler{
			console: &consoleHandler{w: aw, wMu: &sync.Mutex{}},
			level:   logLevel,
		}
		l := slog.New(mh).With("side", string(SideUpstream))

		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				l.Info("connected upstream", "host", "www.google.com", "ip", "64.233.160.142", "port", 443)
			}
		})
		b.StopTimer()
		if err := aw.Close(); err != nil {
			b.Fatal(err)
		}
	})
}
