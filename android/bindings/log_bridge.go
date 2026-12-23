package core

import (
	"log/slog"
	"sync"

	"github.com/xihale/snirect/internal/logger"
)

// This file bridges snirect-core's slog logger into the Android UI. Before this
// bridge, every log line from core/tun (upstream dial failures, TLS handshake
// errors) and core/dns (resolver failures) went to stdout only — the Android
// log page saw nothing, so the symptom "logs look fine but no traffic" was
// actually "logs were invisible, so the real error was never shown".
//
// installMobileSink registers a shared logger.NewSinkHandler that formats each
// record ("[upstream] dial failed host=example.com error=...") and forwards it
// through the existing logChan → OnStatusChanged path, so core errors appear in
// the same log page as the "CORE: Starting..." lines.

var installOnce sync.Once

// installMobileSink wires snirect-core's logger into the Android log page. It
// is idempotent (sync.Once) and safe to call on every StartEngine. The sink
// respects the mobile log level (SetLogLevel) because logf() drops records
// below currentLogLevel before they reach logChan.
func installMobileSink() {
	installOnce.Do(func() {
		if logger.InstallSink(newMobileSinkHandler()) {
			logger.SetConsoleEnabled(false)
		}
	})
}

func slogToMobileLevel(lvl slog.Level) LogLevel {
	switch {
	case lvl >= slog.LevelError:
		return LevelError
	case lvl >= slog.LevelWarn:
		return LevelWarn
	case lvl >= slog.LevelInfo:
		return LevelInfo
	default:
		return LevelDebug
	}
}

func newMobileSinkHandler() slog.Handler {
	return logger.NewSinkHandler(logger.SinkOptions{
		ExtractProcess: true,
		Enabled: func(lvl slog.Level) bool {
			// Map the slog level onto the mobile LogLevel enum (Debug=0..Error=3)
			// and let logf() re-check; this skips formatting cost for dropped levels.
			return levelEnabled(slogToMobileLevel(lvl))
		},
		Emit: func(lvl slog.Level, msg string) {
			// Route by level so the Kotlin side's prefix-based coloring works.
			logf(slogToMobileLevel(lvl), "%s", msg)
		},
	})
}
