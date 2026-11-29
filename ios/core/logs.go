package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/xihale/snirect/internal/logger"
)

const (
	defaultLogLines = 200
	maxLogRingSize  = 500
	maxLogFileBytes = 256 * 1024 // 256 KiB
)

type logSink struct {
	mu       sync.Mutex
	lines    []string
	logPath  string
	file     *os.File
	fileSize int64
}

func newLogSink() *logSink {
	return &logSink{
		lines: make([]string, 0, maxLogRingSize),
	}
}

func (s *logSink) closeFileLocked() {
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
	s.fileSize = 0
}

func (s *logSink) setDataDir(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeFileLocked()
	if dir == "" {
		s.logPath = ""
		return
	}
	_ = os.MkdirAll(dir, 0o700)
	s.logPath = filepath.Join(dir, "tunnel.log")
}

func (s *logSink) appendLine(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.lines) >= maxLogRingSize {
		copy(s.lines, s.lines[1:])
		s.lines[len(s.lines)-1] = line
	} else {
		s.lines = append(s.lines, line)
	}

	if s.logPath != "" {
		s.mirrorToFileLocked(line)
	}
}

func (s *logSink) openFileLocked() error {
	if s.file != nil {
		return nil
	}
	f, err := os.OpenFile(s.logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		if mkErr := os.MkdirAll(filepath.Dir(s.logPath), 0o700); mkErr != nil {
			return mkErr
		}
		f, err = os.OpenFile(s.logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
	}
	var size int64
	if info, err := f.Stat(); err == nil {
		size = info.Size()
	}
	s.file = f
	s.fileSize = size
	return nil
}

func (s *logSink) rotateFileLocked() {
	s.closeFileLocked()
	content := strings.Join(s.lines, "\n") + "\n"
	if len(content) > maxLogFileBytes {
		trim := content[len(content)-maxLogFileBytes:]
		if idx := strings.IndexByte(trim, '\n'); idx >= 0 && idx+1 < len(trim) {
			trim = trim[idx+1:]
		}
		content = trim
	}
	f, err := os.OpenFile(s.logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	n, err := f.WriteString(content)
	if err != nil {
		_ = f.Close()
		return
	}
	s.file = f
	s.fileSize = int64(n)
}

func (s *logSink) mirrorToFileLocked(line string) {
	if err := s.openFileLocked(); err != nil {
		return
	}
	lineLen := int64(len(line) + 1)
	if s.fileSize+lineLen > maxLogFileBytes {
		s.rotateFileLocked()
		return
	}
	n, err := s.file.WriteString(line + "\n")
	if err != nil {
		s.closeFileLocked()
		return
	}
	s.fileSize += int64(n)
}

func (s *logSink) getLogs(maxLines int) string {
	if maxLines <= 0 {
		maxLines = defaultLogLines
	}
	if maxLines > maxLogRingSize {
		maxLines = maxLogRingSize
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	n := len(s.lines)
	if n == 0 {
		return ""
	}
	start := 0
	if n > maxLines {
		start = n - maxLines
	}
	return strings.Join(s.lines[start:], "\n")
}

func (s *logSink) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = s.lines[:0]
	s.closeFileLocked()
}

func (s *logSink) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeFileLocked()
}

func (s *logSink) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = s.lines[:0]
	s.closeFileLocked()
	if s.logPath != "" {
		if err := os.Truncate(s.logPath, 0); err != nil && !os.IsNotExist(err) {
			_ = os.WriteFile(s.logPath, nil, 0o600)
		}
	}
}

type iosLogHandler struct {
	sink   *logSink
	attrs  []slog.Attr
	groups []string
}

func (h *iosLogHandler) Enabled(_ context.Context, _ slog.Level) bool {
	return true
}

func (h *iosLogHandler) Handle(_ context.Context, r slog.Record) error {
	var side, host string
	var extras []string

	prefix := ""
	if len(h.groups) > 0 {
		prefix = strings.Join(h.groups, ".") + "."
	}

	collect := func(a slog.Attr) {
		a.Value = a.Value.Resolve()
		if a.Equal(slog.Attr{}) {
			return
		}
		switch a.Key {
		case "side":
			side = a.Value.String()
		case "host", "target":
			if host == "" {
				host = a.Value.String()
			} else {
				extras = append(extras, prefix+a.Key+"="+a.Value.String())
			}
		default:
			extras = append(extras, prefix+a.Key+"="+a.Value.String())
		}
	}

	for _, a := range h.attrs {
		collect(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		collect(a)
		return true
	})

	var b strings.Builder
	if !r.Time.IsZero() {
		b.WriteString(r.Time.Format("15:04:05"))
		b.WriteByte(' ')
	}
	b.WriteByte('[')
	b.WriteString(r.Level.String())
	b.WriteString("] ")
	if side != "" {
		b.WriteByte('[')
		b.WriteString(side)
		b.WriteString("] ")
	}
	b.WriteString(r.Message)
	if host != "" {
		b.WriteString(" host=")
		b.WriteString(host)
	}
	for _, kv := range extras {
		b.WriteByte(' ')
		b.WriteString(kv)
	}

	h.sink.appendLine(b.String())
	return nil
}

func (h *iosLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, len(h.attrs)+len(attrs))
	copy(merged, h.attrs)
	copy(merged[len(h.attrs):], attrs)
	return &iosLogHandler{
		sink:   h.sink,
		attrs:  merged,
		groups: h.groups,
	}
}

func (h *iosLogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	merged := make([]string, len(h.groups)+1)
	copy(merged, h.groups)
	merged[len(h.groups)] = name
	return &iosLogHandler{
		sink:   h.sink,
		attrs:  h.attrs,
		groups: merged,
	}
}

var (
	globalLogSink  = newLogSink()
	installLogOnce sync.Once
)

func installLogSink() {
	installLogOnce.Do(func() {
		if !logger.InstallSink(&iosLogHandler{sink: globalLogSink}) {
			globalLogSink.appendLine(fmt.Sprintf("[WARN] failed to install iOS log sink"))
		}
	})
}
