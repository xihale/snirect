package main

import (
	"bufio"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/xihale/snirect/internal/logger"
)

const (
	defaultLogLines    = 200
	maxLogRingSize     = 500
	maxLogFileBytes    = 256 * 1024 // 256 KiB
	logWriteQueueSize  = 512
	logFileBufSize     = 4 * 1024 // 4 KiB
	logFlushIdleWindow = 3 * time.Second
)

type logWriteOp uint8

const (
	logOpAppend logWriteOp = iota
	logOpSetDir
	logOpClear
	logOpReset
	logOpClose
	logOpFlush
)

type logWriteItem struct {
	op   logWriteOp
	line string
	dir  string
	done chan struct{}
}

type logSink struct {
	mu            sync.Mutex
	lines         []string
	head          int
	count         int
	mirrorEnabled bool
	writerStarted bool

	writeCh chan logWriteItem

	// Owned exclusively by the background writer goroutine once started.
	logPath    string
	file       *os.File
	bufWriter  *bufio.Writer
	fileSize   int64
	flushDelay time.Duration
}

func newLogSink() *logSink {
	return &logSink{
		lines:      make([]string, maxLogRingSize),
		writeCh:    make(chan logWriteItem, logWriteQueueSize),
		flushDelay: logFlushIdleWindow,
	}
}

func (s *logSink) ensureWriterLocked() {
	if s.writerStarted {
		return
	}
	s.writerStarted = true
	go s.writerLoop()
}

func (s *logSink) writerLoop() {
	var (
		flushTimer *time.Timer
		flushCh    <-chan time.Time
	)
	stopTimer := func() {
		if flushTimer == nil {
			return
		}
		if !flushTimer.Stop() {
			select {
			case <-flushTimer.C:
			default:
			}
		}
		flushTimer = nil
		flushCh = nil
	}
	armTimerIfDirty := func() {
		if s.bufWriter != nil && s.bufWriter.Buffered() > 0 {
			if flushTimer == nil {
				delay := s.flushDelay
				if delay <= 0 {
					delay = logFlushIdleWindow
				}
				flushTimer = time.NewTimer(delay)
				flushCh = flushTimer.C
			}
		} else {
			stopTimer()
		}
	}

	for {
		select {
		case item, ok := <-s.writeCh:
			if !ok {
				stopTimer()
				s.closeFileWriter()
				return
			}
			switch item.op {
			case logOpAppend:
				s.mirrorToFileWriter(item.line)
				armTimerIfDirty()
			case logOpSetDir:
				stopTimer()
				s.closeFileWriter()
				if item.dir == "" {
					s.logPath = ""
				} else {
					_ = os.MkdirAll(item.dir, 0o700)
					s.logPath = filepath.Join(item.dir, "tunnel.log")
				}
				s.mu.Lock()
				s.mirrorEnabled = s.logPath != ""
				s.mu.Unlock()
				close(item.done)
			case logOpClear:
				stopTimer()
				s.closeFileWriter()
				if s.logPath != "" {
					if err := os.Truncate(s.logPath, 0); err != nil && !os.IsNotExist(err) {
						_ = os.WriteFile(s.logPath, nil, 0o600)
					}
				}
				close(item.done)
			case logOpReset, logOpClose:
				stopTimer()
				s.closeFileWriter()
				close(item.done)
			case logOpFlush:
				stopTimer()
				s.flushFileWriter()
				close(item.done)
			}
		case <-flushCh:
			flushTimer = nil
			flushCh = nil
			s.flushFileWriter()
		}
	}
}

func (s *logSink) flushFileWriter() {
	if s.bufWriter == nil {
		return
	}
	if err := s.bufWriter.Flush(); err != nil {
		s.closeFileWriter()
	}
}

func (s *logSink) closeFileWriter() {
	if s.bufWriter != nil {
		_ = s.bufWriter.Flush()
		s.bufWriter = nil
	}
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
	s.fileSize = 0
}

func (s *logSink) setDataDir(dir string) {
	s.mu.Lock()
	if dir == "" && !s.writerStarted {
		s.mirrorEnabled = false
		s.mu.Unlock()
		return
	}
	s.ensureWriterLocked()
	s.mu.Unlock()

	done := make(chan struct{})
	s.writeCh <- logWriteItem{op: logOpSetDir, dir: dir, done: done}
	<-done
}

func (s *logSink) appendLine(line string) {
	s.mu.Lock()
	if s.count < maxLogRingSize {
		s.lines[(s.head+s.count)%maxLogRingSize] = line
		s.count++
	} else {
		s.lines[s.head] = line
		s.head = (s.head + 1) % maxLogRingSize
	}
	mirror := s.mirrorEnabled
	s.mu.Unlock()

	if mirror {
		select {
		case s.writeCh <- logWriteItem{op: logOpAppend, line: line}:
		default:
		}
	}
}

func (s *logSink) snapshotLinesLocked(maxLines int) []string {
	if s.count == 0 {
		return nil
	}
	n := s.count
	if maxLines > 0 && n > maxLines {
		n = maxLines
	}
	out := make([]string, n)
	start := (s.head + s.count - n) % maxLogRingSize
	first := maxLogRingSize - start
	if first >= n {
		copy(out, s.lines[start:start+n])
	} else {
		copy(out, s.lines[start:])
		copy(out[first:], s.lines[:n-first])
	}
	return out
}

func (s *logSink) openFileWriter() error {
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
	s.bufWriter = bufio.NewWriterSize(f, logFileBufSize)
	s.fileSize = size
	return nil
}

func (s *logSink) rotateFileWriter() {
	s.closeFileWriter()
	s.mu.Lock()
	lines := s.snapshotLinesLocked(maxLogRingSize)
	s.mu.Unlock()
	if len(lines) == 0 {
		return
	}
	content := strings.Join(lines, "\n") + "\n"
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
	s.bufWriter = bufio.NewWriterSize(f, logFileBufSize)
	s.fileSize = int64(n)
}

func (s *logSink) mirrorToFileWriter(line string) {
	if s.logPath == "" {
		return
	}
	if err := s.openFileWriter(); err != nil {
		return
	}
	lineLen := int64(len(line) + 1)
	if s.fileSize+lineLen > maxLogFileBytes {
		s.rotateFileWriter()
		return
	}
	n, err := s.bufWriter.WriteString(line)
	if err != nil {
		s.closeFileWriter()
		return
	}
	if err := s.bufWriter.WriteByte('\n'); err != nil {
		s.closeFileWriter()
		return
	}
	s.fileSize += int64(n + 1)
}

func (s *logSink) getLogs(maxLines int) string {
	if maxLines <= 0 {
		maxLines = defaultLogLines
	}
	if maxLines > maxLogRingSize {
		maxLines = maxLogRingSize
	}

	s.mu.Lock()
	lines := s.snapshotLinesLocked(maxLines)
	s.mu.Unlock()

	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n")
}

func (s *logSink) reset() {
	s.mu.Lock()
	clear(s.lines)
	s.head = 0
	s.count = 0
	started := s.writerStarted
	s.mu.Unlock()

	if !started {
		return
	}
	done := make(chan struct{})
	s.writeCh <- logWriteItem{op: logOpReset, done: done}
	<-done
}

func (s *logSink) close() {
	s.mu.Lock()
	started := s.writerStarted
	s.mu.Unlock()

	if !started {
		return
	}
	done := make(chan struct{})
	s.writeCh <- logWriteItem{op: logOpClose, done: done}
	<-done
}

func (s *logSink) flush() {
	s.mu.Lock()
	started := s.writerStarted
	s.mu.Unlock()

	if !started {
		return
	}
	done := make(chan struct{})
	s.writeCh <- logWriteItem{op: logOpFlush, done: done}
	<-done
}

func (s *logSink) clear() {
	s.mu.Lock()
	clear(s.lines)
	s.head = 0
	s.count = 0
	started := s.writerStarted
	s.mu.Unlock()

	if !started {
		return
	}
	done := make(chan struct{})
	s.writeCh <- logWriteItem{op: logOpClear, done: done}
	<-done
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
		if logger.InstallSink(&iosLogHandler{sink: globalLogSink}) {
			logger.SetConsoleEnabled(false)
		} else {
			globalLogSink.appendLine("[WARN] failed to install iOS log sink")
		}
	})
}
