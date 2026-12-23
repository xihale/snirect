package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/xihale/snirect/internal/logger"
)

const (
	defaultLogLines   = 200
	maxLogRingSize    = 500
	maxLogFileBytes   = 256 * 1024 // 256 KiB
	logWriteQueueSize = 512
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
	logPath  string
	file     *os.File
	fileSize int64
}

func newLogSink() *logSink {
	return &logSink{
		lines:   make([]string, maxLogRingSize),
		writeCh: make(chan logWriteItem, logWriteQueueSize),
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
	for item := range s.writeCh {
		switch item.op {
		case logOpAppend:
			s.mirrorToFileWriter(item.line)
		case logOpSetDir:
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
			s.closeFileWriter()
			if s.logPath != "" {
				if err := os.Truncate(s.logPath, 0); err != nil && !os.IsNotExist(err) {
					_ = os.WriteFile(s.logPath, nil, 0o600)
				}
			}
			close(item.done)
		case logOpReset, logOpClose:
			s.closeFileWriter()
			close(item.done)
		case logOpFlush:
			close(item.done)
		}
	}
}

func (s *logSink) closeFileWriter() {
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
	n, err := s.file.WriteString(line + "\n")
	if err != nil {
		s.closeFileWriter()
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

var (
	globalLogSink  = newLogSink()
	installLogOnce sync.Once
)

func installLogSink() {
	installLogOnce.Do(func() {
		sink := logger.NewSinkHandler(logger.SinkOptions{
			TimeFormat:   "15:04:05",
			IncludeLevel: true,
			Emit: func(_ slog.Level, line string) {
				globalLogSink.appendLine(line)
			},
		})
		if !logger.InstallSink(sink) {
			globalLogSink.appendLine("[WARN] failed to install iOS log sink")
		}
	})
}
