package main

import (
	"bufio"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/xihale/snirect/internal/logger"
	"github.com/xihale/snirect/internal/mobilebridge"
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

type logEntry struct {
	seq  uint64
	line string
}

type logDeltaResponse struct {
	NextSeq    uint64   `json:"next_seq"`
	Generation uint64   `json:"generation"`
	Reset      bool     `json:"reset"`
	Lines      []string `json:"lines"`
}

type logSink struct {
	mu            sync.Mutex
	entries       []logEntry
	head          int
	count         int
	nextSeq       uint64
	generation    uint64
	dataDir       string
	mirrorEnabled bool
	writerStarted bool

	writeCh chan logWriteItem

	// Owned exclusively by the background writer goroutine once started.
	logPath    string
	file       *os.File
	bufWriter  *bufio.Writer
	fileSize   int64
	flushDelay time.Duration
	mkdirAll   func(string, os.FileMode) error // optional override for tests; defaults to os.MkdirAll
}

func newLogSink() *logSink {
	return &logSink{
		entries:    make([]logEntry, maxLogRingSize),
		generation: 1,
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
				targetPath := ""
				if item.dir != "" {
					targetPath = filepath.Join(item.dir, "tunnel.log")
				}
				if s.logPath == targetPath {
					s.mu.Lock()
					s.dataDir = item.dir
					s.mirrorEnabled = s.logPath != ""
					s.mu.Unlock()
					close(item.done)
					continue
				}
				stopTimer()
				s.closeFileWriter()
				if item.dir == "" {
					s.logPath = ""
				} else {
					mkdirAll := s.mkdirAll
					if mkdirAll == nil {
						mkdirAll = os.MkdirAll
					}
					_ = mkdirAll(item.dir, 0o700)
					s.logPath = targetPath
				}
				s.mu.Lock()
				s.dataDir = item.dir
				s.mirrorEnabled = s.logPath != ""
				s.mu.Unlock()
				close(item.done)
			case logOpClear:
				stopTimer()
				s.closeFileWriter()
				if s.logPath != "" {
					if err := os.Truncate(s.logPath, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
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
	dir = strings.TrimSpace(dir)
	if dir != "" {
		dir = filepath.Clean(dir)
	}
	s.mu.Lock()
	if s.dataDir == dir && (dir == "" || s.writerStarted) {
		s.mu.Unlock()
		return
	}
	if dir == "" && !s.writerStarted {
		s.dataDir = ""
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
	s.nextSeq++
	entry := logEntry{
		seq:  s.nextSeq,
		line: line,
	}
	if s.count < maxLogRingSize {
		s.entries[(s.head+s.count)%maxLogRingSize] = entry
		s.count++
	} else {
		s.entries[s.head] = entry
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
	for i := 0; i < n; i++ {
		out[i] = s.entries[(start+i)%maxLogRingSize].line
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

func (s *logSink) getLogsSince(afterSeq uint64, maxLines int) string {
	if maxLines <= 0 {
		maxLines = defaultLogLines
	}
	if maxLines > maxLogRingSize {
		maxLines = maxLogRingSize
	}

	s.mu.Lock()
	resp := logDeltaResponse{
		NextSeq:    s.nextSeq,
		Generation: s.generation,
		Lines:      []string{},
	}

	switch {
	case afterSeq == 0:
		resp.Reset = true
		if lines := s.snapshotLinesLocked(maxLines); len(lines) > 0 {
			resp.Lines = lines
		}
	case afterSeq == s.nextSeq:
		resp.Reset = false
	case afterSeq > s.nextSeq || s.count == 0:
		resp.Reset = true
		if lines := s.snapshotLinesLocked(maxLines); len(lines) > 0 {
			resp.Lines = lines
		}
	default:
		oldestSeq := s.entries[s.head].seq
		unread := s.nextSeq - afterSeq
		if afterSeq+1 < oldestSeq || unread > uint64(maxLines) {
			resp.Reset = true
			if lines := s.snapshotLinesLocked(maxLines); len(lines) > 0 {
				resp.Lines = lines
			}
		} else {
			resp.Reset = false
			if lines := s.snapshotLinesLocked(int(unread)); len(lines) > 0 {
				resp.Lines = lines
			}
		}
	}
	s.mu.Unlock()

	return mobilebridge.MarshalJSON(resp)
}

func (s *logSink) reset() {
	s.mu.Lock()
	clear(s.entries)
	s.head = 0
	s.count = 0
	s.generation++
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
	clear(s.entries)
	s.head = 0
	s.count = 0
	s.generation++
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
		if logger.InstallSink(sink) {
			logger.SetConsoleEnabled(false)
		} else {
			globalLogSink.appendLine("[WARN] failed to install iOS log sink")
		}
	})
}
