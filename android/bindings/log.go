package core

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xihale/snirect/internal/logger"
)

type LogLevel int

const (
	LevelDebug LogLevel = iota
	LevelInfo
	LevelWarn
	LevelError
)

const (
	logChanCapacity        = 512
	logBatchMaxLines       = 32
	logBatchMaxBytes       = 16 * 1024
	logBatchCoalesceWindow = 15 * time.Millisecond
	logErrorPrefix         = "[ERROR]"
)

var (
	levelNames = map[string]LogLevel{
		"debug": LevelDebug,
		"info":  LevelInfo,
		"warn":  LevelWarn,
		"error": LevelError,
	}
	// currentLogLevel is read from the log pump below and from the slog sink
	// (log_bridge.go) while SetLogLevel writes it, so every access goes through
	// logMu — it used to be written under cbMutex but read unlocked, a plain
	// data race (audit L3).
	logMu           sync.RWMutex
	currentLogLevel = LevelInfo
	lastCb          EngineCallbacks
	cbMutex         sync.RWMutex
	logChan         = make(chan string, logChanCapacity)

	// Overflow accounting for logChan: instead of dropping silently, count
	// the drops and warn (rate-limited) so a wedged UI consumer is visible
	// in the log it is wedging (audit L3).
	dropMu         sync.Mutex
	droppedCount   int
	lastDropReport time.Time
)

func init() {
	go runLogPump(logChan, deliverLogBatch, logBatchMaxLines, logBatchMaxBytes, logBatchCoalesceWindow)
}

func deliverLogBatch(payload string) {
	cbMutex.RLock()
	cb := lastCb
	cbMutex.RUnlock()
	if cb != nil {
		func() {
			defer func() { _ = recover() }()
			cb.OnStatusChanged(payload)
		}()
	}
}

func normalizeLogLine(msg string) string {
	if !strings.ContainsAny(msg, "\r\n") {
		return msg
	}
	msg = strings.ReplaceAll(msg, "\r\n", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	msg = strings.ReplaceAll(msg, "\r", " ")
	return msg
}

func runLogPump(ch <-chan string, deliver func(string), maxLines, maxBytes int, window time.Duration) {
	if maxLines <= 0 {
		maxLines = 1
	}
	if maxBytes <= 0 {
		maxBytes = 1
	}

	batch := make([]string, 0, maxLines)
	timer := time.NewTimer(window)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer timer.Stop()

	flush := func() {
		if len(batch) == 0 {
			return
		}
		payload := batch[0]
		if len(batch) > 1 {
			payload = strings.Join(batch, "\n")
		}
		batch = batch[:0]
		deliver(payload)
	}

	for {
		first, ok := <-ch
		if !ok {
			return
		}
		first = normalizeLogLine(first)
		batch = append(batch[:0], first)
		batchBytes := len(first)

		if strings.HasPrefix(first, logErrorPrefix) || len(batch) >= maxLines || batchBytes >= maxBytes {
			flush()
			continue
		}

		timer.Reset(window)
	batchLoop:
		for len(batch) < maxLines && batchBytes < maxBytes {
			select {
			case msg, ok := <-ch:
				if !ok {
					timer.Stop()
					flush()
					return
				}
				msg = normalizeLogLine(msg)
				// Keep multi-line batches within maxBytes by flushing the
				// accumulated lines before starting a new batch with msg.
				if len(batch) > 0 && batchBytes+1+len(msg) > maxBytes {
					timer.Stop()
					flush()
					batch = append(batch[:0], msg)
					batchBytes = len(msg)
					if strings.HasPrefix(msg, logErrorPrefix) || len(batch) >= maxLines || batchBytes >= maxBytes {
						flush()
						break batchLoop
					}
					timer.Reset(window)
					continue
				}
				batch = append(batch, msg)
				batchBytes += 1 + len(msg)
				if strings.HasPrefix(msg, logErrorPrefix) {
					timer.Stop()
					flush()
					break batchLoop
				}
			case <-timer.C:
				flush()
				break batchLoop
			}
		}
		if len(batch) > 0 {
			timer.Stop()
			flush()
		}
	}
}

// SetLogLevel sets both the mobile log level and snirect-core's. Core's
// MultiHandler pre-filters at its own LevelVar (default INFO), so without the
// logger.SetLevel mirror a "debug" selection here still meant core's DEBUG
// records were dropped before they ever reached the mobile sink (audit L3).
func SetLogLevel(levelStr string) {
	level, ok := levelNames[levelStr]
	logMu.Lock()
	if ok {
		currentLogLevel = level
	}
	logMu.Unlock()
	if ok {
		logger.SetLevel(levelStr)
	}
}

func levelEnabled(level LogLevel) bool {
	logMu.RLock()
	defer logMu.RUnlock()
	return level >= currentLogLevel
}

func logf(level LogLevel, format string, args ...any) {
	if !levelEnabled(level) {
		return
	}

	prefix := ""
	switch level {
	case LevelDebug:
		prefix = "[DEBUG] "
	case LevelInfo:
		prefix = "[INFO] "
	case LevelWarn:
		prefix = "[WARN] "
	case LevelError:
		prefix = "[ERROR] "
	}

	msg := prefix + fmt.Sprintf(format, args...)

	enqueueLog(msg)
}

// enqueueLog hands a formatted line to the pump, counting and reporting drops
// when the channel is full. The overflow warning bypasses logf on purpose:
// recursing through it could re-enter the overflow path while the queue is
// still full.
func enqueueLog(msg string) {
	select {
	case logChan <- msg:
		return
	default:
	}

	dropMu.Lock()
	droppedCount++
	report := false
	if time.Since(lastDropReport) >= 10*time.Second {
		report = true
		lastDropReport = time.Now()
	}
	n := droppedCount
	if report {
		droppedCount = 0
	}
	dropMu.Unlock()

	if report {
		warn := "[WARN] mobile log queue overflow: dropped " + strconv.Itoa(n) + " message(s)"
		select {
		case logChan <- warn:
		default:
		}
	}
}

func LogDebug(format string, args ...any) { logf(LevelDebug, format, args...) }
func LogInfo(format string, args ...any)  { logf(LevelInfo, format, args...) }
func LogWarn(format string, args ...any)  { logf(LevelWarn, format, args...) }
func LogError(format string, args ...any) { logf(LevelError, format, args...) }
