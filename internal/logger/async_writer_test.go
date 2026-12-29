package logger

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAsyncBufferedWriter_ConcurrentWritesZeroDrop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "concurrent.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	defer func() { _ = f.Close() }()

	aw := newAsyncBufferedWriter(f, asyncLogBufSize, 50*time.Millisecond)

	const (
		goroutines = 16
		perWorker  = 500
	)
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				line := fmt.Sprintf("worker=%02d seq=%04d payload=async-zero-drop-test\n", id, i)
				if _, err := aw.Write([]byte(line)); err != nil {
					t.Errorf("Write() error = %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	if err := aw.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	rf, err := os.Open(path)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer func() { _ = rf.Close() }()

	seen := make(map[string]struct{}, goroutines*perWorker)
	scanner := bufio.NewScanner(rf)
	for scanner.Scan() {
		seen[scanner.Text()] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("Scanner error = %v", err)
	}

	want := goroutines * perWorker
	if len(seen) != want {
		t.Fatalf("got %d unique lines on disk, want %d", len(seen), want)
	}
}

func TestAsyncBufferedWriter_IdleFlushTimer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "idle.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	defer func() { _ = f.Close() }()

	aw := newAsyncBufferedWriter(f, asyncLogBufSize, 25*time.Millisecond)
	defer func() { _ = aw.Close() }()

	const msg = "flushed-by-idle-timer\n"
	if _, err := aw.Write([]byte(msg)); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil && string(data) == msg {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}

	data, _ := os.ReadFile(path)
	t.Fatalf("expected idle timer to flush %q to disk, got %q", msg, string(data))
}

func TestAsyncBufferedWriter_FlushCloseAndPostCloseSafety(t *testing.T) {
	path := filepath.Join(t.TempDir(), "drain.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	defer func() { _ = f.Close() }()

	aw := newAsyncBufferedWriter(f, asyncLogBufSize, 10*time.Second)

	if _, err := aw.Write([]byte("line-1\n")); err != nil {
		t.Fatalf("Write(line-1) error = %v", err)
	}
	if err := aw.Flush(); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if string(data) != "line-1\n" {
		t.Fatalf("after Flush(), got %q, want %q", string(data), "line-1\n")
	}

	if _, err := aw.Write([]byte("line-2\n")); err != nil {
		t.Fatalf("Write(line-2) error = %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() after Close error = %v", err)
	}
	if string(data) != "line-1\nline-2\n" {
		t.Fatalf("after Close(), got %q, want %q", string(data), "line-1\nline-2\n")
	}

	// Subsequent operations after Close must not panic or deadlock.
	if _, err := aw.Write([]byte("after-close\n")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write after Close error = %v, want %v", err, io.ErrClosedPipe)
	}
	if err := aw.Flush(); err != nil {
		t.Fatalf("Flush after Close error = %v, want nil", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("second Close error = %v, want nil", err)
	}
}

func TestSetOutput_UsesAsyncBufferedWriterAndDrainsOnTransition(t *testing.T) {
	prevFlushInterval := asyncFlushInterval
	prevConsoleEnabled := consoleEnabled.Load()
	asyncFlushInterval = 10 * time.Second
	SetConsoleEnabled(false)
	t.Cleanup(func() {
		_ = Close()
		asyncFlushInterval = prevFlushInterval
		consoleEnabled.Store(prevConsoleEnabled)
		_ = updateLogger("")
	})

	dir := t.TempDir()
	path1 := filepath.Join(dir, "first.log")
	path2 := filepath.Join(dir, "second.log")

	if err := SetOutput(path1); err != nil {
		t.Fatalf("SetOutput(path1) error = %v", err)
	}

	// Regression check: updateLogger must wrap *os.File in a 64 KiB asyncBufferedWriter
	// rather than passing the raw *os.File directly to slog.NewTextHandler.
	mu.Lock()
	fw := fileWriter
	mu.Unlock()
	if fw == nil {
		t.Fatal("expected fileWriter to be initialized as *asyncBufferedWriter")
	}
	if fw.bufWriter.Size() != asyncLogBufSize {
		t.Fatalf("expected %d byte bufio.Writer, got %d", asyncLogBufSize, fw.bufWriter.Size())
	}

	Default().Info("regression-buffered-line", "seq", 1)

	// Because the idle flush timer is 10s and this line is far smaller than 64 KiB,
	// it must still be buffered in memory and not yet flushed synchronously to disk.
	// If updateLogger reverted to passing raw *os.File directly to slog.NewTextHandler,
	// the record would already be on disk here and fail this assertion.
	beforeFlush, err := os.ReadFile(path1)
	if err != nil {
		t.Fatalf("ReadFile(path1) before Flush error = %v", err)
	}
	if strings.Contains(string(beforeFlush), "regression-buffered-line") {
		t.Fatalf("record reached disk synchronously before Flush(); updateLogger may be using unbuffered *os.File")
	}

	if err := Flush(); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	afterFlush, err := os.ReadFile(path1)
	if err != nil {
		t.Fatalf("ReadFile(path1) after Flush error = %v", err)
	}
	if !strings.Contains(string(afterFlush), "regression-buffered-line") {
		t.Fatalf("expected path1 to contain record after Flush(), got %q", string(afterFlush))
	}

	// Enqueue another line and switch output files without calling Flush();
	// SetOutput must drain and close the previous async writer before releasing path1.
	Default().Info("before-setoutput-swap", "seq", 2)
	if err := SetOutput(path2); err != nil {
		t.Fatalf("SetOutput(path2) error = %v", err)
	}

	path1Data, err := os.ReadFile(path1)
	if err != nil {
		t.Fatalf("ReadFile(path1) after swap error = %v", err)
	}
	if !strings.Contains(string(path1Data), "before-setoutput-swap") {
		t.Fatalf("expected path1 to be drained on SetOutput transition, got %q", string(path1Data))
	}

	Default().Info("after-setoutput-swap", "seq", 3)
	if err := Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	path2Data, err := os.ReadFile(path2)
	if err != nil {
		t.Fatalf("ReadFile(path2) after Close error = %v", err)
	}
	if !strings.Contains(string(path2Data), "after-setoutput-swap") {
		t.Fatalf("expected path2 to contain record after Close(), got %q", string(path2Data))
	}
	if strings.Contains(string(path2Data), "before-setoutput-swap") {
		t.Fatalf("path2 unexpectedly received record written before swap: %q", string(path2Data))
	}
}

func TestDefaultIsTerminalFn_DevNullAndNil(t *testing.T) {
	if isTerminalFn(nil) {
		t.Fatal("expected default isTerminalFn(nil) to be false")
	}

	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer func() { _ = f.Close() }()

	if isTerminalFn(f) {
		t.Fatalf("expected default isTerminalFn(%s) to be false", os.DevNull)
	}
}

func TestConsoleHandler_TTYVsNonTTYDetection(t *testing.T) {
	prevStdout := os.Stdout
	prevIsTerminal := isTerminalFn
	prevFlushInterval := asyncFlushInterval
	prevConsoleEnabled := consoleEnabled.Load()

	t.Cleanup(func() {
		_ = Close()
		os.Stdout = prevStdout
		isTerminalFn = prevIsTerminal
		asyncFlushInterval = prevFlushInterval
		consoleEnabled.Store(prevConsoleEnabled)
		_ = updateLogger("")
	})

	dir := t.TempDir()
	redirectPath := filepath.Join(dir, "stdout.log")
	redirectFile, err := os.Create(redirectPath)
	if err != nil {
		t.Fatalf("Create(stdout.log) error = %v", err)
	}
	defer func() { _ = redirectFile.Close() }()

	os.Stdout = redirectFile
	asyncFlushInterval = 10 * time.Second
	consoleEnabled.Store(true)

	// 1. Non-TTY stdout must route through asyncBufferedWriter.
	isTerminalFn = func(*os.File) bool { return false }
	if err := updateLogger(""); err != nil {
		t.Fatalf("updateLogger() non-TTY error = %v", err)
	}
	mu.Lock()
	cw := consoleAsync
	mu.Unlock()
	if cw == nil {
		t.Fatal("expected consoleAsync to be non-nil for non-TTY stdout")
	}
	if snap := currentSnapshot.Load(); snap.handler.console == nil || snap.handler.console.w != cw {
		t.Fatal("expected consoleHandler.w to be asyncBufferedWriter for non-TTY stdout")
	}

	Default().Info("non-tty-buffered-msg")
	if err := Flush(); err != nil {
		t.Fatalf("Flush() non-TTY error = %v", err)
	}
	data, err := os.ReadFile(redirectPath)
	if err != nil {
		t.Fatalf("ReadFile(stdout.log) error = %v", err)
	}
	if !strings.Contains(string(data), "non-tty-buffered-msg") {
		t.Fatalf("expected non-TTY stdout log after Flush(), got %q", string(data))
	}

	// SetConsoleEnabled(false) must stop consoleAsync; SetConsoleEnabled(true) must re-wrap non-TTY stdout.
	SetConsoleEnabled(false)
	mu.Lock()
	if consoleAsync != nil {
		mu.Unlock()
		t.Fatal("expected consoleAsync to be nil after SetConsoleEnabled(false)")
	}
	mu.Unlock()

	SetConsoleEnabled(true)
	mu.Lock()
	if consoleAsync == nil {
		mu.Unlock()
		t.Fatal("expected consoleAsync to be recreated for non-TTY stdout after SetConsoleEnabled(true)")
	}
	mu.Unlock()

	// 2. Interactive TTY stdout must write directly without async buffering delay.
	isTerminalFn = func(*os.File) bool { return true }
	if err := updateLogger(""); err != nil {
		t.Fatalf("updateLogger() TTY error = %v", err)
	}
	mu.Lock()
	if consoleAsync != nil {
		mu.Unlock()
		t.Fatal("expected consoleAsync to be nil for interactive TTY stdout")
	}
	mu.Unlock()
	if snap := currentSnapshot.Load(); snap.handler.console == nil || snap.handler.console.w != os.Stdout {
		t.Fatal("expected consoleHandler.w to write directly to os.Stdout for interactive TTY")
	}

	Default().Info("tty-immediate-msg")
	data, err = os.ReadFile(redirectPath)
	if err != nil {
		t.Fatalf("ReadFile(stdout.log) TTY error = %v", err)
	}
	if !strings.Contains(string(data), "tty-immediate-msg") {
		t.Fatalf("expected TTY stdout log immediately without Flush(), got %q", string(data))
	}

	SetConsoleEnabled(true)
	mu.Lock()
	if consoleAsync != nil {
		mu.Unlock()
		t.Fatal("expected consoleAsync to remain nil for TTY on SetConsoleEnabled(true)")
	}
	mu.Unlock()
}

func TestMultiHandler_DeliveryOrderPreserved(t *testing.T) {
	var (
		orderMu sync.Mutex
		order   []string
	)
	record := func(name string) {
		orderMu.Lock()
		order = append(order, name)
		orderMu.Unlock()
	}

	fileH := NewSinkHandler(SinkOptions{
		Emit: func(_ slog.Level, _ string) { record("file") },
	})
	sinkH := NewSinkHandler(SinkOptions{
		Emit: func(_ slog.Level, _ string) { record("sink") },
	})
	consoleW := writerFunc(func(p []byte) (int, error) {
		record("console")
		return len(p), nil
	})

	mh := &MultiHandler{
		file:    fileH,
		sinks:   []slog.Handler{sinkH},
		console: &consoleHandler{w: consoleW, wMu: &sync.Mutex{}},
		level:   logLevel,
	}

	rec := slog.NewRecord(time.Now(), slog.LevelInfo, "order-check", 0)
	if err := mh.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle() error = %v", err)
	}

	want := []string{"file", "sink", "console"}
	if len(order) != len(want) {
		t.Fatalf("delivery order = %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("delivery order = %v, want %v", order, want)
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
