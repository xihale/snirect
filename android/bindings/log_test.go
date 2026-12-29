package core

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLogPump_500LineBurstZeroDropsAndCoalescing(t *testing.T) {
	if cap(logChan) < 512 {
		t.Fatalf("expected logChan capacity >= 512, got %d", cap(logChan))
	}

	var mu sync.Mutex
	var batches []string
	var lines []string
	done := make(chan struct{})
	const totalLines = 500

	cb := &burstRecordingCallbacks{
		onStatus: func(status string) {
			mu.Lock()
			batches = append(batches, status)
			for _, line := range strings.Split(status, "\n") {
				if strings.Contains(line, "burst-500-line-") {
					lines = append(lines, line)
				}
			}
			completed := len(lines) >= totalLines
			mu.Unlock()
			if completed {
				select {
				case <-done:
				default:
					close(done)
				}
			}
		},
	}

	cbMutex.Lock()
	prevCb := lastCb
	lastCb = cb
	cbMutex.Unlock()

	dropMu.Lock()
	prevDropped := droppedCount
	droppedCount = 0
	dropMu.Unlock()

	t.Cleanup(func() {
		cbMutex.Lock()
		lastCb = prevCb
		cbMutex.Unlock()

		dropMu.Lock()
		droppedCount = prevDropped
		dropMu.Unlock()
	})

	for i := 0; i < totalLines; i++ {
		enqueueLog(fmt.Sprintf("[INFO] burst-500-line-%03d host=example.com", i))
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		mu.Lock()
		got := len(lines)
		mu.Unlock()
		t.Fatalf("timed out waiting for %d burst lines; received %d", totalLines, got)
	}

	dropMu.Lock()
	drops := droppedCount
	dropMu.Unlock()
	if drops != 0 {
		t.Fatalf("expected 0 dropped messages during 500-line burst, got %d", drops)
	}

	mu.Lock()
	gotLines := append([]string(nil), lines...)
	batchCount := len(batches)
	mu.Unlock()

	if len(gotLines) != totalLines {
		t.Fatalf("expected %d delivered lines, got %d", totalLines, len(gotLines))
	}
	for i, line := range gotLines {
		want := fmt.Sprintf("[INFO] burst-500-line-%03d host=example.com", i)
		if line != want {
			t.Fatalf("line %d mismatch: got %q, want %q", i, line, want)
		}
	}

	// Success metric: JNI callback count drops by at least 80% (<= 100 callbacks for 500 lines).
	maxAllowedCallbacks := totalLines / 5
	if batchCount > maxAllowedCallbacks {
		t.Fatalf("expected <= %d JNI callbacks (>= 80%% reduction) for %d lines, got %d",
			maxAllowedCallbacks, totalLines, batchCount)
	}
}

func TestLogPump_ErrorFlushesImmediately(t *testing.T) {
	ch := make(chan string, 16)
	delivered := make(chan string, 16)
	done := make(chan struct{})

	// Use a long coalescing window so waiting for the timer would be unmistakable.
	const longWindow = 500 * time.Millisecond
	go func() {
		runLogPump(ch, func(payload string) {
			delivered <- payload
		}, logBatchMaxLines, logBatchMaxBytes, longWindow)
		close(done)
	}()
	defer func() {
		close(ch)
		<-done
	}()

	start := time.Now()
	ch <- "[INFO] before-error"
	ch <- "[ERROR] upstream failed"

	select {
	case payload := <-delivered:
		elapsed := time.Since(start)
		if elapsed >= 200*time.Millisecond {
			t.Fatalf("expected immediate flush on [ERROR], took %v", elapsed)
		}
		got := strings.Split(payload, "\n")
		if len(got) == 1 && got[0] == "[INFO] before-error" {
			// If the pump flushed the first line separately, the error line must still arrive immediately.
			select {
			case errPayload := <-delivered:
				if errPayload != "[ERROR] upstream failed" {
					t.Fatalf("unexpected second payload: %q", errPayload)
				}
			case <-time.After(200 * time.Millisecond):
				t.Fatal("timed out waiting for immediate [ERROR] flush")
			}
		} else if len(got) != 2 || got[0] != "[INFO] before-error" || got[1] != "[ERROR] upstream failed" {
			t.Fatalf("unexpected payload: %q", payload)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("timed out waiting for immediate [ERROR] flush")
	}
}

func TestLogPump_RespectsMaxLinesAndMaxBytes(t *testing.T) {
	ch := make(chan string, 128)
	delivered := make(chan string, 128)
	done := make(chan struct{})

	go func() {
		runLogPump(ch, func(payload string) {
			delivered <- payload
		}, logBatchMaxLines, logBatchMaxBytes, 50*time.Millisecond)
		close(done)
	}()

	// 1. Verify maxLines cap (32 lines) with 70 short lines.
	for i := 0; i < 70; i++ {
		ch <- fmt.Sprintf("[INFO] line-%d", i)
	}

	var receivedLines []string
	var payloads []string
	deadline := time.After(2 * time.Second)
	for len(receivedLines) < 70 {
		select {
		case p := <-delivered:
			payloads = append(payloads, p)
			batchLines := strings.Split(p, "\n")
			if len(batchLines) > logBatchMaxLines {
				t.Fatalf("batch exceeded maxLines (%d): got %d", logBatchMaxLines, len(batchLines))
			}
			if len(p) > logBatchMaxBytes {
				t.Fatalf("batch exceeded maxBytes (%d): got %d", logBatchMaxBytes, len(p))
			}
			receivedLines = append(receivedLines, batchLines...)
		case <-deadline:
			t.Fatalf("timed out waiting for 70 lines; got %d", len(receivedLines))
		}
	}
	if len(payloads) < 3 {
		t.Fatalf("expected at least 3 batches for 70 lines (max 32/batch), got %d", len(payloads))
	}

	// 2. Verify maxBytes cap (16 KiB) with 5 lines of 5 KiB each.
	largeBody := strings.Repeat("a", 5*1024)
	for i := 0; i < 5; i++ {
		ch <- fmt.Sprintf("[INFO] %d-%s", i, largeBody)
	}

	var largeCount int
	deadline = time.After(2 * time.Second)
	for largeCount < 5 {
		select {
		case p := <-delivered:
			if len(p) > logBatchMaxBytes {
				t.Fatalf("large batch exceeded maxBytes (%d): got %d", logBatchMaxBytes, len(p))
			}
			largeCount += len(strings.Split(p, "\n"))
		case <-deadline:
			t.Fatalf("timed out waiting for 5 large lines; got %d", largeCount)
		}
	}

	close(ch)
	<-done
}

func TestLogPump_NormalizesEmbeddedNewlines(t *testing.T) {
	ch := make(chan string, 8)
	delivered := make(chan string, 8)
	done := make(chan struct{})

	go func() {
		runLogPump(ch, func(payload string) {
			delivered <- payload
		}, logBatchMaxLines, logBatchMaxBytes, 20*time.Millisecond)
		close(done)
	}()

	ch <- "[INFO] first\nsecond\r\nthird\rfourth"
	ch <- "[ERROR] error\nwith newline"

	select {
	case payload := <-delivered:
		lines := strings.Split(payload, "\n")
		if len(lines) != 2 {
			t.Fatalf("expected 2 lines after newline normalization, got %d: %q", len(lines), payload)
		}
		if lines[0] != "[INFO] first second third fourth" {
			t.Fatalf("unexpected normalized line 0: %q", lines[0])
		}
		if lines[1] != "[ERROR] error with newline" {
			t.Fatalf("unexpected normalized line 1: %q", lines[1])
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for normalized batch")
	}

	close(ch)
	<-done
}

func TestDeliverLogBatch_RecoversPanic(t *testing.T) {
	cb := &burstRecordingCallbacks{
		onStatus: func(string) {
			panic("boom")
		},
	}

	cbMutex.Lock()
	prevCb := lastCb
	lastCb = cb
	cbMutex.Unlock()
	t.Cleanup(func() {
		cbMutex.Lock()
		lastCb = prevCb
		cbMutex.Unlock()
	})

	// Must not panic.
	deliverLogBatch("[INFO] safe-under-panic")
}

type burstRecordingCallbacks struct {
	onStatus func(string)
}

func (c *burstRecordingCallbacks) OnStatusChanged(status string) {
	if c.onStatus != nil {
		c.onStatus(status)
	}
}
func (c *burstRecordingCallbacks) Protect(int) bool       { return true }
func (c *burstRecordingCallbacks) OnEngineStarted()       {}
func (c *burstRecordingCallbacks) OnEngineError(string)   {}
func (c *burstRecordingCallbacks) OnEngineStopped(string) {}
func (c *burstRecordingCallbacks) OnCertRejected(string)  {}
