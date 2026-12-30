package main

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/keepalive"
	"github.com/xihale/snirect/internal/logger"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/update"
)

func setTestDataDir(t testing.TB, eng *coreEngine) string {
	t.Helper()
	dir := t.TempDir()
	eng.setDataDir(dir)
	t.Cleanup(func() {
		eng.setDataDir("")
	})
	return dir
}

func TestCAAndMobileConfigGeneration(t *testing.T) {
	eng := &coreEngine{}
	setTestDataDir(t, eng)

	pemStr := eng.getCACertPEM()
	if pemStr == "" {
		t.Fatalf("expected non-empty CA PEM")
	}

	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		t.Fatalf("failed to decode CA PEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed to parse CA x509 cert: %v", err)
	}
	if !caCert.IsCA {
		t.Fatalf("expected IsCA=true")
	}
	if caCert.Subject.CommonName != "Snirect Root CA" {
		t.Fatalf("unexpected CA CN: %q", caCert.Subject.CommonName)
	}

	// Second call must reuse persisted CA from disk.
	pemStr2 := eng.getCACertPEM()
	if pemStr != pemStr2 {
		t.Fatalf("expected persisted CA PEM to remain identical across calls")
	}

	mc1, err := buildMobileConfig([]byte(pemStr))
	if err != nil {
		t.Fatalf("buildMobileConfig failed: %v", err)
	}
	if mc1 == "" {
		t.Fatalf("expected non-empty .mobileconfig")
	}
	for _, want := range []string{
		"com.apple.security.root",
		"SnirectRootCA.cer",
		"Snirect Root CA",
		"<key>PayloadUUID</key>",
		"<data>",
	} {
		if !strings.Contains(mc1, want) {
			t.Errorf(".mobileconfig missing %q", want)
		}
	}

	// Deterministic UUIDs for the same CA.
	mc2, err := buildMobileConfig([]byte(pemStr))
	if err != nil {
		t.Fatalf("second buildMobileConfig failed: %v", err)
	}
	if mc1 != mc2 {
		t.Fatalf("expected deterministic .mobileconfig output")
	}
}

func TestProxyStartStopLifecycleAndStatus(t *testing.T) {
	eng := &coreEngine{}
	setTestDataDir(t, eng)

	// Initial status: not running.
	var st statusResponse
	if err := json.Unmarshal([]byte(eng.getStatus()), &st); err != nil {
		t.Fatalf("unmarshal initial status: %v", err)
	}
	if st.Running || st.Port != 0 || st.StartedAtUnix != 0 {
		t.Fatalf("expected stopped initial status, got %+v", st)
	}

	beforeStart := time.Now().Unix()

	// Start proxy with empty config (uses defaults + auto port).
	rawStart := eng.startProxy("{}")
	var startResp startProxyResponse
	if err := json.Unmarshal([]byte(rawStart), &startResp); err != nil {
		t.Fatalf("unmarshal start response: %v (raw=%s)", err, rawStart)
	}
	if !startResp.OK || startResp.Port <= 0 || !strings.HasPrefix(startResp.Addr, "127.0.0.1:") {
		t.Fatalf("unexpected start response: %+v", startResp)
	}
	defer eng.stopProxy()

	// Verify TCP listener is actually accepting connections on bound port.
	conn, err := net.DialTimeout("tcp", startResp.Addr, 2*time.Second)
	if err != nil {
		t.Fatalf("failed to dial proxy at %s: %v", startResp.Addr, err)
	}
	_ = conn.Close()

	// Idempotent second start returns same port.
	rawStart2 := eng.startProxy("{}")
	var startResp2 startProxyResponse
	if err := json.Unmarshal([]byte(rawStart2), &startResp2); err != nil {
		t.Fatalf("unmarshal second start response: %v", err)
	}
	if !startResp2.OK || startResp2.Port != startResp.Port {
		t.Fatalf("expected idempotent start on port %d, got %+v", startResp.Port, startResp2)
	}

	// Status reports running with started_at_unix populated.
	afterStart := time.Now().Unix()
	if err := json.Unmarshal([]byte(eng.getStatus()), &st); err != nil {
		t.Fatalf("unmarshal running status: %v", err)
	}
	if !st.Running || st.Port != startResp.Port || st.Addr != startResp.Addr {
		t.Fatalf("unexpected running status: %+v", st)
	}
	if st.StartedAtUnix < beforeStart || st.StartedAtUnix > afterStart {
		t.Fatalf("expected started_at_unix in [%d, %d], got %d", beforeStart, afterStart, st.StartedAtUnix)
	}

	// Stop proxy cleanly.
	rawStop := eng.stopProxy()
	var stopResp simpleResponse
	if err := json.Unmarshal([]byte(rawStop), &stopResp); err != nil {
		t.Fatalf("unmarshal stop response: %v", err)
	}
	if !stopResp.OK {
		t.Fatalf("expected stop ok=true, got %+v", stopResp)
	}

	// Status reports stopped.
	if err := json.Unmarshal([]byte(eng.getStatus()), &st); err != nil {
		t.Fatalf("unmarshal stopped status: %v", err)
	}
	if st.Running || st.Port != 0 || st.StartedAtUnix != 0 {
		t.Fatalf("expected stopped status after stopProxy, got %+v", st)
	}

	// Double stop is safe.
	if err := json.Unmarshal([]byte(eng.stopProxy()), &stopResp); err != nil || !stopResp.OK {
		t.Fatalf("expected idempotent stop ok=true, got %+v (err=%v)", stopResp, err)
	}
}

func TestStartProxyInvalidConfigJSON(t *testing.T) {
	eng := &coreEngine{}
	setTestDataDir(t, eng)

	raw := eng.startProxy("{invalid-json")
	var resp startProxyResponse
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal error response: %v", err)
	}
	if resp.OK || resp.Error == "" {
		t.Fatalf("expected ok=false with error, got %+v", resp)
	}
}

func TestStartProxyExportsMatchDomains(t *testing.T) {
	eng := &coreEngine{}
	setTestDataDir(t, eng)

	loadedRules, err := rules.LoadRules()
	if err != nil {
		t.Fatalf("LoadRules() failed: %v", err)
	}
	suffixes, exacts := loadedRules.ExportDomains()

	rawStart := eng.startProxy("{}")
	var startResp startProxyResponse
	if err := json.Unmarshal([]byte(rawStart), &startResp); err != nil {
		t.Fatalf("unmarshal start response: %v (raw=%s)", err, rawStart)
	}
	if !startResp.OK {
		t.Fatalf("expected start ok=true, got %+v", startResp)
	}
	defer eng.stopProxy()

	domains := startResp.MatchDomains
	if len(domains) == 0 {
		t.Fatalf("expected non-empty match_domains")
	}
	if !slices.IsSorted(domains) {
		t.Fatalf("expected match_domains to be sorted")
	}

	seen := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		if d == "" || strings.TrimSpace(d) != d {
			t.Errorf("invalid empty or untrimmed match_domain %q", d)
		}
		if net.ParseIP(d) != nil {
			t.Errorf("bare IP literal %q must not appear in match_domains", d)
		}
		if _, dup := seen[d]; dup {
			t.Errorf("duplicate match_domain %q", d)
		}
		seen[d] = struct{}{}
	}

	for _, s := range suffixes {
		if _, ok := seen[s]; !ok {
			t.Errorf("exported suffix %q missing from match_domains", s)
		}
	}
	for _, e := range exacts {
		if _, ok := seen[e]; !ok {
			t.Errorf("exported exact host %q missing from match_domains", e)
		}
	}
	for _, h := range proxy.HookDomains() {
		covered := false
		for _, d := range domains {
			if h == d || strings.HasSuffix(h, "."+d) {
				covered = true
				break
			}
		}
		if !covered {
			t.Errorf("hook domain %q is not covered by match_domains", h)
		}
	}

	// Idempotent second start must also return the same match_domains.
	rawStart2 := eng.startProxy("{}")
	var startResp2 startProxyResponse
	if err := json.Unmarshal([]byte(rawStart2), &startResp2); err != nil {
		t.Fatalf("unmarshal second start response: %v", err)
	}
	if !slices.Equal(startResp2.MatchDomains, domains) {
		t.Fatalf("idempotent startProxy returned different match_domains: got %d, want %d", len(startResp2.MatchDomains), len(domains))
	}
}

func TestBuildMatchDomainsMergesHooksAndFiltersIPs(t *testing.T) {
	r := rules.NewRules()
	r.AlterHostname = map[string]string{
		"*github.com": "",
		"1.2.3.4":     "",
	}
	r.Hosts = map[string]string{
		"docker.io":            "1.2.3.4",
		"registry-1.docker.io": "1.2.3.4",
		"2001:db8::1":          "2001:db8::1",
	}
	r.Init()

	got := buildMatchDomains(r, []string{
		"github.com",
		"www.github.com",        // covered by suffix github.com
		"codeload.github.com",   // covered by suffix github.com
		"HookOnly.Example.COM.", // uncovered hook-only domain
		"127.0.0.1",             // bare IP literal must be excluded
		"   ",                   // blank entry must be excluded
	})

	want := []string{"docker.io", "github.com", "hookonly.example.com", "registry-1.docker.io"}
	if !slices.Equal(got, want) {
		t.Fatalf("buildMatchDomains() = %v, want %v", got, want)
	}
}

func TestStartProxyAbortsWhenMatchDomainsEmpty(t *testing.T) {
	eng := &coreEngine{
		loadRules: func() (*rules.Rules, error) {
			r := rules.NewRules()
			r.Init()
			return r, nil
		},
		hookDomains: func() []string { return nil },
	}
	setTestDataDir(t, eng)

	raw := eng.startProxy("{}")
	var resp startProxyResponse
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal response: %v (raw=%s)", err, raw)
	}
	if resp.OK || !strings.Contains(resp.Error, "empty") {
		t.Fatalf("expected ok=false with empty domain list error, got %+v", resp)
	}
}

func TestCertServerServesMobileConfig(t *testing.T) {
	eng := &coreEngine{}
	setTestDataDir(t, eng)

	raw := eng.startCertServer()
	var resp certServerResponse
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal cert server response: %v", err)
	}
	if !resp.OK || !strings.HasSuffix(resp.URL, "/snirect.mobileconfig") {
		t.Fatalf("unexpected cert server response: %+v", resp)
	}
	defer eng.stopCertServer()

	httpResp, err := http.Get(resp.URL)
	if err != nil {
		t.Fatalf("GET %s failed: %v", resp.URL, err)
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", httpResp.StatusCode)
	}
	if ct := httpResp.Header.Get("Content-Type"); ct != "application/x-apple-aspen-config" {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	if cd := httpResp.Header.Get("Content-Disposition"); !strings.Contains(cd, "SnirectRootCA.mobileconfig") {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}

	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if !strings.Contains(string(body), "com.apple.security.root") {
		t.Fatalf("cert server response missing com.apple.security.root payload")
	}

	// Stop cert server and verify subsequent request fails.
	rawStop := eng.stopCertServer()
	var stopResp simpleResponse
	if err := json.Unmarshal([]byte(rawStop), &stopResp); err != nil || !stopResp.OK {
		t.Fatalf("expected stopCertServer ok=true, got %s", rawStop)
	}
	if _, err := http.Get(resp.URL); err == nil {
		t.Fatalf("expected cert server to be closed after stopCertServer")
	}
}

func TestLogsRingBufferAndFileMirror(t *testing.T) {
	dir := t.TempDir()
	globalLogSink.reset()
	globalLogSink.setDataDir(dir)
	t.Cleanup(func() {
		globalLogSink.setDataDir("")
	})
	installLogSink()

	logger.Control().Info("ios-test-log-marker", "host", "example.com")

	logs := defaultEngine.getLogs(50)
	if !strings.Contains(logs, "ios-test-log-marker") {
		t.Fatalf("expected log marker in ring buffer, got: %q", logs)
	}
	if !strings.Contains(logs, "[control]") {
		t.Fatalf("expected [control] side tag in log line, got: %q", logs)
	}

	globalLogSink.flush()

	mirrorPath := filepath.Join(dir, "tunnel.log")
	data, err := os.ReadFile(mirrorPath)
	if err != nil {
		t.Fatalf("expected tunnel.log mirror at %s: %v", mirrorPath, err)
	}
	if !strings.Contains(string(data), "ios-test-log-marker") {
		t.Fatalf("expected log marker in tunnel.log, got: %q", string(data))
	}

	// ClearLogs must clear both in-memory ring buffer and truncate tunnel.log.
	defaultEngine.clearLogs()
	if got := defaultEngine.getLogs(50); got != "" {
		t.Fatalf("expected empty logs after clearLogs, got: %q", got)
	}
	data, err = os.ReadFile(mirrorPath)
	if err != nil {
		t.Fatalf("expected tunnel.log to remain readable after truncate: %v", err)
	}
	if len(data) != 0 {
		t.Fatalf("expected truncated tunnel.log (0 bytes), got %d bytes: %q", len(data), string(data))
	}
}

func TestLogSinkPersistentHandleAndRotation(t *testing.T) {
	dir := t.TempDir()
	sink := newLogSink()
	sink.setDataDir(dir)
	defer sink.close()

	// Write enough lines to exceed maxLogFileBytes (256 KiB) and trigger rotation.
	payload := strings.Repeat("x", 1024)
	for i := 0; i < 320; i++ {
		sink.appendLine(payload)
	}
	sink.flush()

	mirrorPath := filepath.Join(dir, "tunnel.log")
	info, err := os.Stat(mirrorPath)
	if err != nil {
		t.Fatalf("stat tunnel.log: %v", err)
	}
	if info.Size() == 0 || info.Size() > maxLogFileBytes {
		t.Fatalf("expected rotated tunnel.log in (0, %d], got %d bytes", maxLogFileBytes, info.Size())
	}

	// Closing must release the persistent file handle cleanly; writing afterwards reopens it.
	sink.close()
	sink.mu.Lock()
	if sink.file != nil {
		sink.mu.Unlock()
		t.Fatalf("expected file handle to be nil after close")
	}
	sink.mu.Unlock()

	sink.appendLine("after-reopen-marker")
	sink.flush()
	data, err := os.ReadFile(mirrorPath)
	if err != nil {
		t.Fatalf("read tunnel.log after reopen: %v", err)
	}
	if !strings.Contains(string(data), "after-reopen-marker") {
		t.Fatalf("expected marker after reopen in tunnel.log")
	}
}

func TestLogSinkCircularBufferWrapAround(t *testing.T) {
	sink := newLogSink()
	const total = maxLogRingSize + 137

	for i := 0; i < total; i++ {
		sink.appendLine(fmt.Sprintf("line-%04d", i))
	}

	all := strings.Split(sink.getLogs(maxLogRingSize), "\n")
	if len(all) != maxLogRingSize {
		t.Fatalf("expected %d lines, got %d", maxLogRingSize, len(all))
	}
	firstExpected := total - maxLogRingSize
	for i, got := range all {
		want := fmt.Sprintf("line-%04d", firstExpected+i)
		if got != want {
			t.Fatalf("line[%d]: got %q, want %q", i, got, want)
		}
	}

	// Requesting fewer lines returns the newest subset in chronological order.
	recent := strings.Split(sink.getLogs(10), "\n")
	if len(recent) != 10 {
		t.Fatalf("expected 10 recent lines, got %d", len(recent))
	}
	for i, got := range recent {
		want := fmt.Sprintf("line-%04d", total-10+i)
		if got != want {
			t.Fatalf("recent[%d]: got %q, want %q", i, got, want)
		}
	}

	// Default maxLines when <= 0 returns defaultLogLines newest lines.
	def := strings.Split(sink.getLogs(0), "\n")
	if len(def) != defaultLogLines {
		t.Fatalf("expected %d default lines, got %d", defaultLogLines, len(def))
	}
	if def[0] != fmt.Sprintf("line-%04d", total-defaultLogLines) || def[len(def)-1] != fmt.Sprintf("line-%04d", total-1) {
		t.Fatalf("unexpected default range: first=%q last=%q", def[0], def[len(def)-1])
	}

	// Clear resets ring buffer cleanly and subsequent writes start fresh.
	sink.clear()
	if got := sink.getLogs(10); got != "" {
		t.Fatalf("expected empty logs after clear, got %q", got)
	}
	sink.appendLine("fresh-0")
	sink.appendLine("fresh-1")
	if got := sink.getLogs(10); got != "fresh-0\nfresh-1" {
		t.Fatalf("unexpected logs after clear+append: %q", got)
	}
}

func TestLogSinkDropOnFullNonBlocking(t *testing.T) {
	sink := newLogSink()
	// Simulate mirroring enabled while the writer goroutine is not draining writeCh.
	sink.mu.Lock()
	sink.mirrorEnabled = true
	sink.mu.Unlock()

	const burst = logWriteQueueSize + 150
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < burst; i++ {
			sink.appendLine(fmt.Sprintf("burst-%04d", i))
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("appendLine blocked when writeCh was full")
	}

	if got := len(sink.writeCh); got != logWriteQueueSize {
		t.Fatalf("expected writeCh to be full (%d), got %d", logWriteQueueSize, got)
	}

	// In-memory ring buffer must still retain the newest maxLogRingSize lines in order.
	lines := strings.Split(sink.getLogs(maxLogRingSize), "\n")
	if len(lines) != maxLogRingSize {
		t.Fatalf("expected %d lines in ring buffer, got %d", maxLogRingSize, len(lines))
	}
	wantFirst := fmt.Sprintf("burst-%04d", burst-maxLogRingSize)
	wantLast := fmt.Sprintf("burst-%04d", burst-1)
	if lines[0] != wantFirst || lines[len(lines)-1] != wantLast {
		t.Fatalf("unexpected ring buffer bounds: got [%q .. %q], want [%q .. %q]", lines[0], lines[len(lines)-1], wantFirst, wantLast)
	}
}

func TestLogSinkConcurrentAppendAndGetLogs(t *testing.T) {
	dir := t.TempDir()
	sink := newLogSink()
	sink.setDataDir(dir)
	defer sink.close()

	const writers = 16
	const perWriter = 200
	var wg sync.WaitGroup

	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				sink.appendLine(fmt.Sprintf("w=%d i=%d payload=%s", id, i, strings.Repeat("a", 64)))
			}
		}(w)
	}

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				_ = sink.getLogs(defaultLogLines)
			}
		}()
	}

	wg.Wait()
	sink.flush()

	lines := strings.Split(sink.getLogs(maxLogRingSize), "\n")
	if len(lines) != maxLogRingSize {
		t.Fatalf("expected full ring buffer (%d lines), got %d", maxLogRingSize, len(lines))
	}

	// Verify clear drains queued writes in order so tunnel.log ends up empty.
	for i := 0; i < 64; i++ {
		sink.appendLine(fmt.Sprintf("pre-clear-%d", i))
	}
	sink.clear()
	data, err := os.ReadFile(filepath.Join(dir, "tunnel.log"))
	if err != nil {
		t.Fatalf("read tunnel.log after clear: %v", err)
	}
	if len(data) != 0 {
		t.Fatalf("expected truncated tunnel.log (0 bytes) after clear, got %d bytes", len(data))
	}
}

func TestLogSinkBufferedFlushOnIdleFlushAndClose(t *testing.T) {
	// 1. A small line stays buffered until the idle timer fires.
	idleDir := t.TempDir()
	idleSink := newLogSink()
	idleSink.flushDelay = 80 * time.Millisecond
	idleSink.setDataDir(idleDir)
	defer idleSink.close()

	idlePath := filepath.Join(idleDir, "tunnel.log")
	idleSink.appendLine("idle-flush-marker")
	deadline := time.Now().Add(2 * time.Second)
	for {
		data, err := os.ReadFile(idlePath)
		if err == nil && strings.Contains(string(data), "idle-flush-marker") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected idle timer to flush tunnel.log, last data=%q err=%v", string(data), err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 2. Explicit flush() persists buffered lines immediately even with a long idle window.
	dir := t.TempDir()
	sink := newLogSink()
	sink.flushDelay = 10 * time.Second
	sink.setDataDir(dir)
	defer sink.close()

	mirrorPath := filepath.Join(dir, "tunnel.log")
	sink.appendLine("explicit-flush-marker")
	sink.flush()
	data, err := os.ReadFile(mirrorPath)
	if err != nil {
		t.Fatalf("read tunnel.log after flush: %v", err)
	}
	if !strings.Contains(string(data), "explicit-flush-marker") {
		t.Fatalf("expected explicit-flush-marker after flush(), got %q", string(data))
	}

	// 3. close() flushes buffered lines before closing the file handle.
	sink.appendLine("close-flush-marker")
	sink.close()
	data, err = os.ReadFile(mirrorPath)
	if err != nil {
		t.Fatalf("read tunnel.log after close: %v", err)
	}
	if !strings.Contains(string(data), "close-flush-marker") {
		t.Fatalf("expected close-flush-marker after close(), got %q", string(data))
	}
}

func TestLogSinkSetDataDirIdempotentPreservesOpenHandleAndSkipsMkdir(t *testing.T) {
	dir := t.TempDir()
	var mkdirCalls atomic.Int32

	sink := newLogSink()
	sink.flushDelay = 10 * time.Second
	sink.mkdirAll = func(path string, perm os.FileMode) error {
		mkdirCalls.Add(1)
		return os.MkdirAll(path, perm)
	}
	defer sink.close()

	sink.setDataDir(dir)
	if got := mkdirCalls.Load(); got != 1 {
		t.Fatalf("expected 1 mkdirAll call after initial setDataDir, got %d", got)
	}

	// Open the backing log file handle and capture its pointer after synchronizing via flush.
	sink.appendLine("initial-line")
	sink.flush()
	origFile := sink.file
	if origFile == nil {
		t.Fatal("expected open log file handle after flush")
	}

	// Queue a small line that stays buffered because flushDelay is 10s.
	sink.appendLine("buffered-unflushed-marker")

	// Wait briefly until writerLoop has drained writeCh so the line is sitting in bufWriter.
	deadline := time.Now().Add(2 * time.Second)
	for len(sink.writeCh) > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	// Calling setDataDir again with the same path (including trailing slash / whitespace)
	// must be a no-op: no flush, no close, no mkdirAll.
	sink.setDataDir(dir)
	sink.setDataDir("  " + dir + string(os.PathSeparator) + "  ")

	if got := mkdirCalls.Load(); got != 1 {
		t.Fatalf("expected mkdirAll count to remain 1 on repeated setDataDir, got %d", got)
	}

	mirrorPath := filepath.Join(dir, "tunnel.log")
	data, err := os.ReadFile(mirrorPath)
	if err != nil {
		t.Fatalf("read tunnel.log: %v", err)
	}
	if strings.Contains(string(data), "buffered-unflushed-marker") {
		t.Fatalf("repeated setDataDir with unchanged path unexpectedly flushed buffered log line: %q", string(data))
	}

	// Flushing now should still be using the exact same open *os.File handle and write the buffered line.
	sink.flush()
	if sink.file != origFile {
		t.Fatalf("expected open log file handle to remain intact across unchanged setDataDir calls")
	}
	data, err = os.ReadFile(mirrorPath)
	if err != nil {
		t.Fatalf("read tunnel.log after flush: %v", err)
	}
	if !strings.Contains(string(data), "buffered-unflushed-marker") {
		t.Fatalf("expected buffered line after explicit flush, got %q", string(data))
	}
}

func TestLogSinkSetDataDirSwitchesAndResetsCleanly(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	var mkdirCalls atomic.Int32

	sink := newLogSink()
	sink.flushDelay = 10 * time.Second
	sink.mkdirAll = func(path string, perm os.FileMode) error {
		mkdirCalls.Add(1)
		return os.MkdirAll(path, perm)
	}
	defer sink.close()

	sink.setDataDir(dir1)
	sink.appendLine("dir1-buffered-marker")

	// Switching to a different directory must flush dir1, close the old handle, and switch to dir2.
	sink.setDataDir(dir2)
	if got := mkdirCalls.Load(); got != 2 {
		t.Fatalf("expected 2 mkdirAll calls after switching dirs, got %d", got)
	}

	data1, err := os.ReadFile(filepath.Join(dir1, "tunnel.log"))
	if err != nil {
		t.Fatalf("read dir1 tunnel.log after switch: %v", err)
	}
	if !strings.Contains(string(data1), "dir1-buffered-marker") {
		t.Fatalf("expected dir1 buffered line to be flushed before switching, got %q", string(data1))
	}

	sink.appendLine("dir2-buffered-marker")

	// Resetting to empty string must flush dir2, close the handle, and disable mirroring.
	sink.setDataDir("")
	if sink.file != nil {
		t.Fatal("expected log file handle to be closed after setDataDir(\"\")")
	}
	data2, err := os.ReadFile(filepath.Join(dir2, "tunnel.log"))
	if err != nil {
		t.Fatalf("read dir2 tunnel.log after reset: %v", err)
	}
	if !strings.Contains(string(data2), "dir2-buffered-marker") {
		t.Fatalf("expected dir2 buffered line to be flushed on reset to empty dir, got %q", string(data2))
	}

	// Appending after reset must not recreate or write to dir2/tunnel.log.
	sink.appendLine("after-reset-marker")
	sink.flush()
	data2After, err := os.ReadFile(filepath.Join(dir2, "tunnel.log"))
	if err != nil {
		t.Fatalf("re-read dir2 tunnel.log: %v", err)
	}
	if strings.Contains(string(data2After), "after-reset-marker") {
		t.Fatalf("expected mirroring to be disabled after setDataDir(\"\"), got %q", string(data2After))
	}
}

func TestCoreEngineSetDataDirIdempotent(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	eng := &coreEngine{}
	t.Cleanup(func() {
		eng.setDataDir("")
	})

	eng.setDataDir(dir1)
	eng.mu.Lock()
	got1 := eng.dataDir
	eng.mu.Unlock()
	if got1 != dir1 {
		t.Fatalf("engine dataDir = %q, want %q", got1, dir1)
	}

	// Calling again with equivalent path is a no-op.
	eng.setDataDir(" " + dir1 + string(os.PathSeparator) + " ")
	eng.mu.Lock()
	got1Again := eng.dataDir
	eng.mu.Unlock()
	if got1Again != dir1 {
		t.Fatalf("engine dataDir changed unexpectedly to %q", got1Again)
	}

	// Switching to dir2 updates engine dataDir and globalLogSink.
	eng.setDataDir(dir2)
	eng.mu.Lock()
	got2 := eng.dataDir
	eng.mu.Unlock()
	if got2 != dir2 {
		t.Fatalf("engine dataDir = %q, want %q", got2, dir2)
	}
}

func TestLogSinkGetLogsSinceDeltasEvictionAndClear(t *testing.T) {
	sink := newLogSink()

	decodeDelta := func(raw string) logDeltaResponse {
		t.Helper()
		var resp logDeltaResponse
		if err := json.Unmarshal([]byte(raw), &resp); err != nil {
			t.Fatalf("unmarshal log delta: %v (raw=%s)", err, raw)
		}
		return resp
	}

	// Empty initial snapshot.
	initial := decodeDelta(sink.getLogsSince(0, 50))
	if !initial.Reset || initial.NextSeq != 0 || initial.Generation == 0 || len(initial.Lines) != 0 {
		t.Fatalf("unexpected empty initial delta: %+v", initial)
	}
	baseGen := initial.Generation

	// Append 3 lines and read initial snapshot with afterSeq=0.
	sink.appendLine("line-1")
	sink.appendLine("line-2")
	sink.appendLine("line-3")

	snap := decodeDelta(sink.getLogsSince(0, 50))
	if !snap.Reset || snap.NextSeq != 3 || snap.Generation != baseGen {
		t.Fatalf("unexpected snapshot metadata: %+v", snap)
	}
	if strings.Join(snap.Lines, ",") != "line-1,line-2,line-3" {
		t.Fatalf("unexpected snapshot lines: %v", snap.Lines)
	}

	// Empty no-op delta when caught up.
	noop := decodeDelta(sink.getLogsSince(snap.NextSeq, 50))
	if noop.Reset || noop.NextSeq != 3 || noop.Generation != baseGen || len(noop.Lines) != 0 {
		t.Fatalf("expected no-op delta, got %+v", noop)
	}

	// Incremental delta returns only newly appended lines.
	sink.appendLine("line-4")
	sink.appendLine("line-5")
	inc := decodeDelta(sink.getLogsSince(snap.NextSeq, 50))
	if inc.Reset || inc.NextSeq != 5 || inc.Generation != baseGen {
		t.Fatalf("unexpected incremental metadata: %+v", inc)
	}
	if strings.Join(inc.Lines, ",") != "line-4,line-5" {
		t.Fatalf("unexpected incremental lines: %v", inc.Lines)
	}

	// Unread lines exceeding maxLines triggers bounded reset snapshot.
	for i := 6; i <= 25; i++ {
		sink.appendLine(fmt.Sprintf("line-%d", i))
	}
	capped := decodeDelta(sink.getLogsSince(inc.NextSeq, 5))
	if !capped.Reset || capped.NextSeq != 25 || len(capped.Lines) != 5 {
		t.Fatalf("expected capped reset snapshot of 5 lines, got %+v", capped)
	}
	if capped.Lines[0] != "line-21" || capped.Lines[4] != "line-25" {
		t.Fatalf("unexpected capped lines: %v", capped.Lines)
	}

	// Ring-buffer eviction beyond maxLogRingSize triggers reset: true with bounded snapshot.
	staleSeq := capped.NextSeq
	for i := 0; i < maxLogRingSize+40; i++ {
		sink.appendLine(fmt.Sprintf("evict-%04d", i))
	}
	evicted := decodeDelta(sink.getLogsSince(staleSeq, 10))
	wantLastSeq := staleSeq + uint64(maxLogRingSize+40)
	if !evicted.Reset || evicted.NextSeq != wantLastSeq || len(evicted.Lines) != 10 {
		t.Fatalf("expected eviction reset snapshot, got %+v", evicted)
	}
	if evicted.Lines[0] != fmt.Sprintf("evict-%04d", maxLogRingSize+30) || evicted.Lines[9] != fmt.Sprintf("evict-%04d", maxLogRingSize+39) {
		t.Fatalf("unexpected evicted snapshot bounds: %v", evicted.Lines)
	}

	// Future/restarted cursor (afterSeq > next_seq) triggers reset: true.
	restarted := decodeDelta(sink.getLogsSince(evicted.NextSeq+999, 5))
	if !restarted.Reset || restarted.NextSeq != evicted.NextSeq || len(restarted.Lines) != 5 {
		t.Fatalf("expected reset for future cursor, got %+v", restarted)
	}

	// Clear bumps generation and empties buffer.
	sink.clear()
	afterClearNoop := decodeDelta(sink.getLogsSince(evicted.NextSeq, 50))
	if afterClearNoop.Generation != baseGen+1 || len(afterClearNoop.Lines) != 0 {
		t.Fatalf("expected generation bump (%d) and empty lines after clear, got %+v", baseGen+1, afterClearNoop)
	}
	// Stale cursor before clear sees reset: true and empty lines.
	afterClearStale := decodeDelta(sink.getLogsSince(evicted.NextSeq-1, 50))
	if !afterClearStale.Reset || afterClearStale.Generation != baseGen+1 || len(afterClearStale.Lines) != 0 {
		t.Fatalf("expected reset and generation bump for stale cursor after clear, got %+v", afterClearStale)
	}

	// Appending after clear preserves bumped generation and returns new lines.
	sink.appendLine("post-clear-1")
	postClear := decodeDelta(sink.getLogsSince(afterClearNoop.NextSeq, 50))
	if postClear.Generation != baseGen+1 || postClear.NextSeq != afterClearNoop.NextSeq+1 {
		t.Fatalf("unexpected post-clear delta metadata: %+v", postClear)
	}
	if strings.Join(postClear.Lines, ",") != "post-clear-1" {
		t.Fatalf("unexpected post-clear lines: %v", postClear.Lines)
	}

	// Reset also bumps generation.
	sink.reset()
	afterReset := decodeDelta(sink.getLogsSince(postClear.NextSeq, 50))
	if afterReset.Generation != baseGen+2 || len(afterReset.Lines) != 0 {
		t.Fatalf("expected generation bump (%d) after reset, got %+v", baseGen+2, afterReset)
	}
}

func TestCheckUpdate(t *testing.T) {
	releasesJSON := `[
		{"tag_name":"v9.9.9","html_url":"https://github.com/xihale/snirect/releases/tag/v9.9.9","draft":false,"prerelease":false,"assets":[]},
		{"tag_name":"ios-v2.2.0-beta.1","html_url":"https://github.com/xihale/snirect/releases/tag/ios-v2.2.0-beta.1","draft":false,"prerelease":true,"assets":[{"name":"snirect-ios-arm64-v2.2.0-beta.1.ipa","browser_download_url":"https://example.test/beta.ipa"}]},
		{"tag_name":"ios-v2.1.0","html_url":"https://github.com/xihale/snirect/releases/tag/ios-v2.1.0","draft":false,"prerelease":false,"assets":[{"name":"snirect-ios-arm64-v2.1.0.ipa","browser_download_url":"https://example.test/stable.ipa"}]}
	]`

	eng := &coreEngine{
		newUpdateClient: func() *update.Client {
			return &update.Client{
				APIBase: "https://api.github.test",
				Do: func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Status:     "200 OK",
						Header:     make(http.Header),
						Body:       io.NopCloser(bytes.NewBufferString(releasesJSON)),
					}, nil
				},
			}
		},
	}

	// Stable current version -> ignores desktop v9.9.9 and ios prerelease, picks ios-v2.1.0.
	raw := eng.checkUpdate("v1.0.0")
	var resp checkUpdateResponse
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal checkUpdate: %v (raw=%s)", err, raw)
	}
	if !resp.HasUpdate || resp.LatestVersion != "v2.1.0" || resp.ReleaseURL != "https://github.com/xihale/snirect/releases/tag/ios-v2.1.0" || resp.Error != "" {
		t.Fatalf("unexpected update available response: %+v", resp)
	}

	// Current stable version -> has_update=false
	raw = eng.checkUpdate("v2.1.0")
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal checkUpdate: %v (raw=%s)", err, raw)
	}
	if resp.HasUpdate || resp.LatestVersion != "v2.1.0" || resp.Error != "" {
		t.Fatalf("unexpected up-to-date response: %+v", resp)
	}

	// Prerelease current version -> sees ios-v2.2.0-beta.1
	raw = eng.checkUpdate("0.1.0-beta.1")
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal beta checkUpdate: %v (raw=%s)", err, raw)
	}
	if !resp.HasUpdate || resp.LatestVersion != "v2.2.0-beta.1" || resp.Error != "" {
		t.Fatalf("unexpected beta update response: %+v", resp)
	}

	// Network error -> has_update=false, error populated
	errEng := &coreEngine{
		newUpdateClient: func() *update.Client {
			return &update.Client{
				APIBase: "https://api.github.test",
				Do: func(req *http.Request) (*http.Response, error) {
					return nil, errors.New("network unreachable")
				},
			}
		},
	}
	raw = errEng.checkUpdate("v1.0.0")
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal error checkUpdate: %v (raw=%s)", err, raw)
	}
	if resp.HasUpdate || !strings.Contains(resp.Error, "network unreachable") {
		t.Fatalf("unexpected error response: %+v", resp)
	}
}

func TestIOSLayeredRules_StartReloadSyncAndReset(t *testing.T) {
	eng := &coreEngine{}
	setTestDataDir(t, eng)

	startCfg := `{
		"custom_rules_json": "{\"hosts\":{\"custom.ios.test\":\"10.10.0.1\"},\"alter_hostname\":{\"custom.ios.test\":\"sni.ios\"}}",
		"exclude_domains": ["excluded.github.com"]
	}`
	rawStart := eng.startProxy(startCfg)
	var startResp startProxyResponse
	if err := json.Unmarshal([]byte(rawStart), &startResp); err != nil || !startResp.OK {
		t.Fatalf("startProxy failed: raw=%s err=%v", rawStart, err)
	}
	defer eng.stopProxy()

	eng.mu.Lock()
	activeRules := eng.rules
	eng.mu.Unlock()
	if activeRules == nil {
		t.Fatal("expected activeRules to be initialized")
	}

	if ip, ok := activeRules.GetHost("custom.ios.test"); !ok || ip != "10.10.0.1" {
		t.Fatalf("initial custom host = (%q, %v), want (10.10.0.1, true)", ip, ok)
	}
	if _, ok := activeRules.GetHost("excluded.github.com"); ok {
		t.Fatal("excluded.github.com should return no match")
	}

	// Malformed reload returns error and preserves active rules and matchDomains.
	var rr ruleReloadResponse
	if err := json.Unmarshal([]byte(eng.reloadRules(`{"custom_rules_json":"{bad json"}`)), &rr); err != nil {
		t.Fatalf("unmarshal bad reload: %v", err)
	}
	if rr.OK || rr.Error == "" {
		t.Fatalf("expected error on bad reload, got %+v", rr)
	}
	if ip, ok := activeRules.GetHost("custom.ios.test"); !ok || ip != "10.10.0.1" {
		t.Fatalf("active rules altered after failed reload: got (%q, %v)", ip, ok)
	}

	// Valid hot-reload updates rules and match_domains in-place without restarting proxy.
	rr = ruleReloadResponse{}
	if err := json.Unmarshal([]byte(eng.reloadRules(`{"custom_rules_json":"{\"hosts\":{\"custom.ios.test\":\"10.10.0.2\",\"added.ios.test\":\"10.10.0.3\"}}"}`)), &rr); err != nil || !rr.OK {
		t.Fatalf("valid reload failed: %+v (err=%v)", rr, err)
	}
	if ip, ok := activeRules.GetHost("custom.ios.test"); !ok || ip != "10.10.0.2" {
		t.Fatalf("hot-reloaded host = (%q, %v), want (10.10.0.2, true)", ip, ok)
	}
	if !slices.Contains(rr.MatchDomains, "added.ios.test") {
		t.Fatalf("expected added.ios.test in reload match_domains (count=%d)", len(rr.MatchDomains))
	}
	if !slices.IsSorted(rr.MatchDomains) {
		t.Fatalf("expected reload match_domains to be sorted")
	}
	eng.mu.Lock()
	engineDomainsAfterReload := append([]string(nil), eng.matchDomains...)
	eng.mu.Unlock()
	if !slices.Equal(engineDomainsAfterReload, rr.MatchDomains) {
		t.Fatalf("engine matchDomains not updated on reloadRules")
	}

	// Sync upstream rules with mirror fallback.
	eng.newRuleSyncClient = func(r *rules.Rules) *update.RuleSyncClient {
		c := update.NewRuleSyncClient(r, nil)
		c.Do = func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == "https://primary.ios.test/rules.json" {
				return nil, errors.New("primary timeout")
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`[[["synced.ios.test"], "", "12.34.56.78"]]`)),
			}, nil
		}
		return c
	}

	var syncResp ruleSyncResponse
	if err := json.Unmarshal([]byte(eng.syncRules(`["https://primary.ios.test/rules.json", "https://mirror.ios.test/rules.json"]`)), &syncResp); err != nil {
		t.Fatalf("unmarshal syncRules: %v", err)
	}
	if !syncResp.OK || syncResp.SourceURL != "https://mirror.ios.test/rules.json" || !syncResp.Changed {
		t.Fatalf("unexpected syncRules response: %+v", syncResp)
	}
	if !slices.Contains(syncResp.MatchDomains, "synced.ios.test") {
		t.Fatalf("expected synced.ios.test in syncRules match_domains")
	}
	if ip, ok := activeRules.GetHost("synced.ios.test"); !ok || ip != "12.34.56.78" {
		t.Fatalf("synced host = (%q, %v), want (12.34.56.78, true)", ip, ok)
	}

	// Reset upstream cache and verify active ruleset and match_domains update in-place.
	rr = ruleReloadResponse{}
	if err := json.Unmarshal([]byte(eng.resetUpstreamRules()), &rr); err != nil || !rr.OK {
		t.Fatalf("resetUpstreamRules failed: %+v (err=%v)", rr, err)
	}
	if _, ok := activeRules.GetHost("synced.ios.test"); ok {
		t.Fatal("synced.ios.test should be cleared after resetUpstreamRules")
	}
	if slices.Contains(rr.MatchDomains, "synced.ios.test") {
		t.Fatal("synced.ios.test should be removed from match_domains after resetUpstreamRules")
	}
	if !slices.Contains(rr.MatchDomains, "added.ios.test") {
		t.Fatal("custom added.ios.test should remain in match_domains after resetUpstreamRules")
	}
	eng.mu.Lock()
	engineDomainsAfterReset := append([]string(nil), eng.matchDomains...)
	eng.mu.Unlock()
	if !slices.Equal(engineDomainsAfterReset, rr.MatchDomains) {
		t.Fatalf("engine matchDomains not updated on resetUpstreamRules")
	}
}

func BenchmarkLogSinkAppendLineParallel(b *testing.B) {
	dir := b.TempDir()
	sink := newLogSink()
	sink.setDataDir(dir)
	defer sink.close()

	procs := runtime.GOMAXPROCS(0)
	parallelism := (iosMaxConns + procs - 1) / procs
	if parallelism < 1 {
		parallelism = 1
	}
	b.SetParallelism(parallelism)

	line := "15:04:05 [INFO] [proxy] connected host=example.com latency=12ms"
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			sink.appendLine(line)
		}
	})
	b.StopTimer()
}

func TestEngineQuiesceHooks(t *testing.T) {
	eng := &coreEngine{}
	setTestDataDir(t, eng)

	// Safe no-ops when proxy is not running.
	eng.onSleep()
	eng.onWake()
	eng.onNetworkChange()

	rawStart := eng.startProxy("{}")
	var startResp startProxyResponse
	if err := json.Unmarshal([]byte(rawStart), &startResp); err != nil {
		t.Fatalf("unmarshal start response: %v (raw=%s)", err, rawStart)
	}
	if !startResp.OK || startResp.Port <= 0 {
		t.Fatalf("unexpected start response: %+v", startResp)
	}
	defer eng.stopProxy()

	// Exercise sleep, wake, and network change hooks concurrently.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				eng.onSleep()
				eng.onWake()
				eng.onNetworkChange()
			}
		}()
	}
	wg.Wait()

	// Proxy must remain running and accepting connections on the same port.
	var st statusResponse
	if err := json.Unmarshal([]byte(eng.getStatus()), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !st.Running || st.Port != startResp.Port {
		t.Fatalf("expected proxy to stay running on port %d after quiesce hooks, got %+v", startResp.Port, st)
	}
	conn, err := net.DialTimeout("tcp", startResp.Addr, 2*time.Second)
	if err != nil {
		t.Fatalf("proxy listener should stay bound after quiesce hooks: %v", err)
	}
	_ = conn.Close()
}

func TestStartProxyInjectsNoKeepAliveOutboundDialer(t *testing.T) {
	eng := &coreEngine{}
	setTestDataDir(t, eng)

	rawStart := eng.startProxy("{}")
	var startResp startProxyResponse
	if err := json.Unmarshal([]byte(rawStart), &startResp); err != nil || !startResp.OK {
		t.Fatalf("startProxy failed: raw=%s err=%v", rawStart, err)
	}
	defer eng.stopProxy()

	eng.mu.Lock()
	ps := eng.proxyServer
	eng.mu.Unlock()
	if ps == nil {
		t.Fatal("expected proxyServer to be initialized")
	}

	d := ps.OutboundDialer()
	if d == nil {
		t.Fatal("expected startProxy to inject an outbound dialer")
	}
	if d.KeepAlive != keepalive.Disabled {
		t.Fatalf("expected KeepAlive == keepalive.Disabled (%v), got %v", keepalive.Disabled, d.KeepAlive)
	}
	if d.KeepAliveConfig.Enable {
		t.Fatalf("expected KeepAliveConfig.Enable == false, got true")
	}
	wantTimeout := iosDialTimeoutSec * time.Second
	if d.Timeout != wantTimeout {
		t.Fatalf("expected Timeout == %v, got %v", wantTimeout, d.Timeout)
	}
}

func TestStartProxyConfiguresMobileCacheSizes(t *testing.T) {
	eng := &coreEngine{}
	setTestDataDir(t, eng)

	rawStart := eng.startProxy("{}")
	var startResp startProxyResponse
	if err := json.Unmarshal([]byte(rawStart), &startResp); err != nil || !startResp.OK {
		t.Fatalf("startProxy failed: raw=%s err=%v", rawStart, err)
	}
	defer eng.stopProxy()

	eng.mu.Lock()
	ps := eng.proxyServer
	eng.mu.Unlock()
	if ps == nil {
		t.Fatal("expected proxyServer to be initialized")
	}

	if iosCertCacheSize != 128 {
		t.Fatalf("iosCertCacheSize = %d, want 128", iosCertCacheSize)
	}
	if iosSessionCacheSize != 128 {
		t.Fatalf("iosSessionCacheSize = %d, want 128", iosSessionCacheSize)
	}
	if got := ps.CertVerifyCacheSize(); got != iosCertCacheSize {
		t.Fatalf("CertVerifyCacheSize() = %d, want %d", got, iosCertCacheSize)
	}
	if got := ps.SessionCacheSize(); got != iosSessionCacheSize {
		t.Fatalf("SessionCacheSize() = %d, want %d", got, iosSessionCacheSize)
	}
	if got := ps.IdleTimeout(); got != iosIdleTimeout {
		t.Fatalf("IdleTimeout() = %v, want %v", got, iosIdleTimeout)
	}
}

func TestApplyMemoryTuningSetsLimitAndGCPercentOnce(t *testing.T) {
	prevOnce := memoryTuneOnce
	prevLimit := debug.SetMemoryLimit(64 << 20)
	prevGC := debug.SetGCPercent(50)
	memoryTuneOnce = new(sync.Once)
	t.Cleanup(func() {
		memoryTuneOnce = prevOnce
		debug.SetMemoryLimit(prevLimit)
		debug.SetGCPercent(prevGC)
	})

	if iosMemoryLimitBytes != 24<<20 {
		t.Fatalf("iosMemoryLimitBytes = %d, want 24 MiB (%d)", iosMemoryLimitBytes, 24<<20)
	}
	if iosGCPercent != 100 {
		t.Fatalf("iosGCPercent = %d, want 100", iosGCPercent)
	}

	applyMemoryTuning()

	if got := debug.SetMemoryLimit(-1); got != iosMemoryLimitBytes {
		t.Fatalf("runtime memory limit = %d, want %d", got, iosMemoryLimitBytes)
	}
	if got := debug.SetGCPercent(75); got != iosGCPercent {
		t.Fatalf("runtime GC percent = %d, want %d", got, iosGCPercent)
	}

	// Subsequent calls must be no-ops due to memoryTuneOnce.
	debug.SetMemoryLimit(32 << 20)
	applyMemoryTuning()

	if got := debug.SetMemoryLimit(-1); got != 32<<20 {
		t.Fatalf("second applyMemoryTuning overwrote memory limit: got %d, want %d", got, 32<<20)
	}
	if got := debug.SetGCPercent(prevGC); got != 75 {
		t.Fatalf("second applyMemoryTuning overwrote GC percent: got %d, want 75", got)
	}
}

func TestEngineOnSleepClosesTunnelsThenFreesOSMemory(t *testing.T) {
	var freeCalls atomic.Int32
	eng := &coreEngine{
		freeOSMemory: func() {
			freeCalls.Add(1)
		},
	}
	setTestDataDir(t, eng)

	// No-op when not running: must not call freeOSMemory.
	eng.onSleep()
	if got := freeCalls.Load(); got != 0 {
		t.Fatalf("expected 0 freeOSMemory calls when stopped, got %d", got)
	}

	rawStart := eng.startProxy("{}")
	var startResp startProxyResponse
	if err := json.Unmarshal([]byte(rawStart), &startResp); err != nil || !startResp.OK {
		t.Fatalf("startProxy failed: raw=%s err=%v", rawStart, err)
	}
	defer eng.stopProxy()

	// Start a local echo upstream to establish an active CONNECT tunnel.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()

	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	clientConn, err := net.DialTimeout("tcp", startResp.Addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer clientConn.Close()

	if _, err := fmt.Fprintf(clientConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upLn.Addr().String(), upLn.Addr().String()); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(clientConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("unexpected CONNECT response %q (err=%v)", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	// Verify tunnel is live before sleep.
	if _, err := clientConn.Write([]byte("ping")); err != nil {
		t.Fatalf("write tunnel ping: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("read tunnel echo: got %q err=%v", string(buf), err)
	}

	// Confirm freeOSMemory runs AFTER ps.OnSleep() has closed the active tunnel.
	var tunnelClosedBeforeFree atomic.Bool
	eng.mu.Lock()
	eng.freeOSMemory = func() {
		freeCalls.Add(1)
		_ = clientConn.SetReadDeadline(time.Now().Add(time.Second))
		one := make([]byte, 1)
		if _, err := br.Read(one); err != nil {
			tunnelClosedBeforeFree.Store(true)
		}
	}
	eng.mu.Unlock()

	eng.onSleep()

	if got := freeCalls.Load(); got != 1 {
		t.Fatalf("expected 1 freeOSMemory call on onSleep, got %d", got)
	}
	if !tunnelClosedBeforeFree.Load() {
		t.Fatal("expected ps.OnSleep() to close active tunnel before debug.FreeOSMemory() runs")
	}
}

func TestBuildMatchDomains_MultiLevelHooksAndExcludedParent(t *testing.T) {
	r := rules.NewRules()
	r.AlterHostname = map[string]string{
		"*.example.com":     "",
		"*.sub.example.com": "",
		"*github.com":       "",
	}
	r.Exclude = []string{
		"example.com", // exact exclude drops parent suffix example.com, keeping sub.example.com
	}
	r.Init()

	got := buildMatchDomains(r, []string{
		"deep.a.b.github.com",      // covered by github.com
		"notgithub.com",            // NOT covered by github.com
		"api.sub.example.com",      // covered by sub.example.com
		"other.example.com",        // NOT covered because example.com suffix was excluded
		"UPPER.SUB.EXAMPLE.COM.",   // covered after normalization
		"*.HookWildcard.Test.Org.", // normalized hook domain
	})

	want := []string{
		"github.com",
		"hookwildcard.test.org",
		"notgithub.com",
		"other.example.com",
		"sub.example.com",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("buildMatchDomains() = %v, want %v", got, want)
	}
}

func makeSyntheticRulesForMatchBench(n int) *rules.Rules {
	r := rules.NewRules()
	for i := 0; i < n; i++ {
		base := fmt.Sprintf("domain-%04d.example.net", i)
		switch i % 4 {
		case 0:
			r.AlterHostname["*."+base] = ""
		case 1:
			r.AlterHostname["*sub."+base] = ""
			r.Hosts["api."+base] = "1.2.3.4"
		case 2:
			r.CertVerify["*"+base] = false
		default:
			r.IgnoreExpiry["exact-"+base] = true
		}
	}
	r.Init()
	return r
}

func BenchmarkBuildMatchDomains(b *testing.B) {
	builtin, err := rules.LoadRules()
	if err != nil {
		b.Fatalf("LoadRules() error = %v", err)
	}
	hooks := proxy.HookDomains()

	b.Run("builtin", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = buildMatchDomains(builtin, hooks)
		}
	})

	for _, count := range []int{500, 2000, 4000} {
		r := makeSyntheticRulesForMatchBench(count)
		synthHooks := make([]string, 0, len(hooks)+200)
		synthHooks = append(synthHooks, hooks...)
		for i := 0; i < 200; i++ {
			synthHooks = append(synthHooks, fmt.Sprintf("app.domain-%04d.example.net", i))
		}
		b.Run(fmt.Sprintf("%d_rules", count), func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = buildMatchDomains(r, synthHooks)
			}
		})
	}
}

func BenchmarkLogSinkSetDataDirIdempotent(b *testing.B) {
	dir := b.TempDir()
	sink := newLogSink()
	sink.setDataDir(dir)
	defer sink.close()

	// Open the backing log file handle so repeated setDataDir exercises the live-file path.
	sink.appendLine("warmup")
	sink.flush()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sink.setDataDir(dir)
	}
	b.StopTimer()
}

func BenchmarkCoreEngineSetDataDirIdempotent(b *testing.B) {
	dir := b.TempDir()
	eng := &coreEngine{}
	eng.setDataDir(dir)
	b.Cleanup(func() {
		eng.setDataDir("")
	})

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		eng.setDataDir(dir)
	}
	b.StopTimer()
}

func BenchmarkDirectCACertReadVsLoadCACertPEM(b *testing.B) {
	dir := b.TempDir()
	eng := &coreEngine{}
	eng.setDataDir(dir)
	b.Cleanup(func() {
		eng.setDataDir("")
	})

	// Provision ca.crt and ca.key once on disk.
	if pemStr := eng.getCACertPEM(); pemStr == "" {
		b.Fatal("expected initial CA PEM generation to succeed")
	}
	certPath := filepath.Join(dir, "ca.crt")

	b.Run("direct_read_ca_crt", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			data, err := os.ReadFile(certPath)
			if err != nil || len(data) == 0 {
				b.Fatalf("direct read ca.crt failed: err=%v len=%d", err, len(data))
			}
		}
	})

	b.Run("go_loadCACertPEM_with_key_parse", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			data, err := eng.loadCACertPEM()
			if err != nil || len(data) == 0 {
				b.Fatalf("loadCACertPEM failed: err=%v len=%d", err, len(data))
			}
		}
	})
}
