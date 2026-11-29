package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/logger"
	"github.com/xihale/snirect/internal/update"
)

func TestCAAndMobileConfigGeneration(t *testing.T) {
	dir := t.TempDir()
	eng := &coreEngine{}
	eng.setDataDir(dir)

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

	mc1 := eng.getMobileConfig()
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
	mc2 := eng.getMobileConfig()
	if mc1 != mc2 {
		t.Fatalf("expected deterministic .mobileconfig output")
	}
}

func TestProxyStartStopLifecycleAndStatus(t *testing.T) {
	dir := t.TempDir()
	eng := &coreEngine{}
	eng.setDataDir(dir)

	// Initial status: not running.
	var st statusResponse
	if err := json.Unmarshal([]byte(eng.getStatus()), &st); err != nil {
		t.Fatalf("unmarshal initial status: %v", err)
	}
	if st.Running || st.Port != 0 {
		t.Fatalf("expected stopped initial status, got %+v", st)
	}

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

	// Status reports running.
	if err := json.Unmarshal([]byte(eng.getStatus()), &st); err != nil {
		t.Fatalf("unmarshal running status: %v", err)
	}
	if !st.Running || st.Port != startResp.Port || st.Addr != startResp.Addr {
		t.Fatalf("unexpected running status: %+v", st)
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
	if st.Running || st.Port != 0 {
		t.Fatalf("expected stopped status after stopProxy, got %+v", st)
	}

	// Double stop is safe.
	if err := json.Unmarshal([]byte(eng.stopProxy()), &stopResp); err != nil || !stopResp.OK {
		t.Fatalf("expected idempotent stop ok=true, got %+v (err=%v)", stopResp, err)
	}
}

func TestStartProxyInvalidConfigJSON(t *testing.T) {
	eng := &coreEngine{}
	eng.setDataDir(t.TempDir())

	raw := eng.startProxy("{invalid-json")
	var resp startProxyResponse
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal error response: %v", err)
	}
	if resp.OK || resp.Error == "" {
		t.Fatalf("expected ok=false with error, got %+v", resp)
	}
}

func TestCertServerServesMobileConfig(t *testing.T) {
	dir := t.TempDir()
	eng := &coreEngine{}
	eng.setDataDir(dir)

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
	installLogSink()

	logger.Control().Info("ios-test-log-marker", "host", "example.com")

	logs := defaultEngine.getLogs(50)
	if !strings.Contains(logs, "ios-test-log-marker") {
		t.Fatalf("expected log marker in ring buffer, got: %q", logs)
	}
	if !strings.Contains(logs, "[control]") {
		t.Fatalf("expected [control] side tag in log line, got: %q", logs)
	}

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
	data, err := os.ReadFile(mirrorPath)
	if err != nil {
		t.Fatalf("read tunnel.log after reopen: %v", err)
	}
	if !strings.Contains(string(data), "after-reopen-marker") {
		t.Fatalf("expected marker after reopen in tunnel.log")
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
