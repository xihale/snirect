package cli

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/sysproxy"
)

func startCLIMockDNS(t *testing.T, answerIP string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	srv := &mdns.Server{
		PacketConn: pc,
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
			resp := new(mdns.Msg)
			resp.SetReply(r)
			for _, q := range r.Question {
				if q.Qtype == mdns.TypeA {
					resp.Answer = append(resp.Answer, &mdns.A{
						Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
						A:   net.ParseIP(answerIP).To4(),
					})
				}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestRenderHostTestResult_FormattingAndError(t *testing.T) {
	res := diag.HostTestResult{
		Host:            "example.com",
		Port:            "443",
		OK:              false,
		TotalDurationMs: 120,
		Stages: []diag.StageResult{
			{Name: diag.StageRules, OK: true, DurationMs: 1, Detail: "SNI=example.com (unchanged)"},
			{Name: diag.StageDNS, OK: false, DurationMs: 119, Category: diag.CategorySinkholeIP, Error: "resolved to sinkhole IP 0.0.0.0", Hint: "Switch to DoH"},
			{Name: diag.StageTLS, Skipped: true},
			{Name: diag.StageCert, Skipped: true},
		},
	}

	var buf bytes.Buffer
	renderHostTestResult(&buf, res)
	out := buf.String()

	for _, want := range []string{
		"example.com:443",
		"[PASS]",
		"[FAIL]",
		"[SKIP]",
		"sinkhole_ip",
		"Switch to DoH",
		"Result:",
		"FAIL",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered output missing %q:\n%s", want, out)
		}
	}

	err := failedStageError(res)
	if err == nil || !strings.Contains(err.Error(), "dns") || !strings.Contains(err.Error(), "sinkhole_ip") {
		t.Fatalf("unexpected failedStageError: %v", err)
	}
}

func TestBuildDoctorReport_RedactsSecretsAndIncludesStatus(t *testing.T) {
	dnsAddr := startCLIMockDNS(t, "93.184.216.34")
	cfg := &config.Config{
		CheckHostname: "loose",
		IPv6:          false,
		DNS: config.DNSConfig{
			Nameserver: []string{"udp://" + dnsAddr},
		},
		Server: config.ServerConfig{Address: "127.0.0.1", Port: 7654},
	}
	status := statusView{
		appDir:       "/home/testuser/.config/snirect",
		configPort:   7654,
		portOccupied: true,
		portOwner:    "snirect",
		systemProxy:  true,
		svcRunning:   true,
		trustReport: sysproxy.TrustReport{
			CertExists: true,
			System:     sysproxy.StoreTrust{Name: "System", Present: true, State: sysproxy.TrustInstalled},
		},
	}

	report := buildDoctorReport(
		context.Background(),
		status,
		cfg,
		[]string{"[INFO] X-Snirect-Token: secret123 host=bank.example.com /home/testuser/ca.key"},
		diag.Options{DNSTimeout: 2 * time.Second},
	)

	text := diag.FormatReportText(report)
	if !strings.Contains(text, "udp://"+dnsAddr) || !strings.Contains(text, "[OK]") {
		t.Errorf("expected DNS probe OK in doctor report:\n%s", text)
	}
	if !strings.Contains(text, "listening (owner: snirect)") {
		t.Errorf("expected daemon port status in doctor report:\n%s", text)
	}
	for _, secret := range []string{"secret123", "bank.example.com", "/home/testuser"} {
		if strings.Contains(text, secret) {
			t.Errorf("doctor report leaked %q:\n%s", secret, text)
		}
	}
}

func TestRulesMatch_UsesConfiguredDNSResolver(t *testing.T) {
	dnsAddr := startCLIMockDNS(t, "198.51.100.42")
	cfg := &config.Config{
		DNS: config.DNSConfig{
			Nameserver: []string{"udp://" + dnsAddr},
		},
	}
	r := &rules.Rules{
		AlterHostname: map[string]string{
			"custom.example.test": "alt.example.test",
		},
	}

	var buf bytes.Buffer
	if err := runRulesMatch(context.Background(), &buf, "custom.example.test", cfg, r, false); err != nil {
		t.Fatalf("runRulesMatch failed: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "198.51.100.42") {
		t.Fatalf("expected configured DNS IP 198.51.100.42 in output, got:\n%s", out)
	}
	if !strings.Contains(out, "alt.example.test") {
		t.Fatalf("expected altered SNI in output, got:\n%s", out)
	}
}

func TestReadTailLines(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "snirect.log")
	content := "line1\nline2\nline3\nline4\nline5\n"
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	lines := readTailLines(logPath, 3)
	if len(lines) != 3 || lines[0] != "line3" || lines[2] != "line5" {
		t.Fatalf("unexpected tail lines: %v", lines)
	}
}

func TestReadTailLines_EdgeCasesAndLargeFile(t *testing.T) {
	dir := t.TempDir()

	t.Run("empty file", func(t *testing.T) {
		p := filepath.Join(dir, "empty.log")
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		lines := readTailLines(p, 100)
		if len(lines) != 0 {
			t.Fatalf("expected 0 lines for empty file, got %v", lines)
		}
	})

	t.Run("missing file and non-positive maxLines", func(t *testing.T) {
		if got := readTailLines(filepath.Join(dir, "does-not-exist.log"), 10); got != nil {
			t.Fatalf("expected nil for missing file, got %v", got)
		}
		if got := readTailLines("", 10); got != nil {
			t.Fatalf("expected nil for empty path, got %v", got)
		}
		if got := readTailLines(filepath.Join(dir, "empty.log"), 0); got != nil {
			t.Fatalf("expected nil for maxLines=0, got %v", got)
		}
	})

	t.Run("no trailing newline", func(t *testing.T) {
		p := filepath.Join(dir, "no_trailing.log")
		if err := os.WriteFile(p, []byte("a\nb\nc\nd"), 0o600); err != nil {
			t.Fatal(err)
		}
		lines := readTailLines(p, 2)
		if len(lines) != 2 || lines[0] != "c" || lines[1] != "d" {
			t.Fatalf("unexpected lines without trailing newline: %v", lines)
		}
	})

	t.Run("fewer lines than maxLines", func(t *testing.T) {
		p := filepath.Join(dir, "short.log")
		if err := os.WriteFile(p, []byte("only1\nonly2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		lines := readTailLines(p, 100)
		if len(lines) != 2 || lines[0] != "only1" || lines[1] != "only2" {
			t.Fatalf("unexpected short file lines: %v", lines)
		}
	})

	t.Run("10 MiB log file preserves exact last 100 lines", func(t *testing.T) {
		p, totalLines := writeLargeLogFile(t, dir, 10*1024*1024)
		lines := readTailLines(p, 100)
		if len(lines) != 100 {
			t.Fatalf("got %d lines, want 100", len(lines))
		}
		wantFirst := fmt.Sprintf("line-%07d ", totalLines-100+1)
		wantLast := fmt.Sprintf("line-%07d ", totalLines)
		if !strings.HasPrefix(lines[0], wantFirst) {
			t.Fatalf("first tail line = %q, want prefix %q", lines[0], wantFirst)
		}
		if !strings.HasPrefix(lines[99], wantLast) {
			t.Fatalf("last tail line = %q, want prefix %q", lines[99], wantLast)
		}
	})
}

func writeLargeLogFile(tb testing.TB, dir string, minBytes int) (string, int) {
	tb.Helper()
	p := filepath.Join(dir, "large-10mib.log")
	f, err := os.Create(p)
	if err != nil {
		tb.Fatalf("create large log: %v", err)
	}
	defer func() { _ = f.Close() }()

	pad := strings.Repeat("x", 80)
	written := 0
	lineNum := 0
	for written < minBytes {
		lineNum++
		line := fmt.Sprintf("line-%07d %s\n", lineNum, pad)
		n, werr := f.WriteString(line)
		if werr != nil {
			tb.Fatalf("write large log: %v", werr)
		}
		written += n
	}
	return p, lineNum
}

func resetDoctorSeams(tb testing.TB) {
	tb.Helper()
	resetStatusSeams(tb)
	origProbeDNS := probeDNSFn
	origReadTail := readTailLinesFn
	origConfigFile := configFile
	origDoctorJSON := doctorJSONFlag
	origDoctorExport := doctorExport
	origDoctorOutput := doctorOutput
	origDoctorTimeout := doctorTimeout

	tb.Cleanup(func() {
		probeDNSFn = origProbeDNS
		readTailLinesFn = origReadTail
		configFile = origConfigFile
		doctorJSONFlag = origDoctorJSON
		doctorExport = origDoctorExport
		doctorOutput = origDoctorOutput
		doctorTimeout = origDoctorTimeout
	})
}

func TestRunDoctorCmd_LoadsConfigOnceAndOverlapsProbes(t *testing.T) {
	resetDoctorSeams(t)

	appDir := t.TempDir()
	configFile = ""
	doctorJSONFlag = false
	doctorExport = false
	doctorOutput = ""
	doctorTimeout = 2

	var loadCalls atomic.Int32
	getAppDataDirFn = func() (string, error) { return appDir, nil }
	loadConfigFn = func(path string) (*config.Config, error) {
		loadCalls.Add(1)
		return &config.Config{
			CheckHostname: "loose",
			Server:        config.ServerConfig{Address: "127.0.0.1", Port: 7654},
			Log:           config.LogConfig{File: filepath.Join(appDir, "snirect.log")},
			DNS:           config.DNSConfig{Nameserver: []string{"udp://127.0.0.1:5353"}},
		}, nil
	}

	started := make(chan string, 3)
	release := make(chan struct{})
	waitBarrier := func(name string) {
		started <- name
		select {
		case <-release:
		case <-time.After(2 * time.Second):
		}
	}

	inspectTrustFn = func(cp string) sysproxy.TrustReport {
		waitBarrier("status")
		return sysproxy.TrustReport{
			CertPath:   cp,
			CertExists: true,
			System:     sysproxy.StoreTrust{Name: "System", Present: true, State: sysproxy.TrustInstalled},
		}
	}
	systemProxyStatusFn = func() sysproxy.ProxyStatus {
		return sysproxy.ProxyStatus{Enabled: true, Mode: sysproxy.ProxyModeGlobal}
	}
	serviceStatusFn = func() (bool, bool, string) { return true, true, "active" }
	probeProxyPortFn = func(port int) portProbe { return portProbe{occupied: true, owner: "snirect"} }

	readTailLinesFn = func(path string, maxLines int) []string {
		waitBarrier("logs")
		return []string{"[INFO] daemon started"}
	}
	probeDNSFn = func(ctx context.Context, cfg *config.Config, opts diag.Options) diag.DNSProbeSummary {
		waitBarrier("dns")
		return diag.DNSProbeSummary{
			ProbeHost: "github.com",
			OK:        true,
			Results: []diag.DNSProbeResult{
				{Upstream: "udp://127.0.0.1:5353", Scheme: "udp", OK: true, DurationMs: 5, Addresses: []string{"93.184.216.34"}},
			},
		}
	}

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	cmd.SetContext(context.Background())

	errCh := make(chan error, 1)
	go func() {
		errCh <- runDoctorCmd(cmd, nil)
	}()

	seen := make(map[string]bool, 3)
	timeout := time.After(1 * time.Second)
	for len(seen) < 3 {
		select {
		case name := <-started:
			seen[name] = true
		case <-timeout:
			close(release)
			t.Fatalf("expected status, logs, and DNS probes to overlap concurrently, only saw %v", seen)
		}
	}
	close(release)

	if err := <-errCh; err != nil {
		t.Fatalf("runDoctorCmd error: %v", err)
	}
	if got := loadCalls.Load(); got != 1 {
		t.Fatalf("loadConfigFn calls = %d, want 1", got)
	}
	text := out.String()
	for _, want := range []string{"udp://127.0.0.1:5353", "[OK]", "93.184.216.34", "daemon started"} {
		if !strings.Contains(text, want) {
			t.Fatalf("doctor output missing %q:\n%s", want, text)
		}
	}
}

func TestRunDoctorCmd_ConfigFileOverride(t *testing.T) {
	resetDoctorSeams(t)

	appDir := t.TempDir()
	customCfgPath := filepath.Join(t.TempDir(), "custom.toml")
	configFile = customCfgPath
	doctorJSONFlag = false
	doctorExport = false
	doctorOutput = ""
	doctorTimeout = 2

	getAppDataDirFn = func() (string, error) { return appDir, nil }
	loadConfigFn = func(path string) (*config.Config, error) {
		if path == customCfgPath {
			return &config.Config{
				CheckHostname: "strict",
				DNS:           config.DNSConfig{Nameserver: []string{"https://custom.dns.test/dns-query"}},
			}, nil
		}
		return &config.Config{
			CheckHostname: "loose",
			Server:        config.ServerConfig{Port: 7654},
		}, nil
	}
	inspectTrustFn = func(cp string) sysproxy.TrustReport { return sysproxy.TrustReport{CertPath: cp} }
	systemProxyStatusFn = func() sysproxy.ProxyStatus {
		return sysproxy.ProxyStatus{Enabled: false, Mode: sysproxy.ProxyModeNone}
	}
	serviceStatusFn = func() (bool, bool, string) { return false, false, "" }
	probeProxyPortFn = func(port int) portProbe { return portProbe{} }
	readTailLinesFn = func(string, int) []string { return nil }

	var gotDNSNameservers []string
	probeDNSFn = func(ctx context.Context, cfg *config.Config, opts diag.Options) diag.DNSProbeSummary {
		gotDNSNameservers = append([]string(nil), cfg.DNS.Nameserver...)
		return diag.DNSProbeSummary{ProbeHost: "github.com", Results: []diag.DNSProbeResult{}}
	}

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	cmd.SetContext(context.Background())

	if err := runDoctorCmd(cmd, nil); err != nil {
		t.Fatalf("runDoctorCmd error: %v", err)
	}
	if len(gotDNSNameservers) != 1 || gotDNSNameservers[0] != "https://custom.dns.test/dns-query" {
		t.Fatalf("probeDNSFn received nameservers %v, want custom override", gotDNSNameservers)
	}
	if !strings.Contains(out.String(), "CheckHostname:  strict") {
		t.Fatalf("expected custom config CheckHostname=strict in report:\n%s", out.String())
	}
}

func BenchmarkRunDoctorCmd(b *testing.B) {
	resetDoctorSeams(b)

	appDir := b.TempDir()
	configFile = ""
	doctorJSONFlag = false
	doctorExport = false
	doctorOutput = ""
	doctorTimeout = 2

	const stageDelay = 20 * time.Millisecond

	getAppDataDirFn = func() (string, error) { return appDir, nil }
	loadConfigFn = func(path string) (*config.Config, error) {
		return &config.Config{
			Server: config.ServerConfig{Address: "127.0.0.1", Port: 7654},
			Log:    config.LogConfig{File: filepath.Join(appDir, "snirect.log")},
		}, nil
	}
	inspectTrustFn = func(cp string) sysproxy.TrustReport {
		time.Sleep(stageDelay)
		return sysproxy.TrustReport{CertPath: cp, CertExists: true}
	}
	systemProxyStatusFn = func() sysproxy.ProxyStatus {
		return sysproxy.ProxyStatus{Enabled: true, Mode: sysproxy.ProxyModeGlobal}
	}
	serviceStatusFn = func() (bool, bool, string) { return true, true, "active" }
	probeProxyPortFn = func(port int) portProbe { return portProbe{occupied: true, owner: "snirect"} }
	readTailLinesFn = func(path string, maxLines int) []string {
		time.Sleep(stageDelay)
		return []string{"[INFO] ok"}
	}
	probeDNSFn = func(ctx context.Context, cfg *config.Config, opts diag.Options) diag.DNSProbeSummary {
		time.Sleep(stageDelay)
		return diag.DNSProbeSummary{ProbeHost: "github.com", OK: true, Results: []diag.DNSProbeResult{}}
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		cmd.SetContext(context.Background())
		if err := runDoctorCmd(cmd, nil); err != nil {
			b.Fatalf("runDoctorCmd error: %v", err)
		}
	}
}

func BenchmarkReadTailLines_10MiB(b *testing.B) {
	p, _ := writeLargeLogFile(b, b.TempDir(), 10*1024*1024)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		lines := readTailLines(p, 100)
		if len(lines) != 100 {
			b.Fatalf("got %d lines, want 100", len(lines))
		}
	}
}
