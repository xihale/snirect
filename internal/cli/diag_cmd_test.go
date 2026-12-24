package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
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

func startCLIFakeTLSServer(t *testing.T, dnsNames []string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	return host, port
}

func startCLIFakeHTTPConnectProxy(t *testing.T, wantUser, wantPass string) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer func() { _ = client.Close() }()
				br := bufio.NewReader(client)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					_, _ = io.WriteString(client, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
					return
				}
				if req.Header.Get("Proxy-Authorization") != wantAuth {
					_, _ = io.WriteString(client, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}
				hits.Add(1)
				target, err := net.DialTimeout("tcp", req.Host, 5*time.Second)
				if err != nil {
					_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer func() { _ = target.Close() }()
				_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(target, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(client, target); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), &hits
}

func TestTestCmd_LayeredRulesExcludedAndUpstreamProxy(t *testing.T) {
	resetCLISeams(t)
	origJSON := testJSONFlag
	origTimeout := testTimeoutSec
	origPort := testPortFlag
	t.Cleanup(func() {
		testJSONFlag = origJSON
		testTimeoutSec = origTimeout
		testPortFlag = origPort
	})

	_, tlsPort := startCLIFakeTLSServer(t, []string{"sni.custom.test", "excluded.test"})
	dnsAddr := startCLIMockDNS(t, "127.0.0.1")

	user := strings.Join([]string{"cli", "user"}, "_")
	pass := strings.Join([]string{"cli", "secret"}, "_")
	proxyAddr, proxyHits := startCLIFakeHTTPConnectProxy(t, user, pass)

	appDir := t.TempDir()
	cachePath := filepath.Join(appDir, "rules_upstream.json")
	customPath := filepath.Join(appDir, "custom.toml")
	if err := os.WriteFile(cachePath, []byte(`[[["cached.test"], "sni.custom.test", "127.0.0.1"]]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customPath, []byte(`
exclude = ["excluded.test"]
[hosts]
"custom.test" = "127.0.0.1"
[alter_hostname]
"custom.test" = "sni.custom.test"
`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		CheckHostname: "off",
		DNS:           config.DNSConfig{Nameserver: []string{"udp://" + dnsAddr}},
		Server: config.ServerConfig{
			Upstream: config.UpstreamConfig{
				URL: "http://" + user + ":" + pass + "@" + proxyAddr,
			},
		},
		Rules: config.RulesConfig{
			CacheFile:  "rules_upstream.json",
			CustomFile: "custom.toml",
		},
	}
	loadAppConfigFn = func() (*config.Config, string, error) {
		return cfg, appDir, nil
	}

	// 1. Custom rule + upstream proxy in JSON mode
	testJSONFlag = true
	testTimeoutSec = 3
	testPortFlag = 0
	var out, errBuf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	cmd.SetErr(&errBuf)
	cmd.SetContext(context.Background())

	if err := runTestCmd(cmd, []string{"custom.test:" + tlsPort}); err != nil {
		t.Fatalf("runTestCmd(custom.test) error = %v\nout=%s\nerr=%s", err, out.String(), errBuf.String())
	}
	if proxyHits.Load() == 0 {
		t.Fatalf("expected upstream proxy to be hit by snirect test")
	}
	for _, secret := range []string{user, pass} {
		if strings.Contains(out.String(), secret) {
			t.Fatalf("snirect test output leaked credential %q:\n%s", secret, out.String())
		}
	}
	var res diag.HostTestResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal test JSON: %v", err)
	}
	if !res.OK || res.RuleHost != "127.0.0.1" || res.EffectiveSNI != "sni.custom.test" || res.RuleLayer != "custom" {
		t.Fatalf("unexpected custom HostTestResult: %+v", res)
	}
	if res.OutboundRoute != "upstream:http://***@"+proxyAddr {
		t.Fatalf("OutboundRoute = %q, want redacted upstream", res.OutboundRoute)
	}

	// 2. Upstream cache rule
	out.Reset()
	if err := runTestCmd(cmd, []string{"cached.test:" + tlsPort}); err != nil {
		t.Fatalf("runTestCmd(cached.test) error = %v", err)
	}
	res = diag.HostTestResult{}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal cached test JSON: %v", err)
	}
	if !res.OK || res.RuleLayer != "upstream" || res.EffectiveSNI != "sni.custom.test" {
		t.Fatalf("unexpected upstream-cache HostTestResult: %+v", res)
	}

	// 3. Excluded host in text mode
	testJSONFlag = false
	out.Reset()
	if err := runTestCmd(cmd, []string{"excluded.test:" + tlsPort}); err != nil {
		t.Fatalf("runTestCmd(excluded.test) error = %v", err)
	}
	textOut := out.String()
	if !strings.Contains(textOut, "excluded (pattern=excluded.test)") {
		t.Fatalf("expected excluded detail in Stage 1 output:\n%s", textOut)
	}
	if !strings.Contains(textOut, "upstream:http://***@"+proxyAddr) {
		t.Fatalf("expected redacted upstream route in Stage 3 output:\n%s", textOut)
	}
}

func TestDoctorCmd_ResolvedLogsServiceFallbackAndReportFields(t *testing.T) {
	resetLogSeams(t)
	origJSON := doctorJSONFlag
	origExport := doctorExport
	origOutput := doctorOutput
	origTimeout := doctorTimeout
	t.Cleanup(func() {
		doctorJSONFlag = origJSON
		doctorExport = origExport
		doctorOutput = origOutput
		doctorTimeout = origTimeout
	})

	dnsAddr := startCLIMockDNS(t, "93.184.216.34")
	user := strings.Join([]string{"doc", "user"}, "_")
	pass := strings.Join([]string{"doc", "pass"}, "_")

	appDir := t.TempDir()
	workDir := t.TempDir()
	t.Chdir(workDir) // Run doctor from outside appDir

	relLogPath := filepath.Join(appDir, "logs", "snirect.log")
	if err := os.MkdirAll(filepath.Dir(relLogPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(relLogPath, []byte("2026-01-01 [INFO] relative-log-entry host=private.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "rules_upstream.json"), []byte(`[[["u.test"], "", "1.1.1.1"]]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "custom.toml"), []byte("exclude = [\"ex.test\"]\n[hosts]\n\"c.test\" = \"9.9.9.9\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	inspectTrustFn = func(certPath string) sysproxy.TrustReport {
		return sysproxy.TrustReport{CertExists: true}
	}

	runDoctor := func(cfg *config.Config, asJSON bool) string {
		t.Helper()
		loadAppConfigFn = func() (*config.Config, string, error) {
			return cfg, appDir, nil
		}
		doctorJSONFlag = asJSON
		doctorExport = false
		doctorOutput = ""
		doctorTimeout = 2

		var out, errBuf bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		cmd.SetErr(&errBuf)
		cmd.SetContext(context.Background())
		if err := runDoctorCmd(cmd, nil); err != nil {
			t.Fatalf("runDoctorCmd error = %v (stderr=%s)", err, errBuf.String())
		}
		return out.String()
	}

	t.Run("relative logfile resolved against appDir + metadata in text and JSON", func(t *testing.T) {
		cfg := &config.Config{
			CheckHostname: "loose",
			DNS:           config.DNSConfig{Nameserver: []string{"udp://" + dnsAddr}},
			Log:           config.LogConfig{File: "logs/snirect.log"},
			Server: config.ServerConfig{
				Address:   "127.0.0.1",
				Port:      7654,
				ProxyMode: config.ProxyModeGlobal,
				Upstream: config.UpstreamConfig{
					URL: "http://" + user + ":" + pass + "@127.0.0.1:8080",
				},
			},
			Rules: config.RulesConfig{
				CustomFile: "custom.toml",
				CacheFile:  "rules_upstream.json",
			},
		}

		textOut := runDoctor(cfg, false)
		for _, want := range []string{
			"Proxy Mode:     global",
			"Upstream Proxy: http://***@127.0.0.1:8080",
			"Rule Layers:    built-in, upstream, custom, excluded",
			"Custom Rules:   true",
			"Rules Cache:    present",
			"Rule Excludes:  1",
			"relative-log-entry",
		} {
			if !strings.Contains(textOut, want) {
				t.Errorf("doctor text report missing %q:\n%s", want, textOut)
			}
		}
		for _, secret := range []string{user, pass, "private.test"} {
			if strings.Contains(textOut, secret) {
				t.Errorf("doctor text report leaked %q:\n%s", secret, textOut)
			}
		}

		jsonOut := runDoctor(cfg, true)
		var report diag.DiagnosticReport
		if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
			t.Fatalf("unmarshal doctor JSON: %v", err)
		}
		if report.Config.ProxyMode != "global" {
			t.Errorf("JSON proxy_mode = %q, want global", report.Config.ProxyMode)
		}
		if report.Config.Upstream != "http://***@127.0.0.1:8080" {
			t.Errorf("JSON upstream = %q", report.Config.Upstream)
		}
		if report.Config.RuleLayers == nil || !report.Config.RuleLayers.CustomFileConfigured || report.Config.RuleLayers.CacheFileStatus != "present" || report.Config.RuleLayers.ExcludeCount != 1 {
			t.Errorf("unexpected JSON rule_layers: %+v", report.Config.RuleLayers)
		}
		if len(report.RecentLogs) != 1 || !strings.Contains(report.RecentLogs[0], "relative-log-entry") {
			t.Errorf("unexpected JSON recent_logs: %v", report.RecentLogs)
		}
	})

	t.Run("macOS and Windows default service log fallback when logfile is empty", func(t *testing.T) {
		for _, goos := range []string{"darwin", "windows"} {
			t.Run(goos, func(t *testing.T) {
				svcLog := filepath.Join(t.TempDir(), goos+"-service.log")
				if err := os.WriteFile(svcLog, []byte("2026-01-01 [INFO] "+goos+"-svc-log-line\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				cliGOOS = func() string { return goos }
				defaultServiceLogPathFn = func() (string, error) { return svcLog, nil }

				cfg := &config.Config{
					DNS: config.DNSConfig{Nameserver: []string{"udp://" + dnsAddr}},
				}
				jsonOut := runDoctor(cfg, true)
				var report diag.DiagnosticReport
				if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
					t.Fatalf("unmarshal doctor JSON: %v", err)
				}
				if len(report.RecentLogs) != 1 || !strings.Contains(report.RecentLogs[0], goos+"-svc-log-line") {
					t.Fatalf("expected %s service log line, got %v", goos, report.RecentLogs)
				}
			})
		}
	})

	t.Run("Linux journalctl fallback captures bounded output and tolerates failure", func(t *testing.T) {
		cliGOOS = func() string { return "linux" }
		cfg := &config.Config{
			DNS: config.DNSConfig{Nameserver: []string{"udp://" + dnsAddr}},
		}

		// Success case
		runJournalctlFn = func(ctx context.Context, lines int, follow bool, out, errOut io.Writer) error {
			if follow {
				t.Errorf("doctor must not invoke journalctl with follow=true")
			}
			_, _ = io.WriteString(out, "2026-01-01 [INFO] journald-line-1\n2026-01-01 [INFO] journald-line-2\n")
			return nil
		}
		jsonOut := runDoctor(cfg, true)
		var report diag.DiagnosticReport
		if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
			t.Fatalf("unmarshal doctor JSON: %v", err)
		}
		if len(report.RecentLogs) != 2 || !strings.Contains(report.RecentLogs[1], "journald-line-2") {
			t.Fatalf("expected journald log lines, got %v", report.RecentLogs)
		}

		// Failure case: journalctl missing/failing must not fail doctor
		runJournalctlFn = func(ctx context.Context, lines int, follow bool, out, errOut io.Writer) error {
			return errors.New("journalctl not found")
		}
		jsonOut = runDoctor(cfg, true)
		report = diag.DiagnosticReport{}
		if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
			t.Fatalf("unmarshal doctor JSON on journalctl error: %v", err)
		}
		if len(report.RecentLogs) != 0 {
			t.Fatalf("expected empty recent_logs when journalctl fails, got %v", report.RecentLogs)
		}
	})
}
