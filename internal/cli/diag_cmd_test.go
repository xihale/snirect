package cli

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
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
