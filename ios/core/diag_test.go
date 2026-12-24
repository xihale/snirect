package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
	"github.com/xihale/snirect/internal/diag"
	"github.com/xihale/snirect/internal/mobilebridge"
)

func startIOSTestDNS(t *testing.T, answerIP string) string {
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

func TestIOSDiagBridgeContracts(t *testing.T) {
	eng := &coreEngine{}
	setTestDataDir(t, eng)

	dnsAddr := startIOSTestDNS(t, "93.184.216.34")
	cfgJSON := `{"nameservers":["udp://` + dnsAddr + `"],"check_hostname":"loose","ipv6":false}`

	// 1. probeDNS
	rawProbe := eng.probeDNS(cfgJSON)
	var probe diag.DNSProbeSummary
	if err := json.Unmarshal([]byte(rawProbe), &probe); err != nil {
		t.Fatalf("unmarshal probeDNS: %v (raw=%s)", err, rawProbe)
	}
	if !probe.OK || len(probe.Results) != 1 || !probe.Results[0].OK {
		t.Fatalf("unexpected probeDNS result: %+v", probe)
	}

	// 2. testHost (sinkhole IP)
	sinkAddr := startIOSTestDNS(t, "0.0.0.0")
	sinkCfg := `{"nameservers":["udp://` + sinkAddr + `"]}`
	rawTest := eng.testHost("sinkhole.example.test", sinkCfg)
	var hostRes diag.HostTestResult
	if err := json.Unmarshal([]byte(rawTest), &hostRes); err != nil {
		t.Fatalf("unmarshal testHost: %v (raw=%s)", err, rawTest)
	}
	if hostRes.OK || len(hostRes.Stages) != 4 || hostRes.Stages[1].Category != diag.CategorySinkholeIP {
		t.Fatalf("unexpected testHost result: %+v", hostRes)
	}

	// 3. exportDiagnostics redacts secrets and logs
	globalLogSink.appendLine("[INFO] X-Snirect-Token: ios-secret-42 host=secret.example.com /Users/alice/snirect")
	rawExport := eng.exportDiagnostics(cfgJSON, "trusted", "1.0.0-ios", "")
	var exp mobilebridge.DiagnosticExportResponse
	if err := json.Unmarshal([]byte(rawExport), &exp); err != nil {
		t.Fatalf("unmarshal exportDiagnostics: %v (raw=%s)", err, rawExport)
	}
	if !exp.OK || exp.Report.Platform != "ios" || exp.Report.Trust.Status != "trusted" {
		t.Fatalf("unexpected exportDiagnostics response: %+v", exp)
	}
	if exp.Report.Config.ServiceStatus != "stopped" {
		t.Fatalf("expected default service status 'stopped', got %q", exp.Report.Config.ServiceStatus)
	}
	for _, secret := range []string{"ios-secret-42", "secret.example.com", "/Users/alice"} {
		if strings.Contains(exp.Text, secret) || strings.Contains(rawExport, secret) {
			t.Errorf("exportDiagnostics leaked %q", secret)
		}
	}
}

func TestExportDiagnostics_OverridesStatusAndRedactsLogs(t *testing.T) {
	eng := &coreEngine{}
	setTestDataDir(t, eng)
	eng.clearLogs()

	dnsAddr := startIOSTestDNS(t, "93.184.216.34")
	cfgJSON := `{"nameservers":["udp://` + dnsAddr + `"],"check_hostname":"loose","ipv6":false}`

	optsJSON, err := json.Marshal(iosDiagnosticExportOptions{
		ServiceStatus: "running",
		RecentLogs: []string{
			"[INFO] tunnel proxy started on 127.0.0.1:49152",
			"[INFO] CONNECT private.example.org:443 host=private.example.org https://private.example.org/secret?a=1",
			"[WARN] X-Snirect-Token: super-secret-token /Users/bob/snirect/ca.key",
			"-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8=\n-----END PRIVATE KEY-----",
		},
	})
	if err != nil {
		t.Fatalf("marshal options: %v", err)
	}

	rawExport := eng.exportDiagnostics(cfgJSON, "trusted", "1.2.3-ios", string(optsJSON))
	var exp mobilebridge.DiagnosticExportResponse
	if err := json.Unmarshal([]byte(rawExport), &exp); err != nil {
		t.Fatalf("unmarshal exportDiagnostics: %v (raw=%s)", err, rawExport)
	}
	if !exp.OK {
		t.Fatalf("expected ok=true, got %+v", exp)
	}
	if exp.Report.Config.ServiceStatus != "running" {
		t.Fatalf("expected overridden service status 'running', got %q", exp.Report.Config.ServiceStatus)
	}
	if !strings.Contains(exp.Text, "Service:        running") {
		t.Errorf("expected formatted text to contain 'Service:        running', got:\n%s", exp.Text)
	}
	if len(exp.Report.RecentLogs) != 4 {
		t.Fatalf("expected 4 overridden log lines, got %d: %v", len(exp.Report.RecentLogs), exp.Report.RecentLogs)
	}
	if !strings.Contains(exp.Text, "tunnel proxy started on 127.0.0.1:49152") {
		t.Errorf("expected tunnel log line in report text, got:\n%s", exp.Text)
	}
	for _, secret := range []string{
		"private.example.org",
		"https://private.example.org",
		"super-secret-token",
		"/Users/bob",
		"MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8=",
	} {
		if strings.Contains(exp.Text, secret) || strings.Contains(rawExport, secret) {
			t.Errorf("exportDiagnostics leaked %q", secret)
		}
	}
}

func TestExportDiagnostics_FallbackToTunnelLogWhenRingBufferEmpty(t *testing.T) {
	eng := &coreEngine{}
	dir := setTestDataDir(t, eng)
	eng.clearLogs()

	var lines []string
	for i := 1; i <= 120; i++ {
		lines = append(lines, fmt.Sprintf("[INFO] fallback-line-%03d host=secret-%03d.example.com", i, i))
	}
	logPath := filepath.Join(dir, iosTunnelLogName)
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write tunnel.log: %v", err)
	}

	dnsAddr := startIOSTestDNS(t, "93.184.216.34")
	cfgJSON := `{"nameservers":["udp://` + dnsAddr + `"],"check_hostname":"loose","ipv6":false}`

	rawExport := eng.exportDiagnostics(cfgJSON, "not_found", "1.2.3-ios", "")
	var exp mobilebridge.DiagnosticExportResponse
	if err := json.Unmarshal([]byte(rawExport), &exp); err != nil {
		t.Fatalf("unmarshal exportDiagnostics: %v (raw=%s)", err, rawExport)
	}
	if !exp.OK {
		t.Fatalf("expected ok=true, got %+v", exp)
	}
	if exp.Report.Config.ServiceStatus != "stopped" {
		t.Fatalf("expected service status 'stopped', got %q", exp.Report.Config.ServiceStatus)
	}
	if exp.Report.Trust.Status != "not_found" {
		t.Fatalf("expected trust status 'not_found', got %q", exp.Report.Trust.Status)
	}
	if len(exp.Report.RecentLogs) != iosDiagMaxLogLines {
		t.Fatalf("expected %d fallback lines from tunnel.log, got %d", iosDiagMaxLogLines, len(exp.Report.RecentLogs))
	}
	if !strings.Contains(exp.Report.RecentLogs[0], "fallback-line-021") {
		t.Errorf("expected first retained line to be fallback-line-021, got %q", exp.Report.RecentLogs[0])
	}
	if !strings.Contains(exp.Report.RecentLogs[len(exp.Report.RecentLogs)-1], "fallback-line-120") {
		t.Errorf("expected last retained line to be fallback-line-120, got %q", exp.Report.RecentLogs[len(exp.Report.RecentLogs)-1])
	}
	if strings.Contains(exp.Text, "secret-120.example.com") || strings.Contains(rawExport, "secret-120.example.com") {
		t.Errorf("exportDiagnostics leaked host from tunnel.log fallback")
	}
}

func TestExportDiagnostics_PreservesLocalRunningStateWhenOverridesAbsent(t *testing.T) {
	eng := &coreEngine{running: true}
	setTestDataDir(t, eng)
	eng.clearLogs()

	dnsAddr := startIOSTestDNS(t, "93.184.216.34")
	cfgJSON := `{"nameservers":["udp://` + dnsAddr + `"],"check_hostname":"loose","ipv6":false}`

	rawExport := eng.exportDiagnostics(cfgJSON, "untrusted", "1.2.3-ios", "{}")
	var exp mobilebridge.DiagnosticExportResponse
	if err := json.Unmarshal([]byte(rawExport), &exp); err != nil {
		t.Fatalf("unmarshal exportDiagnostics: %v (raw=%s)", err, rawExport)
	}
	if !exp.OK {
		t.Fatalf("expected ok=true, got %+v", exp)
	}
	if exp.Report.Config.ServiceStatus != "running" {
		t.Fatalf("expected local running state 'running', got %q", exp.Report.Config.ServiceStatus)
	}
}
