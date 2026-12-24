package main

import (
	"encoding/json"
	"net"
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
	rawExport := eng.exportDiagnostics(cfgJSON, "trusted", "1.0.0-ios")
	var exp mobilebridge.DiagnosticExportResponse
	if err := json.Unmarshal([]byte(rawExport), &exp); err != nil {
		t.Fatalf("unmarshal exportDiagnostics: %v (raw=%s)", err, rawExport)
	}
	if !exp.OK || exp.Report.Platform != "ios" || exp.Report.Trust.Status != "trusted" {
		t.Fatalf("unexpected exportDiagnostics response: %+v", exp)
	}
	for _, secret := range []string{"ios-secret-42", "secret.example.com", "/Users/alice"} {
		if strings.Contains(exp.Text, secret) || strings.Contains(rawExport, secret) {
			t.Errorf("exportDiagnostics leaked %q", secret)
		}
	}
}
