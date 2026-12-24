package core

import (
	"encoding/json"
	"net"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
	"github.com/xihale/snirect/internal/diag"
	"github.com/xihale/snirect/internal/mobilebridge"
)

func startAndroidTestDNS(t *testing.T, answerIP string) string {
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

func TestAndroidDiagBridgeContracts(t *testing.T) {
	dnsAddr := startAndroidTestDNS(t, "93.184.216.34")
	cfgJSON := `{"nameservers":["udp://` + dnsAddr + `"],"check_hostname":true,"enable_ipv6":false}`

	// 1. ProbeDNS
	rawProbe := ProbeDNS(cfgJSON)
	var probe diag.DNSProbeSummary
	if err := json.Unmarshal([]byte(rawProbe), &probe); err != nil {
		t.Fatalf("unmarshal ProbeDNS: %v (raw=%s)", err, rawProbe)
	}
	if !probe.OK || len(probe.Results) != 1 || !probe.Results[0].OK {
		t.Fatalf("unexpected ProbeDNS result: %+v", probe)
	}

	// 2. TestHost (sinkhole case to keep test hermetic and fast)
	sinkDNS := startAndroidTestDNS(t, "0.0.0.0")
	sinkCfg := `{"nameservers":["udp://` + sinkDNS + `"],"check_hostname":true}`
	rawTest := TestHost("sinkhole.example.test", sinkCfg)
	var hostRes diag.HostTestResult
	if err := json.Unmarshal([]byte(rawTest), &hostRes); err != nil {
		t.Fatalf("unmarshal TestHost: %v (raw=%s)", err, rawTest)
	}
	if hostRes.OK || len(hostRes.Stages) != 4 || hostRes.Stages[1].Category != diag.CategorySinkholeIP {
		t.Fatalf("unexpected TestHost result: %+v", hostRes)
	}

	// 3. ExportDiagnostics redaction check
	rawExport := ExportDiagnostics(
		cfgJSON,
		true,
		"1.0.0-android",
		"[INFO] X-Snirect-Token: secret-token-999 host=private.example.com /home/alice/key",
	)
	var exp mobilebridge.DiagnosticExportResponse
	if err := json.Unmarshal([]byte(rawExport), &exp); err != nil {
		t.Fatalf("unmarshal ExportDiagnostics: %v (raw=%s)", err, rawExport)
	}
	if !exp.OK || exp.Report.Platform != "android" || exp.Report.AppVersion != "1.0.0-android" {
		t.Fatalf("unexpected ExportDiagnostics response: %+v", exp)
	}
	for _, secret := range []string{"secret-token-999", "private.example.com", "/home/alice"} {
		if strings.Contains(exp.Text, secret) || strings.Contains(rawExport, secret) {
			t.Errorf("ExportDiagnostics leaked %q", secret)
		}
	}
}
