package mobilebridge

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
	coreconfig "github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
)

func startTestDNS(t *testing.T, answerIP string) string {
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

func TestMarshalJSONFallback(t *testing.T) {
	if got := MarshalJSON(map[string]bool{"ok": true}); got != `{"ok":true}` {
		t.Fatalf("MarshalJSON valid = %s", got)
	}
	if got := MarshalJSON(make(chan int)); got != `{"ok":false,"error":"json marshal failed"}` {
		t.Fatalf("MarshalJSON fallback = %s", got)
	}
}

func TestInvalidConfigResponses(t *testing.T) {
	cfgErr := errors.New("unexpected EOF")

	rawProbe := ProbeDNSJSON(context.Background(), nil, cfgErr, "invalid config JSON: ", nil)
	var probeResp struct {
		ProbeHost string                `json:"probe_host"`
		OK        bool                  `json:"ok"`
		Results   []diag.DNSProbeResult `json:"results"`
		Error     string                `json:"error"`
	}
	if err := json.Unmarshal([]byte(rawProbe), &probeResp); err != nil {
		t.Fatalf("unmarshal ProbeDNSJSON error: %v", err)
	}
	if probeResp.OK || probeResp.ProbeHost != diag.DefaultProbeHost || probeResp.Error != "invalid config JSON: unexpected EOF" || probeResp.Results == nil {
		t.Fatalf("unexpected ProbeDNS invalid-config response: %+v", probeResp)
	}

	rawHost := TestHostJSON(context.Background(), "  example.com  ", nil, cfgErr, "", nil)
	var hostResp diag.HostTestResult
	if err := json.Unmarshal([]byte(rawHost), &hostResp); err != nil {
		t.Fatalf("unmarshal TestHostJSON error: %v", err)
	}
	if hostResp.OK || hostResp.Host != "example.com" || hostResp.Port != "443" || len(hostResp.Stages) != 4 {
		t.Fatalf("unexpected TestHost invalid-config response: %+v", hostResp)
	}
	if hostResp.Stages[0].Name != diag.StageRules || hostResp.Stages[0].Category != diag.CategoryInvalidInput || hostResp.Stages[0].Error != "unexpected EOF" {
		t.Fatalf("unexpected StageRules result: %+v", hostResp.Stages[0])
	}
	if !hostResp.Stages[1].Skipped || !hostResp.Stages[2].Skipped || !hostResp.Stages[3].Skipped {
		t.Fatalf("expected remaining stages skipped: %+v", hostResp.Stages)
	}
}

func TestProbeTestAndExportDiagnosticsJSON(t *testing.T) {
	dnsAddr := startTestDNS(t, "93.184.216.34")
	cfg := coreconfig.PreparsedDefaultConfig
	cfg.DNS.Nameserver = []string{"udp://" + dnsAddr}
	cfg.IPv6 = false

	rawProbe := ProbeDNSJSON(context.Background(), &cfg, nil, "", nil)
	var probe diag.DNSProbeSummary
	if err := json.Unmarshal([]byte(rawProbe), &probe); err != nil {
		t.Fatalf("unmarshal ProbeDNSJSON: %v", err)
	}
	if !probe.OK || len(probe.Results) != 1 || !probe.Results[0].OK {
		t.Fatalf("unexpected ProbeDNSJSON result: %+v", probe)
	}

	sinkAddr := startTestDNS(t, "0.0.0.0")
	sinkCfg := coreconfig.PreparsedDefaultConfig
	sinkCfg.DNS.Nameserver = []string{"udp://" + sinkAddr}
	rawHost := TestHostJSON(context.Background(), "sinkhole.mobile.test", &sinkCfg, nil, "", nil)
	var hostRes diag.HostTestResult
	if err := json.Unmarshal([]byte(rawHost), &hostRes); err != nil {
		t.Fatalf("unmarshal TestHostJSON: %v", err)
	}
	if hostRes.OK || len(hostRes.Stages) != 4 || hostRes.Stages[1].Category != diag.CategorySinkholeIP {
		t.Fatalf("unexpected TestHostJSON result: %+v", hostRes)
	}

	rawExport := ExportDiagnosticsJSON(context.Background(), &cfg, errors.New("bad config"), diag.ReportInput{
		AppVersion:    "1.2.3",
		Platform:      "ios",
		ServiceStatus: "running",
		Trust:         diag.TrustSummary{CertExists: true, Status: "trusted"},
		RecentLogs:    []string{"[INFO] X-Snirect-Token: top-secret-123"},
		DNSProbes:     &diag.DNSProbeSummary{ProbeHost: diag.DefaultProbeHost, OK: true},
	}, nil)
	var exp DiagnosticExportResponse
	if err := json.Unmarshal([]byte(rawExport), &exp); err != nil {
		t.Fatalf("unmarshal ExportDiagnosticsJSON: %v", err)
	}
	if !exp.OK || exp.Report.Platform != "ios" || exp.Report.Config.ConfigStatus != "error: bad config" || exp.Text == "" {
		t.Fatalf("unexpected ExportDiagnosticsJSON response: %+v", exp)
	}
	if strings.Contains(exp.Text, "top-secret-123") || strings.Contains(rawExport, "top-secret-123") {
		t.Fatal("ExportDiagnosticsJSON leaked secret token")
	}
}
