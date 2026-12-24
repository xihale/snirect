package core

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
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

func TestAndroidDiagTestHost_UsesLayeredRules(t *testing.T) {
	dir := t.TempDir()
	appState.mu.Lock()
	origDir := appState.dataDir
	appState.mu.Unlock()
	t.Cleanup(func() { SetDataDir(origDir) })
	SetDataDir(dir)

	// 1. Write cached upstream rules snapshot.
	upstreamJSON := `[[["upstream-diag.test"], "front.upstream.test", ""]]`
	if err := os.WriteFile(filepath.Join(dir, mobilebridge.UpstreamCacheFilename), []byte(upstreamJSON), 0o600); err != nil {
		t.Fatalf("write upstream cache: %v", err)
	}

	sinkDNS := startAndroidTestDNS(t, "0.0.0.0")
	baseCfg := func(extra string) string {
		if extra == "" {
			return `{"nameservers":["udp://` + sinkDNS + `"],"check_hostname":true}`
		}
		return `{"nameservers":["udp://` + sinkDNS + `"],"check_hostname":true,` + extra + `}`
	}

	// Upstream cached rule should be reflected in StageRules (effective SNI).
	rawUpstream := TestHost("upstream-diag.test", baseCfg(""))
	var resUpstream diag.HostTestResult
	if err := json.Unmarshal([]byte(rawUpstream), &resUpstream); err != nil {
		t.Fatalf("unmarshal upstream TestHost: %v", err)
	}
	if resUpstream.EffectiveSNI != "front.upstream.test" || resUpstream.SNIAction != "altered" {
		t.Fatalf("expected upstream rule to apply, got sni=%q action=%q stages=%+v", resUpstream.EffectiveSNI, resUpstream.SNIAction, resUpstream.Stages)
	}

	// 2. Inline custom_rules_json should override SNI.
	customJSON := `"custom_rules_json":"{\"alter_hostname\":{\"custom-diag.test\":\"front.custom.test\"}}"`
	rawCustom := TestHost("custom-diag.test", baseCfg(customJSON))
	var resCustom diag.HostTestResult
	if err := json.Unmarshal([]byte(rawCustom), &resCustom); err != nil {
		t.Fatalf("unmarshal custom TestHost: %v", err)
	}
	if resCustom.EffectiveSNI != "front.custom.test" || resCustom.SNIAction != "altered" {
		t.Fatalf("expected custom overlay rule to apply, got sni=%q action=%q", resCustom.EffectiveSNI, resCustom.SNIAction)
	}

	// 3. exclude_domains should suppress upstream rule for upstream-diag.test.
	rawExcluded := TestHost("upstream-diag.test", baseCfg(`"exclude_domains":["upstream-diag.test"]`))
	var resExcluded diag.HostTestResult
	if err := json.Unmarshal([]byte(rawExcluded), &resExcluded); err != nil {
		t.Fatalf("unmarshal excluded TestHost: %v", err)
	}
	if resExcluded.EffectiveSNI == "front.upstream.test" || resExcluded.SNIAction != "unchanged" {
		t.Fatalf("expected excluded domain to bypass upstream rule, got sni=%q action=%q", resExcluded.EffectiveSNI, resExcluded.SNIAction)
	}

	// 4. Invalid custom_rules_json should fail StageRules cleanly.
	rawInvalid := TestHost("upstream-diag.test", baseCfg(`"custom_rules_json":"{bad json"`))
	var resInvalid diag.HostTestResult
	if err := json.Unmarshal([]byte(rawInvalid), &resInvalid); err != nil {
		t.Fatalf("unmarshal invalid TestHost: %v", err)
	}
	if resInvalid.OK || len(resInvalid.Stages) != 4 || resInvalid.Stages[0].OK || !strings.Contains(resInvalid.Stages[0].Error, "failed to load rules") {
		t.Fatalf("expected StageRules error for invalid custom_rules_json, got %+v", resInvalid)
	}
}

func TestAndroidDiagTestHostReflectsLayeredAndReloadedRules(t *testing.T) {
	sinkDNS := startAndroidTestDNS(t, "0.0.0.0")
	dir := t.TempDir()

	appState.mu.Lock()
	origDir := appState.dataDir
	origEngine := appState.engine
	origCustomPath := appState.customRulesPath
	origCustomJSON := appState.customRulesJSON
	origExcludes := appState.excludeDomains
	appState.mu.Unlock()
	t.Cleanup(func() {
		appState.mu.Lock()
		appState.dataDir = origDir
		appState.engine = origEngine
		appState.customRulesPath = origCustomPath
		appState.customRulesJSON = origCustomJSON
		appState.excludeDomains = origExcludes
		appState.mu.Unlock()
	})
	SetDataDir(dir)

	// Disconnected mode: custom rules in config JSON are reflected in StageRules.
	cfgJSON := `{"nameservers":["udp://` + sinkDNS + `"],"custom_rules_json":"{\"alter_hostname\":{\"custom.diag.test\":\"front.diag.test\"}}"}`
	raw := TestHost("custom.diag.test", cfgJSON)
	var res diag.HostTestResult
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("unmarshal TestHost: %v", err)
	}
	if res.SNIAction != "altered" || res.EffectiveSNI != "front.diag.test" {
		t.Fatalf("disconnected TestHost SNI = (%q, %q), want (altered, front.diag.test)", res.SNIAction, res.EffectiveSNI)
	}

	// Connected mode: hot-reloaded active engine rules are reflected immediately.
	activeRules, err := loadAndroidRules(&Config{})
	if err != nil {
		t.Fatalf("loadAndroidRules: %v", err)
	}
	appState.mu.Lock()
	appState.engine.rules = activeRules
	appState.mu.Unlock()

	if err := ReloadRules(`{"custom_rules_json":"{\"alter_hostname\":{\"live.diag.test\":\"\"}}","exclude_domains":["github.com"]}`); err != nil {
		t.Fatalf("ReloadRules: %v", err)
	}

	baseCfg := `{"nameservers":["udp://` + sinkDNS + `"]}`
	rawLive := TestHost("live.diag.test", baseCfg)
	var liveRes diag.HostTestResult
	if err := json.Unmarshal([]byte(rawLive), &liveRes); err != nil {
		t.Fatalf("unmarshal live TestHost: %v", err)
	}
	if liveRes.SNIAction != "stripped" || liveRes.EffectiveSNI != "" {
		t.Fatalf("connected TestHost live strip SNI = (%q, %q), want (stripped, \"\")", liveRes.SNIAction, liveRes.EffectiveSNI)
	}

	rawExcluded := TestHost("github.com", baseCfg)
	var excludedRes diag.HostTestResult
	if err := json.Unmarshal([]byte(rawExcluded), &excludedRes); err != nil {
		t.Fatalf("unmarshal excluded TestHost: %v", err)
	}
	if excludedRes.SNIAction != "unchanged" {
		t.Fatalf("connected TestHost excluded domain SNIAction = %q, want unchanged", excludedRes.SNIAction)
	}
}
