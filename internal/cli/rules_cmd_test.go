package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	mdns "github.com/miekg/dns"
	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
	coredns "github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/update"
)

func startCountingMockDNS(t *testing.T, answerIP string) (string, *atomic.Int32) {
	t.Helper()
	var queries atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	srv := &mdns.Server{
		PacketConn: pc,
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
			queries.Add(1)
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
	return pc.LocalAddr().String(), &queries
}

func TestRulesMatchAndList_LayeredOutput(t *testing.T) {
	resetCLISeams(t)
	origProbe := rulesMatchProbe
	t.Cleanup(func() {
		rulesMatchProbe = origProbe
		rulesMatchCmd.SetOut(nil)
		rulesMatchCmd.SetErr(nil)
	})
	rulesMatchProbe = false

	dir := t.TempDir()
	cachePath := filepath.Join(dir, "rules_upstream.json")
	customPath := filepath.Join(dir, "custom.toml")

	if err := os.WriteFile(cachePath, []byte(`[[["upstream.example"], "front.upstream", "9.9.9.9"]]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customPath, []byte(`
exclude = ["excluded.github.com"]
[hosts]
"custom.example" = "8.8.4.4"
[alter_hostname]
"custom.example" = "sni.custom"
`), 0o600); err != nil {
		t.Fatal(err)
	}

	dnsAddr, dnsQueries := startCountingMockDNS(t, "198.51.100.77")
	cfg := &config.Config{
		DNS: config.DNSConfig{
			Nameserver: []string{"udp://" + dnsAddr},
		},
		Rules: config.RulesConfig{
			CacheFile:  "rules_upstream.json",
			CustomFile: "custom.toml",
		},
	}
	loadAppConfigFn = func() (*config.Config, string, error) {
		return cfg, dir, nil
	}

	execMatch := func(host string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		rulesMatchCmd.SetOut(&out)
		rulesMatchCmd.SetErr(&errBuf)
		rulesMatchCmd.SetContext(context.Background())
		if err := rulesMatchCmd.RunE(rulesMatchCmd, []string{host}); err != nil {
			t.Fatalf("rules match %s error = %v (stderr=%s)", host, err, errBuf.String())
		}
		return out.String()
	}

	// Custom rule layer
	out := execMatch("custom.example")
	for _, want := range []string{"8.8.4.4 [custom]", "sni.custom [custom]", "Layer:        custom"} {
		if !strings.Contains(out, want) {
			t.Errorf("match(custom.example) missing %q in:\n%s", want, out)
		}
	}

	// Upstream cache layer
	out = execMatch("upstream.example")
	for _, want := range []string{"9.9.9.9 [upstream]", "front.upstream [upstream]", "Layer:        upstream"} {
		if !strings.Contains(out, want) {
			t.Errorf("match(upstream.example) missing %q in:\n%s", want, out)
		}
	}

	// Built-in rule layer (github.com is in built-in rules)
	out = execMatch("github.com")
	if !strings.Contains(out, "[built-in]") || !strings.Contains(out, "Layer:        built-in") {
		t.Errorf("match(github.com) expected built-in layer tags, got:\n%s", out)
	}

	// Excluded host must print <excluded> and trigger ZERO DNS queries.
	beforeQueries := dnsQueries.Load()
	out = execMatch("excluded.github.com")
	if got := dnsQueries.Load(); got != beforeQueries {
		t.Fatalf("expected zero DNS queries for excluded host, got %d new queries", got-beforeQueries)
	}
	for _, want := range []string{"<excluded>", "Layer:        excluded (pattern: excluded.github.com)"} {
		if !strings.Contains(out, want) {
			t.Errorf("match(excluded.github.com) missing %q in:\n%s", want, out)
		}
	}

	// Non-excluded unmatched host should resolve via configured internal/dns resolver.
	beforeQueries = dnsQueries.Load()
	out = execMatch("unmatched.example.test")
	if got := dnsQueries.Load(); got <= beforeQueries {
		t.Fatalf("expected DNS query for non-excluded unmatched host")
	}
	if !strings.Contains(out, "198.51.100.77") || !strings.Contains(out, "Layer:        none") {
		t.Errorf("match(unmatched.example.test) unexpected output:\n%s", out)
	}

	r, err := rules.LoadLayered(rules.LoadOptions{
		UpstreamCachePath: cachePath,
		CustomFilePath:    customPath,
	})
	if err != nil {
		t.Fatalf("LoadLayered() error = %v", err)
	}

	var buf bytes.Buffer
	printRulesTo(&buf, r)
	listOut := buf.String()
	for _, want := range []string{"layers: built-in, upstream, custom, excluded", "custom.example", "[exclude]", "excluded.github.com"} {
		if !strings.Contains(listOut, want) {
			t.Errorf("rules list missing %q", want)
		}
	}
}

func TestRulesUpdateCmd_CheckUpdateAndReset(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "rules_upstream.json")
	cfgPath := filepath.Join(dir, "config.toml")
	cfgBody := "[rules]\ncache_file = " + `"` + filepath.ToSlash(cachePath) + `"` + "\n" +
		`upstream_urls = ["https://primary.test/rules.json", "https://mirror.test/rules.json"]` + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	origConfigFile := configFile
	origSyncFn := newRuleSyncClientFn
	origCheck := rulesUpdateCheck
	origReset := rulesUpdateReset
	t.Cleanup(func() {
		configFile = origConfigFile
		newRuleSyncClientFn = origSyncFn
		rulesUpdateCheck = origCheck
		rulesUpdateReset = origReset
	})

	configFile = cfgPath
	newRuleSyncClientFn = func(r *rules.Rules) *update.RuleSyncClient {
		c := update.NewRuleSyncClient(r, nil)
		c.Do = func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == "https://primary.test/rules.json" {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Body:       io.NopCloser(strings.NewReader("err")),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`[[["mirror-synced.example"], "", "7.7.7.7"]]`)),
			}, nil
		}
		return c
	}

	// 1. --check should not create cache file.
	rulesUpdateCheck = true
	rulesUpdateReset = false
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runRulesUpdate(cmd, nil); err != nil {
		t.Fatalf("rules update --check error = %v", err)
	}
	if _, err := os.Stat(cachePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected --check not to write cache file, stat err=%v", err)
	}
	if !strings.Contains(out.String(), "update available") {
		t.Errorf("unexpected --check output: %s", out.String())
	}

	// 2. Normal update writes cache atomically from mirror.
	rulesUpdateCheck = false
	out.Reset()
	if err := runRulesUpdate(cmd, nil); err != nil {
		t.Fatalf("rules update error = %v", err)
	}
	if _, err := os.Stat(cachePath); err != nil {
		t.Fatalf("expected cache file to exist after update: %v", err)
	}
	if !strings.Contains(out.String(), "https://mirror.test/rules.json") {
		t.Errorf("expected mirror URL in output: %s", out.String())
	}

	// 3. --reset removes cache file.
	rulesUpdateReset = true
	out.Reset()
	if err := runRulesUpdate(cmd, nil); err != nil {
		t.Fatalf("rules update --reset error = %v", err)
	}
	if _, err := os.Stat(cachePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected cache file to be removed after --reset, stat err=%v", err)
	}
}

func TestRulesUpdateCmd_MirrorProgressAndRestartNotice(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "rules_upstream.json")
	cfgPath := filepath.Join(dir, "config.toml")
	cfgBody := "[server]\nport = 17654\n[rules]\ncache_file = " + `"` + filepath.ToSlash(cachePath) + `"` + "\n" +
		`upstream_urls = ["https://primary.test/rules.json", "https://mirror.test/rules.json"]` + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	origConfigFile := configFile
	origSyncFn := newRuleSyncClientFn
	origCheck := rulesUpdateCheck
	origReset := rulesUpdateReset
	origSvcStatus := serviceStatusFn
	origReload := serviceReloadFn
	origProbe := probeProxyPortFn
	t.Cleanup(func() {
		configFile = origConfigFile
		newRuleSyncClientFn = origSyncFn
		rulesUpdateCheck = origCheck
		rulesUpdateReset = origReset
		serviceStatusFn = origSvcStatus
		serviceReloadFn = origReload
		probeProxyPortFn = origProbe
	})

	configFile = cfgPath
	rulesUpdateReset = false
	newRuleSyncClientFn = func(r *rules.Rules) *update.RuleSyncClient {
		c := update.NewRuleSyncClient(r, nil)
		c.Do = func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == "https://primary.test/rules.json" {
				return &http.Response{
					StatusCode: http.StatusBadGateway,
					Body:       io.NopCloser(strings.NewReader("err")),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`[[["mirror-synced.example"], "", "7.7.7.7"]]`)),
			}, nil
		}
		return c
	}

	t.Run("emits mirror progress and service restart notice when cache changes", func(t *testing.T) {
		rulesUpdateCheck = false
		serviceStatusFn = func() (bool, bool, string) { return true, true, "active" }
		// The daemon could not be signaled (e.g. unsupported platform), so the
		// user must restart it explicitly.
		serviceReloadFn = func() error { return errors.New("reload failed") }
		probeProxyPortFn = func(int) portProbe { return portProbe{} }

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := runRulesUpdate(cmd, nil); err != nil {
			t.Fatalf("runRulesUpdate error = %v", err)
		}
		got := out.String()
		for _, want := range []string{
			"trying https://primary.test/rules.json (1/2)...",
			"failed https://primary.test/rules.json: HTTP 502",
			"trying https://mirror.test/rules.json (2/2)...",
			"snirect service restart",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("omits restart notice when cache is unchanged", func(t *testing.T) {
		rulesUpdateCheck = false
		serviceStatusFn = func() (bool, bool, string) { return true, true, "active" }
		probeProxyPortFn = func(int) portProbe { return portProbe{occupied: true, owner: "snirect"} }

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := runRulesUpdate(cmd, nil); err != nil {
			t.Fatalf("runRulesUpdate error = %v", err)
		}
		if strings.Contains(out.String(), "restart") {
			t.Fatalf("did not expect restart notice when cache unchanged:\n%s", out.String())
		}
	})

	t.Run("prints automatic reload confirmation when foreground snirect is listening", func(t *testing.T) {
		_ = os.Remove(cachePath)
		rulesUpdateCheck = false
		serviceStatusFn = func() (bool, bool, string) { return false, false, "" }
		probeProxyPortFn = func(int) portProbe { return portProbe{occupied: true, owner: "snirect"} }

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := runRulesUpdate(cmd, nil); err != nil {
			t.Fatalf("runRulesUpdate error = %v", err)
		}
		got := out.String()
		if !strings.Contains(got, "watches rule files and reloads automatically") {
			t.Fatalf("expected automatic reload confirmation in output:\n%s", got)
		}
		if strings.Contains(got, "restart Snirect") || strings.Contains(got, "snirect service restart") {
			t.Fatalf("did not expect restart prompt for foreground snirect:\n%s", got)
		}
	})
}

func TestRulesExportPAC(t *testing.T) {
	origHost := rulesPACHost
	origPort := rulesPACPort
	defer func() {
		rulesPACHost = origHost
		rulesPACPort = origPort
	}()

	r, err := rules.LoadRules()
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	suffixes, exacts := r.ExportDomains()

	t.Run("default flags", func(t *testing.T) {
		rulesPACHost = "127.0.0.1"
		rulesPACPort = 7654
		var buf bytes.Buffer
		exportPACCmd.SetOut(&buf)
		defer exportPACCmd.SetOut(nil)

		if err := runPACExport(exportPACCmd, nil); err != nil {
			t.Fatalf("runPACExport: %v", err)
		}
		want := rules.FormatPAC(suffixes, exacts, "127.0.0.1", 7654)
		if buf.String() != want {
			t.Fatalf("export pac output mismatch (len %d vs %d)", buf.Len(), len(want))
		}
	})

	t.Run("custom host and port", func(t *testing.T) {
		rulesPACHost = "192.168.1.10"
		rulesPACPort = 9000
		var buf bytes.Buffer
		exportPACCmd.SetOut(&buf)
		defer exportPACCmd.SetOut(nil)

		if err := runPACExport(exportPACCmd, nil); err != nil {
			t.Fatalf("runPACExport: %v", err)
		}
		want := rules.FormatPAC(suffixes, exacts, "192.168.1.10", 9000)
		if buf.String() != want {
			t.Fatalf("export pac custom host/port output mismatch (len %d vs %d)", buf.Len(), len(want))
		}
	})
}

type cliRoundTripFunc func(*http.Request) (*http.Response, error)

func (f cliRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func startMockCLIDNS(t *testing.T, answerIP string) string {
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
				if q.Qtype == mdns.TypeA && answerIP != "" {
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

func TestRunRulesMatch_ProbeSingleResolverNoAutoECS(t *testing.T) {
	var httpCount atomic.Int32
	origTransport := http.DefaultTransport
	http.DefaultTransport = cliRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		httpCount.Add(1)
		return nil, errors.New("unexpected Auto-ECS HTTP request")
	})
	t.Cleanup(func() { http.DefaultTransport = origTransport })

	var resolverCount atomic.Int32
	var createdResolver *coredns.Resolver
	origNewResolver := newRulesMatchResolverFn
	newRulesMatchResolverFn = func(cfg *config.Config, r *rules.Rules, opts ...coredns.ResolverOption) *coredns.Resolver {
		resolverCount.Add(1)
		createdResolver = origNewResolver(cfg, r, opts...)
		return createdResolver
	}
	t.Cleanup(func() { newRulesMatchResolverFn = origNewResolver })

	var passedResolver *coredns.Resolver
	origTestHost := testHostFn
	testHostFn = func(ctx context.Context, rawHost string, cfg *config.Config, r *rules.Rules, opts diag.Options) diag.HostTestResult {
		passedResolver = opts.Resolver
		return origTestHost(ctx, rawHost, cfg, r, opts)
	}
	t.Cleanup(func() { testHostFn = origTestHost })

	dnsAddr := startMockCLIDNS(t, "127.0.0.1")
	cfg := &config.Config{
		ECS: "auto",
		DNS: config.DNSConfig{
			Nameserver: []string{"udp://" + dnsAddr},
		},
	}

	// 1. Hostname with --probe constructs exactly one resolver and reuses it in TestHost.
	var buf bytes.Buffer
	_ = runRulesMatch(context.Background(), &buf, "probe.example.test:1", cfg, rules.NewRules(), true)
	if got := resolverCount.Load(); got != 1 {
		t.Fatalf("expected 1 resolver constructed for hostname --probe, got %d", got)
	}
	if createdResolver == nil || passedResolver != createdResolver {
		t.Fatalf("expected runRulesMatch to pass its resolver to diag.TestHost (created=%p passed=%p)", createdResolver, passedResolver)
	}
	if got := httpCount.Load(); got != 0 {
		t.Fatalf("expected 0 Auto-ECS HTTP requests, got %d", got)
	}

	// 2. Literal IP and static rule IP construct 0 resolvers even with --probe.
	resolverCount.Store(0)
	passedResolver = nil
	buf.Reset()
	_ = runRulesMatch(context.Background(), &buf, "127.0.0.1:1", cfg, rules.NewRules(), true)
	if got := resolverCount.Load(); got != 0 {
		t.Fatalf("expected 0 resolvers constructed for literal IP --probe, got %d", got)
	}
	if passedResolver != nil {
		t.Fatalf("expected nil resolver passed for literal IP, got %p", passedResolver)
	}

	staticRules := &rules.Rules{
		Hosts: map[string]string{"static.example.test": "127.0.0.1"},
	}
	buf.Reset()
	_ = runRulesMatch(context.Background(), &buf, "static.example.test:1", cfg, staticRules, true)
	if got := resolverCount.Load(); got != 0 {
		t.Fatalf("expected 0 resolvers constructed for static rule IP --probe, got %d", got)
	}
	if got := httpCount.Load(); got != 0 {
		t.Fatalf("expected 0 Auto-ECS HTTP requests total, got %d", got)
	}
}
