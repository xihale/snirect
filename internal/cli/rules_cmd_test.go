package cli

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/update"
)

func TestRulesMatchAndList_LayeredOutput(t *testing.T) {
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

	r, err := rules.LoadLayered(rules.LoadOptions{
		UpstreamCachePath: cachePath,
		CustomFilePath:    customPath,
	})
	if err != nil {
		t.Fatalf("LoadLayered() error = %v", err)
	}

	var buf bytes.Buffer
	printMatchResult(&buf, r, "custom.example")
	out := buf.String()
	for _, want := range []string{"8.8.4.4 [custom]", "sni.custom [custom]", "Layer:        custom"} {
		if !strings.Contains(out, want) {
			t.Errorf("match(custom.example) missing %q in:\n%s", want, out)
		}
	}

	buf.Reset()
	printMatchResult(&buf, r, "upstream.example")
	out = buf.String()
	for _, want := range []string{"9.9.9.9 [upstream]", "Layer:        upstream"} {
		if !strings.Contains(out, want) {
			t.Errorf("match(upstream.example) missing %q in:\n%s", want, out)
		}
	}

	buf.Reset()
	printMatchResult(&buf, r, "excluded.github.com")
	out = buf.String()
	for _, want := range []string{"<excluded>", "Layer:        excluded"} {
		if !strings.Contains(out, want) {
			t.Errorf("match(excluded.github.com) missing %q in:\n%s", want, out)
		}
	}

	buf.Reset()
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
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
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
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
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
	origProbe := probeProxyPortFn
	t.Cleanup(func() {
		configFile = origConfigFile
		newRuleSyncClientFn = origSyncFn
		rulesUpdateCheck = origCheck
		rulesUpdateReset = origReset
		serviceStatusFn = origSvcStatus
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

	t.Run("prints daemon restart notice when foreground snirect is listening", func(t *testing.T) {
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
		if !strings.Contains(out.String(), "restart Snirect") {
			t.Fatalf("expected daemon restart notice in output:\n%s", out.String())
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
