package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/xihale/snirect/internal/color"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
	"github.com/xihale/snirect/internal/sysproxy"
)

func resetCLIState(t *testing.T) {
	t.Helper()
	origSetProxy := setProxy
	origPortFlag := portFlag
	origConfigFile := configFile
	origColorFlag := colorFlag
	origLogLevel := logLevel
	origVerboseFlag := verboseFlag
	origTestPortFlag := testPortFlag
	origRulesPACPort := rulesPACPort
	origRulesPACHost := rulesPACHost
	origDoctorJSON := doctorJSONFlag
	origDoctorExport := doctorExport
	origDoctorOutput := doctorOutput
	origDoctorTimeout := doctorTimeout
	origConfigResetYes := configResetYes

	t.Cleanup(func() {
		setProxy = origSetProxy
		portFlag = origPortFlag
		configFile = origConfigFile
		colorFlag = origColorFlag
		logLevel = origLogLevel
		verboseFlag = origVerboseFlag
		testPortFlag = origTestPortFlag
		rulesPACPort = origRulesPACPort
		rulesPACHost = origRulesPACHost
		doctorJSONFlag = origDoctorJSON
		doctorExport = origDoctorExport
		doctorOutput = origDoctorOutput
		doctorTimeout = origDoctorTimeout
		configResetYes = origConfigResetYes
		color.SetMode(color.ModeAuto)

		rootCmd.SetArgs(nil)
		rootCmd.SetOut(os.Stdout)
		rootCmd.SetErr(os.Stderr)
		resetChangedFlags(rootCmd)
	})
}

func resetChangedFlags(cmd *cobra.Command) {
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if f.Changed {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		}
	})
	cmd.PersistentFlags().VisitAll(func(f *pflag.Flag) {
		if f.Changed {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		}
	})
	for _, sub := range cmd.Commands() {
		resetChangedFlags(sub)
	}
}

func TestGlobalFlags_OnlyConfigOnUnrelatedSubcommands(t *testing.T) {
	resetCLIState(t)

	subcommands := [][]string{
		{"status", "--help"},
		{"doctor", "--help"},
		{"logs", "--help"},
		{"rules", "update", "--help"},
		{"cert", "install", "--help"},
		{"update", "--help"},
	}

	forbiddenGlobal := []string{
		"--set-proxy",
		"--port",
		"--log-level",
		"--verbose",
	}

	for _, args := range subcommands {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var out, errBuf bytes.Buffer
			rootCmd.SetOut(&out)
			rootCmd.SetErr(&errBuf)
			rootCmd.SetArgs(args)

			if err := rootCmd.Execute(); err != nil {
				t.Fatalf("Execute(%v) error: %v", args, err)
			}

			helpText := out.String()
			idx := strings.Index(helpText, "Global Flags:")
			if idx < 0 {
				t.Fatalf("help output missing Global Flags section:\n%s", helpText)
			}
			globalSection := helpText[idx:]

			if !strings.Contains(globalSection, "-c, --config") {
				t.Errorf("Global Flags missing -c, --config:\n%s", globalSection)
			}
			if !strings.Contains(globalSection, "--color") {
				t.Errorf("Global Flags missing --color:\n%s", globalSection)
			}
			for _, flag := range forbiddenGlobal {
				if strings.Contains(globalSection, flag) {
					t.Errorf("Global Flags unexpectedly contains %s:\n%s", flag, globalSection)
				}
			}
		})
	}
}

func TestRunFlags_UnknownOnNonRunSubcommands(t *testing.T) {
	resetCLIState(t)

	cases := [][]string{
		{"rules", "update", "-v"},
		{"doctor", "-l", "debug"},
	}

	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var out, errBuf bytes.Buffer
			rootCmd.SetOut(&out)
			rootCmd.SetErr(&errBuf)
			rootCmd.SetArgs(args)

			err := rootCmd.Execute()
			if err == nil {
				t.Fatalf("Execute(%v) succeeded, expected unknown-flag error", args)
			}
			if !strings.Contains(err.Error(), "unknown") {
				t.Fatalf("Execute(%v) error = %q, want unknown flag error", args, err.Error())
			}
		})
	}
}

func TestLocalFlags_PreservedOnRunProxyAndServiceCommands(t *testing.T) {
	for _, cmd := range []*cobra.Command{rootCmd, runCmd} {
		for _, name := range []string{"set-proxy", "port", "log-level", "verbose"} {
			if cmd.Flags().Lookup(name) == nil {
				t.Errorf("%s missing local flag --%s", cmd.Name(), name)
			}
		}
	}

	for _, cmd := range []*cobra.Command{proxyOnCmd, proxyEnvCmd} {
		f := cmd.Flags().Lookup("port")
		if f == nil {
			t.Errorf("proxy %s missing local flag --port", cmd.Name())
			continue
		}
		if f.Shorthand != "p" {
			t.Errorf("proxy %s --port shorthand = %q, want %q", cmd.Name(), f.Shorthand, "p")
		}
	}

	if f := serviceInstallCmd.Flags().Lookup("set-proxy"); f == nil || f.Shorthand != "s" {
		t.Errorf("service install missing local flag -s/--set-proxy")
	}
}

func TestPortShorthandParity_TestCmd(t *testing.T) {
	resetCLIState(t)

	for _, args := range [][]string{
		{"example.com", "-p", "8443"},
		{"example.com", "--port", "8443"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			testPortFlag = 0
			portFlag = 0
			if err := testCmd.Flags().Parse(args); err != nil {
				t.Fatalf("testCmd.Flags().Parse(%v): %v", args, err)
			}
			if testPortFlag != 8443 {
				t.Fatalf("testPortFlag = %d, want 8443", testPortFlag)
			}
			if portFlag != 0 {
				t.Fatalf("global portFlag = %d, want 0 (must not be shadowed)", portFlag)
			}
		})
	}
}

func TestPortShorthandParity_ExportPACCmd(t *testing.T) {
	resetCLIState(t)

	config.SetAppDataDirForTest(t, t.TempDir())

	for _, args := range [][]string{
		{"rules", "export", "pac", "-p", "8080"},
		{"rules", "export", "pac", "--port", "8080"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			rulesPACPort = config.PreparsedDefaultConfig.Server.Port
			portFlag = 0

			var out, errBuf bytes.Buffer
			rootCmd.SetOut(&out)
			rootCmd.SetErr(&errBuf)
			rootCmd.SetArgs(args)

			if err := rootCmd.Execute(); err != nil {
				t.Fatalf("Execute(%v): %v", args, err)
			}
			if !strings.Contains(out.String(), "127.0.0.1:8080") {
				t.Fatalf("PAC output missing port 8080:\n%s", out.String())
			}
		})
	}
}

func TestConfigFlag_StatusAndDoctorHonorCustomConfigOverBrokenDefault(t *testing.T) {
	resetCLIState(t)

	tmp := t.TempDir()
	// Write an invalid default config.toml to prove status and doctor ignore it when -c is set.
	defaultDir := filepath.Join(tmp, "snirect")
	config.SetAppDataDirForTest(t, defaultDir)
	if err := os.MkdirAll(defaultDir, 0o700); err != nil {
		t.Fatalf("mkdir defaultDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(defaultDir, "config.toml"), []byte("invalid = [toml\n"), 0o600); err != nil {
		t.Fatalf("write broken default config: %v", err)
	}

	dnsAddr := startCLIMockDNS(t, "93.184.216.34")
	customPath := filepath.Join(tmp, "custom.toml")
	customTOML := "[server]\nport = 19876\n\n[dns]\nnameserver = [\"udp://" + dnsAddr + "\"]\n"
	if err := os.WriteFile(customPath, []byte(customTOML), 0o600); err != nil {
		t.Fatalf("write custom config: %v", err)
	}

	origInspectTrust := inspectTrustFn
	t.Cleanup(func() { inspectTrustFn = origInspectTrust })
	inspectTrustFn = func(string) sysproxy.TrustReport {
		return sysproxy.TrustReport{}
	}

	configFile = customPath

	// Verify gatherStatus loads the custom config without error.
	st := gatherStatus()
	if st.configErr != "" {
		t.Fatalf("gatherStatus() configErr = %q, want empty", st.configErr)
	}
	if st.configPort != 19876 {
		t.Fatalf("gatherStatus() configPort = %d, want 19876", st.configPort)
	}
	if st.cfg == nil || st.cfg.Server.Port != 19876 {
		t.Fatalf("gatherStatus() cfg = %+v, want port 19876", st.cfg)
	}

	var statusOut bytes.Buffer
	renderStatusTo(&statusOut, st)
	if !strings.Contains(statusOut.String(), customPath) {
		t.Errorf("renderStatusTo() missing custom config path %q:\n%s", customPath, statusOut.String())
	}

	// Verify doctor -c <custom> --json succeeds and reports the custom config port with no config error.
	var docOut, docErr bytes.Buffer
	rootCmd.SetOut(&docOut)
	rootCmd.SetErr(&docErr)
	rootCmd.SetArgs([]string{"doctor", "-c", customPath, "--json", "--timeout", "2"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("doctor -c <custom> failed: %v", err)
	}

	var report diag.DiagnosticReport
	if err := json.Unmarshal(docOut.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v\noutput:\n%s", err, docOut.String())
	}
	if report.Config.ConfigStatus != "loaded" {
		t.Errorf("doctor report Config.ConfigStatus = %q, want loaded", report.Config.ConfigStatus)
	}
	if report.Config.ServerPort != 19876 {
		t.Errorf("doctor report Config.ServerPort = %d, want 19876", report.Config.ServerPort)
	}
}

func TestConfigFlag_ResetTargetsCustomPathOnly(t *testing.T) {
	resetCLIState(t)

	tmp := t.TempDir()
	defaultDir := filepath.Join(tmp, "snirect")
	config.SetAppDataDirForTest(t, defaultDir)
	if err := os.MkdirAll(defaultDir, 0o700); err != nil {
		t.Fatalf("mkdir defaultDir: %v", err)
	}
	defaultCfgPath := filepath.Join(defaultDir, "config.toml")
	defaultBody := "[server]\nport = 12345\n"
	if err := os.WriteFile(defaultCfgPath, []byte(defaultBody), 0o600); err != nil {
		t.Fatalf("write default config: %v", err)
	}

	customCfgPath := filepath.Join(tmp, "custom-dir", "custom.toml")
	if err := os.MkdirAll(filepath.Dir(customCfgPath), 0o700); err != nil {
		t.Fatalf("mkdir custom dir: %v", err)
	}
	if err := os.WriteFile(customCfgPath, []byte("[server]\nport = 54321\n"), 0o600); err != nil {
		t.Fatalf("write custom config: %v", err)
	}
	customPACPath := config.CustomPACPath(filepath.Dir(customCfgPath))
	if err := os.WriteFile(customPACPath, []byte("function FindProxyForURL() { return 'DIRECT'; }"), 0o600); err != nil {
		t.Fatalf("write custom pac: %v", err)
	}

	var out, errBuf bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errBuf)
	rootCmd.SetArgs([]string{"config", "reset", "--yes", "-c", customCfgPath})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("config reset -c <custom> failed: %v", err)
	}

	if !strings.Contains(out.String(), customCfgPath) {
		t.Errorf("config reset output missing custom path %q:\n%s", customCfgPath, out.String())
	}
	if !strings.Contains(out.String(), customPACPath) {
		t.Errorf("config reset output missing preserved pac.custom %q:\n%s", customPACPath, out.String())
	}

	gotCustom, err := os.ReadFile(customCfgPath)
	if err != nil {
		t.Fatalf("read custom config: %v", err)
	}
	if string(gotCustom) != config.SampleConfigTOML {
		t.Errorf("custom config was not reset to SampleConfigTOML")
	}

	gotDefault, err := os.ReadFile(defaultCfgPath)
	if err != nil {
		t.Fatalf("read default config: %v", err)
	}
	if string(gotDefault) != defaultBody {
		t.Errorf("default config.toml was modified: got %q, want %q", string(gotDefault), defaultBody)
	}
}

func TestColorFlag_AppliesPolicyAndRejectsInvalidValues(t *testing.T) {
	resetCLIState(t)

	appDir := filepath.Join(t.TempDir(), "snirect")
	config.SetAppDataDirForTest(t, appDir)

	t.Run("always enables ANSI output even when redirected", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&errBuf)
		rootCmd.SetArgs([]string{"config", "show", "--color=always"})

		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("config show --color=always failed: %v", err)
		}
		if !color.Enabled() {
			t.Fatal("color.Enabled() = false after --color=always, want true")
		}
		if !strings.Contains(out.String(), "\x1b[") {
			t.Fatalf("expected ANSI escape sequences with --color=always:\n%q", out.String())
		}
	})

	t.Run("never suppresses ANSI output even with FORCE_COLOR", func(t *testing.T) {
		t.Setenv("FORCE_COLOR", "1")

		var out, errBuf bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&errBuf)
		rootCmd.SetArgs([]string{"config", "show", "--color=never"})

		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("config show --color=never failed: %v", err)
		}
		if color.Enabled() {
			t.Fatal("color.Enabled() = true after --color=never, want false")
		}
		if strings.Contains(out.String(), "\x1b[") {
			t.Fatalf("unexpected ANSI escape sequences with --color=never:\n%q", out.String())
		}
	})

	t.Run("invalid value returns clear error naming allowed values", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&errBuf)
		rootCmd.SetArgs([]string{"config", "show", "--color=rainbow"})

		err := rootCmd.Execute()
		if err == nil {
			t.Fatal("expected error for invalid --color value, got nil")
		}
		for _, want := range []string{"auto", "always", "never"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q should mention allowed value %q", err.Error(), want)
			}
		}
	})
}
