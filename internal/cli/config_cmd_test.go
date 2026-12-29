package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/color"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/service"
	"github.com/xihale/snirect/internal/sysproxy"
)

func TestConfigResetCmd_ConfirmationBackupAndPACPreservation(t *testing.T) {
	origYes := configResetYes
	origInteractive := isInteractiveInputFn
	origNow := configResetNowFn
	t.Cleanup(func() {
		configResetYes = origYes
		isInteractiveInputFn = origInteractive
		configResetNowFn = origNow
	})

	fixedTime := time.Date(2026, 12, 23, 20, 15, 30, 0, time.UTC)
	configResetNowFn = func() time.Time { return fixedTime }

	setupConfigDir := func(t *testing.T, customTOML string) (string, string, string) {
		t.Helper()
		appDir := filepath.Join(t.TempDir(), "snirect")
		config.SetAppDataDirForTest(t, appDir)
		if err := os.MkdirAll(appDir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		cfgPath := filepath.Join(appDir, "config.toml")
		if err := os.WriteFile(cfgPath, []byte(customTOML), 0o600); err != nil {
			t.Fatalf("write config.toml: %v", err)
		}
		pacPath := config.CustomPACPath(appDir)
		if err := os.WriteFile(pacPath, []byte("// custom pac override\n"), 0o600); err != nil {
			t.Fatalf("write pac.custom: %v", err)
		}
		return appDir, cfgPath, pacPath
	}

	t.Run("non-interactive without --yes refuses and preserves config", func(t *testing.T) {
		customTOML := "[server]\nport = 18888\n"
		_, cfgPath, _ := setupConfigDir(t, customTOML)

		configResetYes = false
		isInteractiveInputFn = func(io.Reader) bool { return false }

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)

		err := configResetCmd.RunE(cmd, nil)
		if err == nil {
			t.Fatal("expected error when resetting non-interactively without --yes")
		}
		if !strings.Contains(err.Error(), "--yes") {
			t.Fatalf("error %q should mention --yes", err.Error())
		}

		got, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read config.toml: %v", err)
		}
		if string(got) != customTOML {
			t.Fatalf("config.toml was modified without confirmation: got %q", string(got))
		}
	})

	t.Run("interactive prompt cancel preserves config without backup", func(t *testing.T) {
		customTOML := "[server]\nport = 18889\n"
		appDir, cfgPath, _ := setupConfigDir(t, customTOML)

		configResetYes = false
		isInteractiveInputFn = func(io.Reader) bool { return true }

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetIn(strings.NewReader("n\n"))
		cmd.SetOut(&out)

		if err := configResetCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("unexpected error on cancel: %v", err)
		}
		if !strings.Contains(out.String(), "canceled") {
			t.Fatalf("expected cancel message, got %q", out.String())
		}
		got, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read config.toml: %v", err)
		}
		if string(got) != customTOML {
			t.Fatalf("config.toml was modified after canceling: got %q", string(got))
		}
		backupPath := filepath.Join(appDir, "config.toml.bak.20261223-201530")
		if _, err := os.Stat(backupPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no backup file on cancel, stat err=%v", err)
		}
	})

	t.Run("--yes creates timestamped backup, resets config, and preserves pac.custom", func(t *testing.T) {
		customTOML := "[server]\nport = 19999\n[server.upstream]\nurl = \"http://alice:s3cr3t@127.0.0.1:8080\"\n"
		appDir, cfgPath, pacPath := setupConfigDir(t, customTOML)

		configResetYes = true
		isInteractiveInputFn = func(io.Reader) bool { return false }

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)

		if err := configResetCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("config reset --yes error: %v", err)
		}

		backupPath := filepath.Join(appDir, "config.toml.bak.20261223-201530")
		backupBytes, err := os.ReadFile(backupPath)
		if err != nil {
			t.Fatalf("expected backup file %s to exist: %v", backupPath, err)
		}
		if string(backupBytes) != customTOML {
			t.Fatalf("backup content = %q, want %q", string(backupBytes), customTOML)
		}

		resetBytes, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read reset config.toml: %v", err)
		}
		if string(resetBytes) != config.SampleConfigTOML {
			t.Fatalf("config.toml was not reset to SampleConfigTOML")
		}

		pacBytes, err := os.ReadFile(pacPath)
		if err != nil || string(pacBytes) != "// custom pac override\n" {
			t.Fatalf("pac.custom was not preserved: %q (err=%v)", string(pacBytes), err)
		}

		gotOut := out.String()
		for _, want := range []string{backupPath, "Configuration reset to defaults", "Custom PAC override preserved"} {
			if !strings.Contains(gotOut, want) {
				t.Fatalf("output missing %q:\n%s", want, gotOut)
			}
		}
		if strings.Contains(gotOut, "s3cr3t") || strings.Contains(gotOut, "alice") {
			t.Fatalf("output must not leak config credentials:\n%s", gotOut)
		}
	})

	t.Run("interactive prompt yes resets with backup", func(t *testing.T) {
		customTOML := "[server]\nport = 17777\n"
		appDir, cfgPath, _ := setupConfigDir(t, customTOML)

		configResetYes = false
		isInteractiveInputFn = func(io.Reader) bool { return true }

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetIn(strings.NewReader("yes\n"))
		cmd.SetOut(&out)

		if err := configResetCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("config reset interactive yes error: %v", err)
		}

		backupPath := filepath.Join(appDir, "config.toml.bak.20261223-201530")
		if _, err := os.Stat(backupPath); err != nil {
			t.Fatalf("expected backup file %s: %v", backupPath, err)
		}
		resetBytes, err := os.ReadFile(cfgPath)
		if err != nil || string(resetBytes) != config.SampleConfigTOML {
			t.Fatalf("config.toml was not reset after interactive confirmation")
		}
	})

	t.Run("os.DevNull is not treated as an interactive terminal", func(t *testing.T) {
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatalf("open %s: %v", os.DevNull, err)
		}
		defer f.Close()
		if isTerminalReader(f) {
			t.Fatalf("expected isTerminalReader(%s) to be false", os.DevNull)
		}
	})

	t.Run("non-file reader and typed-nil file are not interactive terminals", func(t *testing.T) {
		if isTerminalReader(nil) {
			t.Fatal("expected isTerminalReader(nil) to be false")
		}
		if isTerminalReader(strings.NewReader("input")) {
			t.Fatal("expected isTerminalReader(strings.NewReader) to be false")
		}
		var nilFile *os.File
		if isTerminalReader(nilFile) {
			t.Fatal("expected isTerminalReader((*os.File)(nil)) to be false")
		}
	})
}

func TestPrintConfigTo_NonTTYProducesValidPlainTOML(t *testing.T) {
	origTermOut := isTerminalOutputFn
	t.Cleanup(func() {
		isTerminalOutputFn = origTermOut
		color.SetMode(color.ModeAuto)
	})

	isTerminalOutputFn = func(io.Writer) bool { return false }
	color.SetMode(color.ModeNever)

	cfg := config.PreparsedDefaultConfig
	var buf bytes.Buffer
	printConfigTo(&buf, &cfg)

	out := buf.String()
	if strings.Contains(out, "=== Configuration ===") {
		t.Fatalf("non-TTY config show output must omit decorative banner:\n%s", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("non-TTY config show output must not contain ANSI escapes:\n%q", out)
	}

	var parsed config.Config
	if err := toml.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("non-TTY config show output is not valid TOML: %v\noutput:\n%s", err, out)
	}
	if parsed.Server.Port != cfg.Server.Port {
		t.Fatalf("parsed Server.Port = %d, want %d", parsed.Server.Port, cfg.Server.Port)
	}
}

func TestPrintConfigTo_TTYIncludesBanner(t *testing.T) {
	origTermOut := isTerminalOutputFn
	t.Cleanup(func() {
		isTerminalOutputFn = origTermOut
		color.SetMode(color.ModeAuto)
	})

	isTerminalOutputFn = func(io.Writer) bool { return true }
	color.SetMode(color.ModeAlways)

	cfg := config.PreparsedDefaultConfig
	var buf bytes.Buffer
	printConfigTo(&buf, &cfg)

	out := buf.String()
	if !strings.Contains(out, "=== Configuration ===") {
		t.Fatalf("TTY config show output should include banner:\n%s", out)
	}
	if !strings.Contains(out, "\x1b[") {
		t.Fatalf("TTY config show output with ModeAlways should include ANSI escapes:\n%q", out)
	}
}

func TestLoadAppConfig_PropagatesParseAndValidationErrors(t *testing.T) {
	resetCLIState(t)

	for _, tc := range []struct {
		name        string
		content     string
		wantErrPart string
	}{
		{
			name:        "malformed TOML syntax",
			content:     "invalid = [toml\n",
			wantErrPart: "toml",
		},
		{
			name:        "validation error out-of-range port",
			content:     "[server]\nport = 99999\n",
			wantErrPart: "server.port",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			appDir := filepath.Join(t.TempDir(), "snirect")
			config.SetAppDataDirForTest(t, appDir)
			if err := os.MkdirAll(appDir, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			cfgPath := filepath.Join(appDir, "config.toml")
			if err := os.WriteFile(cfgPath, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("write config.toml: %v", err)
			}

			cfg, gotDir, err := loadAppConfig()
			if err == nil {
				t.Fatalf("loadAppConfig() error = nil, want error containing %q", tc.wantErrPart)
			}
			if !strings.Contains(err.Error(), tc.wantErrPart) {
				t.Fatalf("loadAppConfig() error = %q, want substring %q", err.Error(), tc.wantErrPart)
			}
			if cfg == nil {
				t.Fatal("loadAppConfig() returned nil fallback config, want non-nil fallback")
			}
			if gotDir != appDir {
				t.Fatalf("loadAppConfig() appDir = %q, want %q", gotDir, appDir)
			}
		})
	}
}

func TestLoadAppConfigOrFallback_WarnsWithRedactionAndFallsBack(t *testing.T) {
	origLoad := loadAppConfigFn
	t.Cleanup(func() { loadAppConfigFn = origLoad })

	t.Run("broken config warns with redacted credentials and returns fallback", func(t *testing.T) {
		appDir := t.TempDir()
		fallback := config.PreparsedDefaultConfig
		loadAppConfigFn = func() (*config.Config, string, error) {
			return &fallback, appDir, errors.New(`rules.upstream_urls[0]: "http://alice:s3cr3t@example.com/rules.json" must use https scheme`)
		}

		var errBuf bytes.Buffer
		cfg, gotDir, err := loadAppConfigOrFallback(&errBuf)
		if err != nil {
			t.Fatalf("loadAppConfigOrFallback() error = %v, want nil", err)
		}
		if cfg == nil || gotDir != appDir {
			t.Fatalf("loadAppConfigOrFallback() = (%v, %q), want non-nil cfg and %q", cfg, gotDir, appDir)
		}
		warn := errBuf.String()
		if !strings.Contains(warn, "WARNING:") || !strings.Contains(warn, "http://***@example.com/rules.json") {
			t.Fatalf("unexpected stderr warning: %q", warn)
		}
		if strings.Contains(warn, "alice") || strings.Contains(warn, "s3cr3t") {
			t.Fatalf("stderr warning leaked credentials: %q", warn)
		}
	})

	t.Run("nil config returns error", func(t *testing.T) {
		loadAppConfigFn = func() (*config.Config, string, error) {
			return nil, "", errors.New("fatal init error")
		}
		var errBuf bytes.Buffer
		cfg, _, err := loadAppConfigOrFallback(&errBuf)
		if err == nil || cfg != nil {
			t.Fatalf("loadAppConfigOrFallback() = (%v, %v), want (nil, error)", cfg, err)
		}
	})
}

func TestConfigShowCmd_FailsOnBrokenConfig(t *testing.T) {
	resetCLIState(t)

	for _, tc := range []struct {
		name        string
		content     string
		wantErrPart string
	}{
		{
			name:        "syntax error",
			content:     "[server\nport = 7654\n",
			wantErrPart: "toml",
		},
		{
			name:        "validation error",
			content:     "[server]\nport = 70000\n",
			wantErrPart: "server.port",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			appDir := filepath.Join(t.TempDir(), "snirect")
			config.SetAppDataDirForTest(t, appDir)
			if err := os.MkdirAll(appDir, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.WriteFile(filepath.Join(appDir, "config.toml"), []byte(tc.content), 0o600); err != nil {
				t.Fatalf("write config.toml: %v", err)
			}

			var out, errBuf bytes.Buffer
			rootCmd.SetOut(&out)
			rootCmd.SetErr(&errBuf)
			rootCmd.SetArgs([]string{"config", "show"})

			err := rootCmd.Execute()
			if err == nil {
				t.Fatalf("config show succeeded on broken config, want error containing %q", tc.wantErrPart)
			}
			if !strings.Contains(err.Error(), tc.wantErrPart) {
				t.Fatalf("config show error = %q, want substring %q", err.Error(), tc.wantErrPart)
			}
			if out.Len() != 0 {
				t.Fatalf("config show printed fallback defaults on broken config:\n%s", out.String())
			}
		})
	}
}

func TestConfigValidateCmd(t *testing.T) {
	resetCLIState(t)

	t.Run("valid default config exits 0 without modifying files", func(t *testing.T) {
		appDir := filepath.Join(t.TempDir(), "snirect")
		config.SetAppDataDirForTest(t, appDir)
		if err := os.MkdirAll(appDir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		cfgPath := filepath.Join(appDir, "config.toml")
		body := "[server]\nport = 17654\n"
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write config.toml: %v", err)
		}

		var out, errBuf bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&errBuf)
		rootCmd.SetArgs([]string{"config", "validate"})

		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("config validate error = %v", err)
		}
		if !strings.Contains(out.String(), "Configuration is valid:") || !strings.Contains(out.String(), cfgPath) {
			t.Fatalf("unexpected stdout: %q", out.String())
		}
		got, err := os.ReadFile(cfgPath)
		if err != nil || string(got) != body {
			t.Fatalf("config.toml was modified: %q (err=%v)", string(got), err)
		}
		entries, err := os.ReadDir(appDir)
		if err != nil || len(entries) != 1 {
			t.Fatalf("expected only config.toml in %s, got %d entries (err=%v)", appDir, len(entries), err)
		}
	})

	t.Run("valid custom --config succeeds even when default config is broken", func(t *testing.T) {
		appDir := filepath.Join(t.TempDir(), "snirect")
		config.SetAppDataDirForTest(t, appDir)
		if err := os.MkdirAll(appDir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(appDir, "config.toml"), []byte("broken = [\n"), 0o600); err != nil {
			t.Fatalf("write default config: %v", err)
		}

		customPath := filepath.Join(t.TempDir(), "custom.toml")
		if err := os.WriteFile(customPath, []byte("[server]\nport = 18888\n"), 0o600); err != nil {
			t.Fatalf("write custom config: %v", err)
		}

		var out, errBuf bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&errBuf)
		rootCmd.SetArgs([]string{"config", "validate", "--config", customPath})

		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("config validate --config error = %v", err)
		}
		if !strings.Contains(out.String(), customPath) {
			t.Fatalf("stdout %q missing custom path %q", out.String(), customPath)
		}
	})

	t.Run("broken config exits non-zero with reset hint, redacts secrets, and creates no backups", func(t *testing.T) {
		resetCLIState(t)
		configFile = ""
		appDir := filepath.Join(t.TempDir(), "snirect")
		config.SetAppDataDirForTest(t, appDir)
		if err := os.MkdirAll(appDir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		cfgPath := filepath.Join(appDir, "config.toml")
		brokenBody := "[rules]\nupstream_urls = [\"http://alice:s3cr3t@example.com/rules.json\"]\n"
		if err := os.WriteFile(cfgPath, []byte(brokenBody), 0o600); err != nil {
			t.Fatalf("write config.toml: %v", err)
		}

		var out, errBuf bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&errBuf)
		rootCmd.SetArgs([]string{"config", "validate"})

		err := rootCmd.Execute()
		if err == nil {
			t.Fatal("config validate succeeded on invalid config, want error")
		}
		errMsg := err.Error()
		for _, want := range []string{"snirect config reset", "must use https scheme", "http://***@example.com/rules.json"} {
			if !strings.Contains(errMsg, want) {
				t.Errorf("error %q missing %q", errMsg, want)
			}
		}
		for _, secret := range []string{"alice", "s3cr3t"} {
			if strings.Contains(errMsg, secret) {
				t.Errorf("config validate error leaked secret %q: %q", secret, errMsg)
			}
		}

		got, readErr := os.ReadFile(cfgPath)
		if readErr != nil || string(got) != brokenBody {
			t.Fatalf("config.toml was modified: %q (err=%v)", string(got), readErr)
		}
		entries, readDirErr := os.ReadDir(appDir)
		if readDirErr != nil || len(entries) != 1 {
			t.Fatalf("expected no backup files in %s, got %d entries (err=%v)", appDir, len(entries), readDirErr)
		}
	})

	t.Run("missing config file exits non-zero without creating file", func(t *testing.T) {
		missingPath := filepath.Join(t.TempDir(), "does-not-exist.toml")

		var out, errBuf bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&errBuf)
		rootCmd.SetArgs([]string{"config", "validate", "-c", missingPath})

		err := rootCmd.Execute()
		if err == nil {
			t.Fatal("config validate succeeded on missing file, want error")
		}
		if !strings.Contains(err.Error(), "not found") {
			t.Fatalf("unexpected error for missing file: %v", err)
		}
		if _, statErr := os.Stat(missingPath); !os.IsNotExist(statErr) {
			t.Fatalf("config validate must not create missing file %s (stat err=%v)", missingPath, statErr)
		}
	})
}

func TestOperationalCommands_DegradedFallbackOnBrokenConfig(t *testing.T) {
	resetCLIState(t)
	resetCLISeams(t)

	appDir := filepath.Join(t.TempDir(), "snirect")
	config.SetAppDataDirForTest(t, appDir)
	if err := os.MkdirAll(appDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "config.toml"), []byte("invalid = [toml\n"), 0o600); err != nil {
		t.Fatalf("write broken config: %v", err)
	}

	inspectTrustFn = func(cp string) sysproxy.TrustReport {
		return sysproxy.TrustReport{CertPath: cp, CertExists: false}
	}
	serviceInstallFn = func(opts service.Options) error {
		return nil
	}

	t.Run("cert status succeeds with stderr warning", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&errBuf)
		rootCmd.SetArgs([]string{"cert", "status"})

		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("cert status error = %v", err)
		}
		if !strings.Contains(errBuf.String(), "WARNING:") {
			t.Fatalf("expected stderr warning from cert status, got %q", errBuf.String())
		}
	})

	t.Run("service install succeeds with stderr warning", func(t *testing.T) {
		origSetProxy := svcSetProxy
		origSkipCert := svcSkipCertCheck
		t.Cleanup(func() {
			svcSetProxy = origSetProxy
			svcSkipCertCheck = origSkipCert
		})
		svcSetProxy = false
		svcSkipCertCheck = false

		var out, errBuf bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&errBuf)
		rootCmd.SetArgs([]string{"service", "install"})

		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("service install error = %v", err)
		}
		if !strings.Contains(errBuf.String(), "WARNING:") {
			t.Fatalf("expected stderr warning from service install, got %q", errBuf.String())
		}
	})

	t.Run("BootstrapProxy succeeds with fallback defaults and stderr warning", func(t *testing.T) {
		origInstallSystem := installSystemCertFn
		origCheckSystem := checkSystemCertFn
		origHasChrome := hasChromeNSSDBFn
		origHasFirefox := hasFirefoxProfilesFn
		t.Cleanup(func() {
			installSystemCertFn = origInstallSystem
			checkSystemCertFn = origCheckSystem
			hasChromeNSSDBFn = origHasChrome
			hasFirefoxProfilesFn = origHasFirefox
		})
		installSystemCertFn = func(string) (bool, error) { return false, nil }
		checkSystemCertFn = func(string) (bool, error) { return true, nil }
		hasChromeNSSDBFn = func() bool { return false }
		hasFirefoxProfilesFn = func() bool { return false }

		var errBuf bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetErr(&errBuf)

		env, err := BootstrapProxy(cmd)
		if err != nil {
			t.Fatalf("BootstrapProxy error = %v", err)
		}
		defer env.Cleanup()

		if env.Cfg == nil || env.Cfg.Server.Port != config.PreparsedDefaultConfig.Server.Port {
			t.Fatalf("expected fallback default config port %d, got %+v", config.PreparsedDefaultConfig.Server.Port, env.Cfg)
		}
		if !strings.Contains(errBuf.String(), "WARNING:") {
			t.Fatalf("expected stderr warning from BootstrapProxy, got %q", errBuf.String())
		}
	})
}
