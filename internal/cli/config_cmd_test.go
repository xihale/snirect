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
