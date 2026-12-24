package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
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
		tmp := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", tmp)
		appDir := filepath.Join(tmp, "snirect")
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
		if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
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
