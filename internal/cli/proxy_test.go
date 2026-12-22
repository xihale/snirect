package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestProxyOnCmd_PropagatesErrorAndPrintsOnlyOnSuccess(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[server]\nport = 18080\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	origConfigFile := configFile
	origSetPAC := setSystemPAC
	t.Cleanup(func() {
		configFile = origConfigFile
		setSystemPAC = origSetPAC
	})
	configFile = cfgPath

	t.Run("failure returns error without printing success", func(t *testing.T) {
		setSystemPAC = func(string) error {
			return errors.New("backend unavailable")
		}
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)

		err := proxyOnCmd.RunE(cmd, nil)
		if err == nil {
			t.Fatal("expected error from proxy on when SetPAC fails")
		}
		if !strings.Contains(err.Error(), "backend unavailable") {
			t.Fatalf("unexpected error: %v", err)
		}
		if out.Len() != 0 {
			t.Fatalf("expected no stdout on error, got %q", out.String())
		}
	})

	t.Run("success prints enabled message", func(t *testing.T) {
		var gotURL string
		setSystemPAC = func(u string) error {
			gotURL = u
			return nil
		}
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)

		if err := proxyOnCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.HasPrefix(gotURL, "http://127.0.0.1:18080/pac/") {
			t.Fatalf("unexpected PAC URL: %q", gotURL)
		}
		want := "System proxy enabled: " + gotURL + "\n"
		if out.String() != want {
			t.Fatalf("stdout = %q, want %q", out.String(), want)
		}
	})
}

func TestProxyOffCmd_PropagatesErrorAndPrintsOnlyOnSuccess(t *testing.T) {
	origClearPAC := clearSystemPAC
	t.Cleanup(func() {
		clearSystemPAC = origClearPAC
	})

	t.Run("failure returns error without printing success", func(t *testing.T) {
		clearSystemPAC = func() error {
			return errors.New("registry access denied")
		}
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)

		err := proxyOffCmd.RunE(cmd, nil)
		if err == nil {
			t.Fatal("expected error from proxy off when ClearPAC fails")
		}
		if !strings.Contains(err.Error(), "registry access denied") {
			t.Fatalf("unexpected error: %v", err)
		}
		if out.Len() != 0 {
			t.Fatalf("expected no stdout on error, got %q", out.String())
		}
	})

	t.Run("success prints disabled message", func(t *testing.T) {
		clearSystemPAC = func() error { return nil }
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)

		if err := proxyOffCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if out.String() != "System proxy disabled\n" {
			t.Fatalf("stdout = %q, want %q", out.String(), "System proxy disabled\n")
		}
	})
}

func TestProxyEnv_EnableSystemProxyAndCleanup(t *testing.T) {
	origSetPAC := setSystemPAC
	origClearPAC := clearSystemPAC
	t.Cleanup(func() {
		setSystemPAC = origSetPAC
		clearSystemPAC = origClearPAC
	})

	t.Run("SetPAC failure leaves pacSet false and skips ClearPAC in Cleanup", func(t *testing.T) {
		setSystemPAC = func(string) error {
			return errors.New("unsupported desktop")
		}
		clearCalled := false
		clearSystemPAC = func() error {
			clearCalled = true
			return nil
		}

		var stderr bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetErr(&stderr)

		env := &ProxyEnv{}
		env.enableSystemProxy(cmd, 7654)

		if env.pacSet {
			t.Fatal("env.pacSet must remain false when SetPAC fails")
		}
		if !strings.Contains(stderr.String(), "WARNING: failed to enable system proxy: unsupported desktop") {
			t.Fatalf("expected warning on stderr, got %q", stderr.String())
		}

		env.Cleanup()
		if clearCalled {
			t.Fatal("Cleanup must not call ClearPAC when env.pacSet is false")
		}
	})

	t.Run("SetPAC success sets pacSet true and Cleanup calls ClearPAC", func(t *testing.T) {
		setSystemPAC = func(string) error { return nil }
		clearCalled := false
		clearSystemPAC = func() error {
			clearCalled = true
			return errors.New("clear failed")
		}

		var stderr bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetErr(&stderr)

		env := &ProxyEnv{}
		env.enableSystemProxy(cmd, 7654)

		if !env.pacSet {
			t.Fatal("env.pacSet must be true when SetPAC succeeds")
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected no warning on success, got %q", stderr.String())
		}

		env.Cleanup()
		if !clearCalled {
			t.Fatal("Cleanup must call ClearPAC when env.pacSet is true")
		}
	})
}
