package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/sysproxy"
)

func TestProxyOnCmd_PropagatesErrorAndPrintsOnlyOnSuccess(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[server]\nport = 18080\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	origConfigFile := configFile
	origSetPAC := setSystemPAC
	origProbe := probeProxyPortFn
	origForce := proxyOnForceFlag
	t.Cleanup(func() {
		configFile = origConfigFile
		setSystemPAC = origSetPAC
		probeProxyPortFn = origProbe
		proxyOnForceFlag = origForce
	})
	configFile = cfgPath
	proxyOnForceFlag = false
	probeProxyPortFn = func(int) portProbe {
		return portProbe{occupied: true, owner: "snirect"}
	}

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

func TestProxyOffCmd_ConcurrentOverlapAndErrorHandling(t *testing.T) {
	origClearPAC := clearSystemPAC
	origClearGlobal := clearSystemGlobal
	t.Cleanup(func() {
		clearSystemPAC = origClearPAC
		clearSystemGlobal = origClearGlobal
	})

	t.Run("runs clearSystemPAC and clearSystemGlobal concurrently", func(t *testing.T) {
		var arrived atomic.Int64
		bothStarted := make(chan struct{})

		clearSystemPAC = func() error {
			if arrived.Add(1) == 2 {
				close(bothStarted)
			}
			select {
			case <-bothStarted:
				return nil
			case <-time.After(2 * time.Second):
				return errors.New("clearSystemPAC did not overlap with clearSystemGlobal")
			}
		}
		clearSystemGlobal = func() error {
			if arrived.Add(1) == 2 {
				close(bothStarted)
			}
			select {
			case <-bothStarted:
				return nil
			case <-time.After(2 * time.Second):
				return errors.New("clearSystemGlobal did not overlap with clearSystemPAC")
			}
		}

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

	pacErr := errors.New("pac clear failed")
	globalErr := errors.New("global clear failed")

	tests := []struct {
		name        string
		errPAC      error
		errGlobal   error
		wantErr     bool
		wantIs      []error
		forbidErrIs error
	}{
		{
			name:      "PAC nil and global ErrUnsupportedDesktop succeeds",
			errPAC:    nil,
			errGlobal: sysproxy.ErrUnsupportedDesktop,
			wantErr:   false,
		},
		{
			name:      "PAC ErrUnsupportedDesktop and global nil succeeds",
			errPAC:    sysproxy.ErrUnsupportedDesktop,
			errGlobal: nil,
			wantErr:   false,
		},
		{
			name:      "both fail joins both errors",
			errPAC:    pacErr,
			errGlobal: globalErr,
			wantErr:   true,
			wantIs:    []error{pacErr, globalErr},
		},
		{
			name:        "PAC fails and global ErrUnsupportedDesktop omits ErrUnsupportedDesktop",
			errPAC:      pacErr,
			errGlobal:   sysproxy.ErrUnsupportedDesktop,
			wantErr:     true,
			wantIs:      []error{pacErr},
			forbidErrIs: sysproxy.ErrUnsupportedDesktop,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearSystemPAC = func() error { return tc.errPAC }
			clearSystemGlobal = func() error { return tc.errGlobal }

			var out bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&out)

			err := proxyOffCmd.RunE(cmd, nil)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				for _, target := range tc.wantIs {
					if !errors.Is(err, target) {
						t.Fatalf("error %v does not wrap %v", err, target)
					}
				}
				if tc.forbidErrIs != nil && errors.Is(err, tc.forbidErrIs) {
					t.Fatalf("error %v should not wrap %v", err, tc.forbidErrIs)
				}
				if out.Len() != 0 {
					t.Fatalf("expected empty stdout on error, got %q", out.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if out.String() != "System proxy disabled\n" {
				t.Fatalf("stdout = %q, want %q", out.String(), "System proxy disabled\n")
			}
		})
	}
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

func TestProxyOnCmd_GlobalModeAndPortOverride(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[server]\nport = 7654\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	origConfigFile := configFile
	origPortFlag := portFlag
	origModeFlag := proxyOnModeFlag
	origForceFlag := proxyOnForceFlag
	origSetGlobal := setSystemGlobal
	origProbe := probeProxyPortFn
	t.Cleanup(func() {
		configFile = origConfigFile
		portFlag = origPortFlag
		proxyOnModeFlag = origModeFlag
		proxyOnForceFlag = origForceFlag
		setSystemGlobal = origSetGlobal
		probeProxyPortFn = origProbe
	})
	configFile = cfgPath
	portFlag = 19090
	proxyOnModeFlag = "global"
	proxyOnForceFlag = false
	probeProxyPortFn = func(int) portProbe {
		return portProbe{occupied: true, owner: "snirect"}
	}

	var gotHost string
	var gotPort int
	setSystemGlobal = func(host string, port int) error {
		gotHost = host
		gotPort = port
		return nil
	}

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)

	if err := proxyOnCmd.RunE(cmd, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotHost != "127.0.0.1" || gotPort != 19090 {
		t.Fatalf("SetGlobalProxy called with (%q, %d), want (127.0.0.1, 19090)", gotHost, gotPort)
	}
	want := "System global proxy enabled: 127.0.0.1:19090\n"
	if out.String() != want {
		t.Fatalf("stdout = %q, want %q", out.String(), want)
	}
}

func TestProxyEnv_GlobalModeLifecycle(t *testing.T) {
	origSetGlobal := setSystemGlobal
	origClearGlobal := clearSystemGlobal
	origSetPAC := setSystemPAC
	origClearPAC := clearSystemPAC
	t.Cleanup(func() {
		setSystemGlobal = origSetGlobal
		clearSystemGlobal = origClearGlobal
		setSystemPAC = origSetPAC
		clearSystemPAC = origClearPAC
	})

	pacCalled := false
	setSystemPAC = func(string) error { pacCalled = true; return nil }
	clearSystemPAC = func() error { pacCalled = true; return nil }

	var gotHost string
	var gotPort int
	setSystemGlobal = func(host string, port int) error {
		gotHost = host
		gotPort = port
		return nil
	}
	clearGlobalCalled := false
	clearSystemGlobal = func() error {
		clearGlobalCalled = true
		return nil
	}

	var stderr bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetErr(&stderr)

	env := &ProxyEnv{
		Cfg: &config.Config{
			Server: config.ServerConfig{ProxyMode: config.ProxyModeGlobal},
		},
	}
	env.enableSystemProxy(cmd, 8888)

	if pacCalled {
		t.Fatal("PAC must not be called in global proxy mode")
	}
	if gotHost != "127.0.0.1" || gotPort != 8888 {
		t.Fatalf("SetGlobalProxy(%q, %d), want (127.0.0.1, 8888)", gotHost, gotPort)
	}
	if !env.globalProxySet {
		t.Fatal("env.globalProxySet must be true")
	}

	env.Cleanup()
	if !clearGlobalCalled {
		t.Fatal("Cleanup must call clearSystemGlobal when env.globalProxySet is true")
	}
}

func TestProxyEnvCmd_AllShellsAndPortProbe(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[server]\nport = 7654\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	origConfigFile := configFile
	origPortFlag := portFlag
	origUnset := proxyEnvUnset
	origShell := proxyEnvShell
	origProbe := probeProxyPortFn
	t.Cleanup(func() {
		configFile = origConfigFile
		portFlag = origPortFlag
		proxyEnvUnset = origUnset
		proxyEnvShell = origShell
		probeProxyPortFn = origProbe
	})
	configFile = cfgPath

	tests := []struct {
		name     string
		shell    string
		port     int
		unset    bool
		probe    portProbe
		wantOut  string
		wantWarn string
	}{
		{
			name:  "fish set with -p 18080 and listening snirect",
			shell: "fish",
			port:  18080,
			unset: false,
			probe: portProbe{occupied: true, owner: "snirect"},
			wantOut: "set -gx http_proxy http://127.0.0.1:18080\n" +
				"set -gx https_proxy http://127.0.0.1:18080\n" +
				"set -gx HTTP_PROXY http://127.0.0.1:18080\n" +
				"set -gx HTTPS_PROXY http://127.0.0.1:18080\n",
		},
		{
			name:  "fish unset",
			shell: "fish",
			port:  18080,
			unset: true,
			probe: portProbe{occupied: false},
			wantOut: "set -e http_proxy\n" +
				"set -e https_proxy\n" +
				"set -e HTTP_PROXY\n" +
				"set -e HTTPS_PROXY\n",
		},
		{
			name:  "posix bash set warns when not listening",
			shell: "bash",
			port:  0,
			unset: false,
			probe: portProbe{occupied: false},
			wantOut: "export http_proxy=http://127.0.0.1:7654\n" +
				"export https_proxy=http://127.0.0.1:7654\n" +
				"export HTTP_PROXY=http://127.0.0.1:7654\n" +
				"export HTTPS_PROXY=http://127.0.0.1:7654\n",
			wantWarn: "WARNING: Snirect does not appear to be listening on port 7654",
		},
		{
			name:  "posix zsh unset",
			shell: "zsh",
			port:  0,
			unset: true,
			probe: portProbe{occupied: false},
			wantOut: "unset http_proxy\n" +
				"unset https_proxy\n" +
				"unset HTTP_PROXY\n" +
				"unset HTTPS_PROXY\n",
		},
		{
			name:  "pwsh set",
			shell: "pwsh",
			port:  0,
			unset: false,
			probe: portProbe{occupied: true, owner: "snirect.exe"},
			wantOut: "$env:http_proxy = \"http://127.0.0.1:7654\"\n" +
				"$env:https_proxy = \"http://127.0.0.1:7654\"\n" +
				"$env:HTTP_PROXY = \"http://127.0.0.1:7654\"\n" +
				"$env:HTTPS_PROXY = \"http://127.0.0.1:7654\"\n",
		},
		{
			name:  "powershell unset",
			shell: "powershell",
			port:  0,
			unset: true,
			probe: portProbe{occupied: false},
			wantOut: "$env:http_proxy = $null\n" +
				"$env:https_proxy = $null\n" +
				"$env:HTTP_PROXY = $null\n" +
				"$env:HTTPS_PROXY = $null\n",
		},
		{
			name:  "cmd set",
			shell: "cmd",
			port:  0,
			unset: false,
			probe: portProbe{occupied: true, owner: "snirect"},
			wantOut: "set http_proxy=http://127.0.0.1:7654\n" +
				"set https_proxy=http://127.0.0.1:7654\n" +
				"set HTTP_PROXY=http://127.0.0.1:7654\n" +
				"set HTTPS_PROXY=http://127.0.0.1:7654\n",
		},
		{
			name:  "cmd unset",
			shell: "cmd",
			port:  0,
			unset: true,
			probe: portProbe{occupied: false},
			wantOut: "set http_proxy=\n" +
				"set https_proxy=\n" +
				"set HTTP_PROXY=\n" +
				"set HTTPS_PROXY=\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			portFlag = tc.port
			proxyEnvShell = tc.shell
			proxyEnvUnset = tc.unset
			var probedPort int
			probeProxyPortFn = func(p int) portProbe {
				probedPort = p
				return tc.probe
			}

			var stdout, stderr bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)

			if err := proxyEnvCmd.RunE(cmd, nil); err != nil {
				t.Fatalf("proxyEnvCmd.RunE: %v", err)
			}
			if stdout.String() != tc.wantOut {
				t.Fatalf("stdout =\n%q\nwant:\n%q", stdout.String(), tc.wantOut)
			}
			if tc.wantWarn != "" {
				if !strings.Contains(stderr.String(), tc.wantWarn) {
					t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.wantWarn)
				}
			} else if stderr.Len() != 0 {
				t.Fatalf("expected empty stderr, got %q", stderr.String())
			}
			if !tc.unset {
				wantPort := 7654
				if tc.port > 0 {
					wantPort = tc.port
				}
				if probedPort != wantPort {
					t.Fatalf("probedPort = %d, want %d", probedPort, wantPort)
				}
			}
		})
	}

	t.Run("unsupported shell returns error", func(t *testing.T) {
		proxyEnvShell = "nushell"
		proxyEnvUnset = false
		cmd := &cobra.Command{}
		if err := proxyEnvCmd.RunE(cmd, nil); err == nil {
			t.Fatal("expected error for unsupported shell")
		}
	})
}

func TestProxyOnCmd_PortProbeGuardAndForce(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[server]\nport = 18081\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	origConfigFile := configFile
	origPortFlag := portFlag
	origModeFlag := proxyOnModeFlag
	origForceFlag := proxyOnForceFlag
	origSetPAC := setSystemPAC
	origSetGlobal := setSystemGlobal
	origProbe := probeProxyPortFn
	t.Cleanup(func() {
		configFile = origConfigFile
		portFlag = origPortFlag
		proxyOnModeFlag = origModeFlag
		proxyOnForceFlag = origForceFlag
		setSystemPAC = origSetPAC
		setSystemGlobal = origSetGlobal
		probeProxyPortFn = origProbe
	})

	configFile = cfgPath
	portFlag = 0

	t.Run("blocks PAC when port is not listening", func(t *testing.T) {
		proxyOnModeFlag = "pac"
		proxyOnForceFlag = false
		called := false
		setSystemPAC = func(string) error { called = true; return nil }
		probeProxyPortFn = func(int) portProbe { return portProbe{occupied: false} }

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)

		err := proxyOnCmd.RunE(cmd, nil)
		if err == nil {
			t.Fatal("expected error when port is not listening")
		}
		if called {
			t.Fatal("SetPAC must not be called when port is closed")
		}
		for _, want := range []string{"18081", "snirect run", "--force"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q missing %q", err.Error(), want)
			}
		}
	})

	t.Run("blocks global when port is owned by another process", func(t *testing.T) {
		proxyOnModeFlag = "global"
		proxyOnForceFlag = false
		called := false
		setSystemGlobal = func(string, int) error { called = true; return nil }
		probeProxyPortFn = func(int) portProbe { return portProbe{occupied: true, owner: "nginx"} }

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)

		err := proxyOnCmd.RunE(cmd, nil)
		if err == nil {
			t.Fatal("expected error when port is owned by nginx")
		}
		if called {
			t.Fatal("SetGlobalProxy must not be called when foreign process owns port")
		}
		for _, want := range []string{"nginx", "--force"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q missing %q", err.Error(), want)
			}
		}
	})

	t.Run("allows enabling with --force even when port is closed", func(t *testing.T) {
		proxyOnModeFlag = "pac"
		proxyOnForceFlag = true
		called := false
		setSystemPAC = func(string) error { called = true; return nil }
		probeProxyPortFn = func(int) portProbe { return portProbe{occupied: false} }

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)

		if err := proxyOnCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("unexpected error with --force: %v", err)
		}
		if !called {
			t.Fatal("expected SetPAC to be called when --force is set")
		}
	})
}

func TestProxyStatusAndRenderStatus_ShowsModeAndRedactedUpstream(t *testing.T) {
	origStatusFn := systemProxyStatusFn
	origLoadCfg := loadAppConfigFn
	t.Cleanup(func() {
		systemProxyStatusFn = origStatusFn
		loadAppConfigFn = origLoadCfg
	})

	cfgWithUpstream := &config.Config{
		Server: config.ServerConfig{
			Port: 7654,
			Upstream: config.UpstreamConfig{
				URL: "http://alice:supersecret@127.0.0.1:8080",
			},
		},
	}

	tests := []struct {
		name         string
		status       sysproxy.ProxyStatus
		cfg          *config.Config
		wantSubstr   []string
		forbidSubstr []string
	}{
		{
			name:         "pac mode with redacted upstream",
			status:       sysproxy.ProxyStatus{Enabled: true, Mode: sysproxy.ProxyModePAC},
			cfg:          cfgWithUpstream,
			wantSubstr:   []string{"System proxy: enabled (pac)", "Upstream proxy: http://***@127.0.0.1:8080"},
			forbidSubstr: []string{"alice", "supersecret"},
		},
		{
			name:       "global mode without upstream",
			status:     sysproxy.ProxyStatus{Enabled: true, Mode: sysproxy.ProxyModeGlobal},
			cfg:        &config.Config{},
			wantSubstr: []string{"System proxy: enabled (global)"},
		},
		{
			name:       "disabled mode",
			status:     sysproxy.ProxyStatus{Enabled: false, Mode: sysproxy.ProxyModeNone},
			cfg:        &config.Config{},
			wantSubstr: []string{"System proxy: disabled"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			systemProxyStatusFn = func() sysproxy.ProxyStatus { return tc.status }
			loadAppConfigFn = func() (*config.Config, string, error) { return tc.cfg, "", nil }

			var out bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&out)
			proxyStatusCmd.Run(cmd, nil)

			got := out.String()
			for _, w := range tc.wantSubstr {
				if !strings.Contains(got, w) {
					t.Fatalf("proxy status output missing %q:\n%s", w, got)
				}
			}
			for _, f := range tc.forbidSubstr {
				if strings.Contains(got, f) {
					t.Fatalf("proxy status output leaked %q:\n%s", f, got)
				}
			}
		})
	}

	t.Run("renderStatusTo displays proxy mode and redacted upstream", func(t *testing.T) {
		var out bytes.Buffer
		renderStatusTo(&out, statusView{
			appDir:          "/tmp/snirect",
			configPort:      7654,
			systemProxy:     true,
			systemProxyMode: sysproxy.ProxyModeGlobal,
			upstreamProxy:   cfgWithUpstream.Server.Upstream.RedactedURL(),
		})
		got := out.String()
		for _, want := range []string{"enabled", "(global)", "Upstream:", "http://***@127.0.0.1:8080"} {
			if !strings.Contains(got, want) {
				t.Fatalf("renderStatusTo missing %q:\n%s", want, got)
			}
		}
		if strings.Contains(got, "supersecret") || strings.Contains(got, "alice") {
			t.Fatalf("renderStatusTo leaked credentials:\n%s", got)
		}
	})
}
