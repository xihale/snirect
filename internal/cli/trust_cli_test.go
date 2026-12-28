package cli

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/service"
	"github.com/xihale/snirect/internal/sysproxy"
)

func resetCLISeams(t testing.TB) {
	t.Helper()
	origSetupCA := setupCAFn
	origLoadCfg := loadAppConfigFn
	origInstallSys := installSystemCertFn
	origForceSys := forceInstallCertFn
	origCheckSys := checkSystemCertFn
	origInstallChrome := installChromeCertFn
	origInstallFirefox := installFirefoxCertFn
	origEnsureChrome := ensureChromeCertFn
	origEnsureFirefox := ensureFirefoxCertFn
	origHasChrome := hasChromeNSSDBFn
	origHasFirefox := hasFirefoxProfilesFn
	origInspect := inspectTrustFn
	origHasTool := hasToolFn
	origHasNSSCertutil := hasNSSCertutilFn
	origWinForkWarn := winFirefoxForkWarnFn
	origSvcInstall := serviceInstallFn
	origGOOS := cliGOOS
	origCertFirefox := certFirefox
	origSvcSetProxy := svcSetProxy
	origSvcSkipCertCheck := svcSkipCertCheck

	t.Cleanup(func() {
		setupCAFn = origSetupCA
		loadAppConfigFn = origLoadCfg
		installSystemCertFn = origInstallSys
		forceInstallCertFn = origForceSys
		checkSystemCertFn = origCheckSys
		installChromeCertFn = origInstallChrome
		installFirefoxCertFn = origInstallFirefox
		ensureChromeCertFn = origEnsureChrome
		ensureFirefoxCertFn = origEnsureFirefox
		hasChromeNSSDBFn = origHasChrome
		hasFirefoxProfilesFn = origHasFirefox
		inspectTrustFn = origInspect
		hasToolFn = origHasTool
		hasNSSCertutilFn = origHasNSSCertutil
		winFirefoxForkWarnFn = origWinForkWarn
		serviceInstallFn = origSvcInstall
		cliGOOS = origGOOS
		certFirefox = origCertFirefox
		svcSetProxy = origSvcSetProxy
		svcSkipCertCheck = origSvcSkipCertCheck
	})
}

func TestCertInstallPrivilegeHintsAndHelpText(t *testing.T) {
	if got := certInstallPrivilegeHint("linux"); !strings.Contains(got, "sudo") {
		t.Fatalf("linux hint = %q, want sudo", got)
	}
	if got := certInstallPrivilegeHint("darwin"); !strings.Contains(strings.ToLower(got), "keychain") {
		t.Fatalf("darwin hint = %q, want keychain", got)
	}
	winHint := certInstallPrivilegeHint("windows")
	if !strings.Contains(strings.ToLower(winHint), "no admin") {
		t.Fatalf("windows hint = %q, want no admin mention", winHint)
	}
	if strings.Contains(certInstallCmd.Long, "(requires admin)") {
		t.Fatalf("certInstallCmd.Long must not claim Windows requires admin: %q", certInstallCmd.Long)
	}
}

func TestCertInstallReportsPerStoreOutcomesAndErrors(t *testing.T) {
	resetCLISeams(t)

	appDir := t.TempDir()
	setupCAFn = func() error { return nil }
	loadAppConfigFn = func() (*config.Config, string, error) { return &config.Config{}, appDir, nil }
	installSystemCertFn = func(string) (bool, error) { return true, nil }
	cliGOOS = func() string { return "linux" }

	t.Run("surfaces chrome and firefox certutil failures without discarding", func(t *testing.T) {
		certFirefox = false
		hasChromeNSSDBFn = func() bool { return true }
		hasFirefoxProfilesFn = func() bool { return true }
		installChromeCertFn = func(string) error { return sysproxy.CertutilNotFoundError() }
		installFirefoxCertFn = func(string) error { return sysproxy.CertutilNotFoundError() }

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)

		if err := certInstallCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got := out.String()
		for _, want := range []string{
			"System:     installed",
			"Chrome NSS: failed",
			"Firefox:    failed",
			"libnss3-tools",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("skips absent browser stores non-fatally", func(t *testing.T) {
		certFirefox = false
		hasChromeNSSDBFn = func() bool { return false }
		hasFirefoxProfilesFn = func() bool { return false }

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)

		if err := certInstallCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got := out.String()
		for _, want := range []string{
			"System:     installed",
			"Chrome NSS: skipped",
			"Firefox:    skipped",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("returns error when --firefox is explicitly set and firefox fails", func(t *testing.T) {
		certFirefox = true
		hasChromeNSSDBFn = func() bool { return false }
		hasFirefoxProfilesFn = func() bool { return true }
		installFirefoxCertFn = func(string) error { return sysproxy.CertutilNotFoundError() }

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)

		err := certInstallCmd.RunE(cmd, nil)
		if err == nil || !strings.Contains(err.Error(), "libnss3-tools") {
			t.Fatalf("expected firefox error with libnss3-tools, got %v", err)
		}
	})
}

func TestCertStatusAndStatusRenderBrowserTrustGaps(t *testing.T) {
	resetCLISeams(t)

	appDir := t.TempDir()
	loadAppConfigFn = func() (*config.Config, string, error) { return &config.Config{}, appDir, nil }

	t.Run("missing certificate prompts snirect cert install", func(t *testing.T) {
		inspectTrustFn = func(p string) sysproxy.TrustReport {
			return sysproxy.TrustReport{CertPath: p, CertExists: false}
		}

		var certOut bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&certOut)
		if err := certStatusCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("certStatusCmd error: %v", err)
		}
		if !strings.Contains(certOut.String(), "snirect cert install") {
			t.Fatalf("cert status missing snirect cert install hint:\n%s", certOut.String())
		}

		var statusOut bytes.Buffer
		renderStatusTo(&statusOut, statusView{
			appDir:      appDir,
			trustReport: sysproxy.TrustReport{CertPath: certPath(appDir), CertExists: false},
		})
		if !strings.Contains(statusOut.String(), "snirect cert install") {
			t.Fatalf("status missing snirect cert install hint:\n%s", statusOut.String())
		}
		if strings.Contains(statusOut.String(), "run snirect to generate") {
			t.Fatalf("status still contains old bare snirect hint:\n%s", statusOut.String())
		}
	})

	t.Run("reports untrusted Chrome NSS and Firefox even when System is trusted", func(t *testing.T) {
		report := sysproxy.TrustReport{
			CertPath:   certPath(appDir),
			CertExists: true,
			System:     sysproxy.StoreTrust{Name: "System", Present: true, State: sysproxy.TrustInstalled},
			Chrome:     sysproxy.StoreTrust{Name: "Chrome NSS", Present: true, State: sysproxy.TrustNotInstalled, FixHint: "snirect cert install"},
			Firefox:    sysproxy.StoreTrust{Name: "Firefox", Present: true, State: sysproxy.TrustNotInstalled, Detail: "0/1 profiles", FixHint: "snirect cert install --firefox"},
		}
		inspectTrustFn = func(string) sysproxy.TrustReport { return report }

		var certOut bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&certOut)
		if err := certStatusCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("certStatusCmd error: %v", err)
		}
		for _, want := range []string{"System:", "installed", "Chrome NSS:", "not installed", "snirect cert install", "Firefox:", "snirect cert install --firefox"} {
			if !strings.Contains(certOut.String(), want) {
				t.Fatalf("cert status missing %q:\n%s", want, certOut.String())
			}
		}

		var statusOut bytes.Buffer
		renderStatusTo(&statusOut, statusView{
			appDir:      appDir,
			trustReport: report,
		})
		for _, want := range []string{"System:", "installed", "Chrome NSS:", "not installed", "snirect cert install", "Firefox:", "snirect cert install --firefox"} {
			if !strings.Contains(statusOut.String(), want) {
				t.Fatalf("status output missing %q:\n%s", want, statusOut.String())
			}
		}
	})
}

func TestServiceInstallGatesPACOnCATrust(t *testing.T) {
	resetCLISeams(t)

	appDir := t.TempDir()
	loadAppConfigFn = func() (*config.Config, string, error) { return &config.Config{}, appDir, nil }

	t.Run("blocks -s when CA is missing", func(t *testing.T) {
		svcSetProxy = true
		svcSkipCertCheck = false
		called := false
		serviceInstallFn = func(service.Options) error {
			called = true
			return nil
		}
		inspectTrustFn = func(p string) sysproxy.TrustReport {
			return sysproxy.TrustReport{CertPath: p, CertExists: false}
		}

		cmd := &cobra.Command{}
		err := serviceInstallCmd.RunE(cmd, nil)
		if err == nil {
			t.Fatal("expected error when CA is missing")
		}
		if called {
			t.Fatal("service.Install must not be called before CA trust is verified")
		}
		for _, want := range []string{"snirect cert install", "--skip-cert-check", "sudo"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error missing %q: %v", want, err)
			}
		}
	})

	t.Run("blocks -s when OS trust is not installed", func(t *testing.T) {
		svcSetProxy = true
		svcSkipCertCheck = false
		called := false
		serviceInstallFn = func(service.Options) error {
			called = true
			return nil
		}
		inspectTrustFn = func(p string) sysproxy.TrustReport {
			return sysproxy.TrustReport{
				CertPath:   p,
				CertExists: true,
				System:     sysproxy.StoreTrust{Name: "System", Present: true, State: sysproxy.TrustNotInstalled},
			}
		}

		cmd := &cobra.Command{}
		err := serviceInstallCmd.RunE(cmd, nil)
		if err == nil {
			t.Fatal("expected error when OS trust is missing")
		}
		if called {
			t.Fatal("service.Install must not be called when OS trust is missing")
		}
	})

	t.Run("allows -s with --skip-cert-check", func(t *testing.T) {
		svcSetProxy = true
		svcSkipCertCheck = true
		called := false
		serviceInstallFn = func(opts service.Options) error {
			called = opts.SetProxy
			return nil
		}
		inspectTrustFn = func(p string) sysproxy.TrustReport {
			return sysproxy.TrustReport{CertPath: p, CertExists: false}
		}

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := serviceInstallCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("unexpected error with --skip-cert-check: %v", err)
		}
		if !called {
			t.Fatal("expected service.Install to be called with SetProxy=true")
		}
		if !strings.Contains(out.String(), "Next: snirect cert install") {
			t.Fatalf("expected post-install cert hint, got:\n%s", out.String())
		}
	})

	t.Run("proceeds when OS trusted and warns on untrusted browser stores", func(t *testing.T) {
		svcSetProxy = true
		svcSkipCertCheck = false
		called := false
		serviceInstallFn = func(opts service.Options) error {
			called = opts.SetProxy
			return nil
		}
		inspectTrustFn = func(p string) sysproxy.TrustReport {
			return sysproxy.TrustReport{
				CertPath:   p,
				CertExists: true,
				System:     sysproxy.StoreTrust{Name: "System", Present: true, State: sysproxy.TrustInstalled},
				Chrome:     sysproxy.StoreTrust{Name: "Chrome NSS", Present: true, State: sysproxy.TrustNotInstalled, FixHint: "snirect cert install"},
				Firefox:    sysproxy.StoreTrust{Name: "Firefox", Present: true, State: sysproxy.TrustNotInstalled, FixHint: "snirect cert install --firefox"},
			}
		}

		var out, errOut bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		cmd.SetErr(&errOut)
		if err := serviceInstallCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !called {
			t.Fatal("expected service.Install to be called")
		}
		warn := errOut.String()
		for _, want := range []string{"Chrome NSS", "snirect cert install", "Firefox", "snirect cert install --firefox"} {
			if !strings.Contains(warn, want) {
				t.Fatalf("stderr warning missing %q:\n%s", want, warn)
			}
		}
	})
}

func TestInstallCAAttemptsBrowserNSSUpdates(t *testing.T) {
	resetCLISeams(t)

	appDir := t.TempDir()
	if err := os.MkdirAll(certDir(appDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath(appDir), []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("INVOCATION_ID", "")
	installSystemCertFn = func(string) (bool, error) { return false, nil }
	hasChromeNSSDBFn = func() bool { return true }
	hasFirefoxProfilesFn = func() bool { return true }
	hasToolFn = func(name string) bool { return name == "certutil" }

	chromeCalled := false
	firefoxCalled := false
	installChromeCertFn = func(string) error {
		chromeCalled = true
		return nil
	}
	installFirefoxCertFn = func(string) error {
		firefoxCalled = true
		return errors.New("profile locked")
	}

	installCA(&config.Config{CAInstall: "auto"}, appDir)
	if !chromeCalled {
		t.Fatal("expected installCA to attempt Chrome NSS install")
	}
	if !firefoxCalled {
		t.Fatal("expected installCA to attempt Firefox NSS install")
	}
}

func TestInstallBrowserNSSCerts_ConcurrentAndModeAware(t *testing.T) {
	resetCLISeams(t)

	appDir := t.TempDir()
	if err := os.MkdirAll(certDir(appDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath(appDir), []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("INVOCATION_ID", "")
	installSystemCertFn = func(string) (bool, error) { return false, nil }
	forceInstallCertFn = func(string) (bool, error) { return true, nil }

	t.Run("runs Chrome NSS and Firefox concurrently in auto mode via Ensure*", func(t *testing.T) {
		started := make(chan string, 2)
		release := make(chan struct{})
		waitBarrier := func(name string) {
			started <- name
			select {
			case <-release:
			case <-time.After(2 * time.Second):
			}
		}

		var forcedCalled atomic.Bool
		installChromeCertFn = func(string) error {
			forcedCalled.Store(true)
			return nil
		}
		installFirefoxCertFn = func(string) error {
			forcedCalled.Store(true)
			return nil
		}
		ensureChromeCertFn = func(string) error {
			waitBarrier("chrome")
			return nil
		}
		ensureFirefoxCertFn = func(string) error {
			waitBarrier("firefox")
			return nil
		}

		done := make(chan struct{})
		go func() {
			installCA(&config.Config{CAInstall: "auto"}, appDir)
			close(done)
		}()

		seen := make(map[string]bool, 2)
		timeout := time.After(1 * time.Second)
		for len(seen) < 2 {
			select {
			case name := <-started:
				seen[name] = true
			case <-timeout:
				close(release)
				t.Fatalf("expected Chrome NSS and Firefox updates to run concurrently, only saw %v", seen)
			}
		}
		close(release)
		<-done

		if forcedCalled.Load() {
			t.Fatal("auto mode must use Ensure* rather than forced Install* when Ensure* is active")
		}
	})

	t.Run("always mode uses forced Install* instead of Ensure*", func(t *testing.T) {
		var ensureCalled atomic.Bool
		var chromeForced, firefoxForced atomic.Bool

		ensureChromeCertFn = func(string) error {
			ensureCalled.Store(true)
			return nil
		}
		ensureFirefoxCertFn = func(string) error {
			ensureCalled.Store(true)
			return nil
		}
		installChromeCertFn = func(string) error {
			chromeForced.Store(true)
			return nil
		}
		installFirefoxCertFn = func(string) error {
			firefoxForced.Store(true)
			return nil
		}

		installCA(&config.Config{CAInstall: "always"}, appDir)

		if ensureCalled.Load() {
			t.Fatal("always mode must not call idempotent Ensure* functions")
		}
		if !chromeForced.Load() || !firefoxForced.Load() {
			t.Fatalf("always mode must call both InstallChromeCert and InstallFirefoxCert (chrome=%v, firefox=%v)", chromeForced.Load(), firefoxForced.Load())
		}
	})
}

func TestCertStatusRendersPerStoreNSSSubStoresAndWindowsForkWarning(t *testing.T) {
	resetCLISeams(t)

	appDir := t.TempDir()
	loadAppConfigFn = func() (*config.Config, string, error) { return &config.Config{}, appDir, nil }

	t.Run("cert status renders Chrome/Steam NSS per-store breakdown", func(t *testing.T) {
		inspectTrustFn = func(p string) sysproxy.TrustReport {
			return sysproxy.TrustReport{
				CertPath:   p,
				CertExists: true,
				System:     sysproxy.StoreTrust{Name: "System", Present: true, State: sysproxy.TrustInstalled},
				Chrome: sysproxy.StoreTrust{
					Name:    "Chrome NSS",
					Present: true,
					State:   sysproxy.TrustNotInstalled,
					Detail:  "1/2 stores trusted",
					FixHint: "snirect cert install",
					SubStores: []sysproxy.StoreTrust{
						{Name: "~/.pki/nssdb", Present: true, State: sysproxy.TrustInstalled},
						{Name: "Flatpak Steam", Present: true, State: sysproxy.TrustNotInstalled, Detail: "uninitialized"},
					},
				},
			}
		}

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := certStatusCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("certStatusCmd error: %v", err)
		}
		got := out.String()
		for _, want := range []string{
			"Chrome NSS:",
			"1/2 stores trusted",
			"~/.pki/nssdb: installed",
			"Flatpak Steam: not installed (uninitialized)",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("cert status missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("cert install prints Windows Firefox fork about:config warning", func(t *testing.T) {
		setupCAFn = func() error { return nil }
		installSystemCertFn = func(string) (bool, error) { return true, nil }
		cliGOOS = func() string { return "windows" }
		hasFirefoxProfilesFn = func() bool { return true }
		installFirefoxCertFn = func(string) error { return nil }
		winFirefoxForkWarnFn = func() string {
			return "Detected Firefox fork(s) (Zen) that may ignore Mozilla's HKCU policy; if HTTPS fails, open about:config and set security.enterprise_roots.enabled = true"
		}

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := certInstallCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("certInstallCmd error: %v", err)
		}
		got := out.String()
		for _, want := range []string{"Firefox:    installed", "about:config", "security.enterprise_roots.enabled"} {
			if !strings.Contains(got, want) {
				t.Fatalf("cert install missing %q:\n%s", want, got)
			}
		}
	})
}
