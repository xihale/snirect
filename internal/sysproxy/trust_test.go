package sysproxy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func resetTrustSeams(t *testing.T) {
	t.Helper()
	origLookPath := lookPathFn
	origRunCmd := runCmdFn
	origUserHome := userHomeDirFn
	origGOOS := currentGOOS
	origCheckCert := checkCertStatusFn
	t.Cleanup(func() {
		lookPathFn = origLookPath
		runCmdFn = origRunCmd
		userHomeDirFn = origUserHome
		currentGOOS = origGOOS
		checkCertStatusFn = origCheckCert
	})
}

func TestCertutilNotFoundErrorRecommendsLibnss3Tools(t *testing.T) {
	err := CertutilNotFoundError()
	msg := err.Error()
	if !strings.Contains(msg, "libnss3-tools") {
		t.Fatalf("expected libnss3-tools in error, got %q", msg)
	}
	if strings.Contains(msg, "nss-tools") {
		t.Fatalf("must not recommend nonexistent package nss-tools, got %q", msg)
	}
}

func TestInspectTrust_LinuxAllStores(t *testing.T) {
	resetTrustSeams(t)

	home := t.TempDir()
	certPath := filepath.Join(home, "root.crt")
	if err := os.WriteFile(certPath, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Create Linux Chrome NSS db and two Firefox profiles.
	chromeDir := filepath.Join(home, ".pki", "nssdb")
	if err := os.MkdirAll(chromeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(chromeDir, "cert9.db"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}

	ff1 := filepath.Join(home, ".mozilla", "firefox", "abc.default-release")
	ff2 := filepath.Join(home, ".zen", "xyz.default")
	for _, dir := range []string{ff1, ff2} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cert9.db"), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	currentGOOS = func() string { return "linux" }
	userHomeDirFn = func() (string, error) { return home, nil }
	checkCertStatusFn = func(string) (bool, error) { return true, nil }
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }

	t.Run("chrome untrusted and firefox partially trusted", func(t *testing.T) {
		runCmdFn = func(name string, args ...string) error {
			// args: -L -d sql:<dir> -n Snirect Root CA
			if len(args) >= 3 && args[2] == "sql:"+ff1 {
				return nil
			}
			return errors.New("not found")
		}

		report := InspectTrust(certPath)
		if !report.CertExists {
			t.Fatal("expected CertExists=true")
		}
		if report.System.State != TrustInstalled {
			t.Fatalf("System.State = %q, want installed", report.System.State)
		}
		if !report.Chrome.Present || report.Chrome.State != TrustNotInstalled {
			t.Fatalf("Chrome = %+v, want present + not installed", report.Chrome)
		}
		if report.Chrome.FixHint != "snirect cert install" {
			t.Fatalf("Chrome.FixHint = %q, want snirect cert install", report.Chrome.FixHint)
		}
		if !report.Firefox.Present || report.Firefox.State != TrustNotInstalled {
			t.Fatalf("Firefox = %+v, want present + not installed", report.Firefox)
		}
		if !strings.Contains(report.Firefox.Detail, "1/2 profiles trusted") {
			t.Fatalf("Firefox.Detail = %q, want partial profile count", report.Firefox.Detail)
		}
		if report.Firefox.FixHint != "snirect cert install --firefox" {
			t.Fatalf("Firefox.FixHint = %q, want snirect cert install --firefox", report.Firefox.FixHint)
		}
		if got := len(report.UntrustedBrowserStores()); got != 2 {
			t.Fatalf("UntrustedBrowserStores len = %d, want 2", got)
		}
	})

	t.Run("all stores trusted", func(t *testing.T) {
		runCmdFn = func(name string, args ...string) error { return nil }

		report := InspectTrust(certPath)
		if report.Chrome.State != TrustInstalled {
			t.Fatalf("Chrome.State = %q, want installed", report.Chrome.State)
		}
		if report.Firefox.State != TrustInstalled {
			t.Fatalf("Firefox.State = %q, want installed", report.Firefox.State)
		}
		if got := len(report.UntrustedBrowserStores()); got != 0 {
			t.Fatalf("UntrustedBrowserStores len = %d, want 0", got)
		}
	})

	t.Run("missing certutil surfaces unknown with libnss3-tools", func(t *testing.T) {
		lookPathFn = func(string) (string, error) { return "", errors.New("not found") }

		report := InspectTrust(certPath)
		if report.Chrome.State != TrustUnknown || !strings.Contains(report.Chrome.Detail, "libnss3-tools") {
			t.Fatalf("Chrome = %+v, want unknown with libnss3-tools", report.Chrome)
		}
		if report.Firefox.State != TrustUnknown || !strings.Contains(report.Firefox.Detail, "libnss3-tools") {
			t.Fatalf("Firefox = %+v, want unknown with libnss3-tools", report.Firefox)
		}
	})
}

func TestInspectTrust_AbsentBrowserStoresAndMissingCert(t *testing.T) {
	resetTrustSeams(t)

	home := t.TempDir()
	currentGOOS = func() string { return "linux" }
	userHomeDirFn = func() (string, error) { return home, nil }
	lookPathFn = func(string) (string, error) { return "", errors.New("not found") }

	report := InspectTrust(filepath.Join(home, "missing.crt"))
	if report.CertExists {
		t.Fatal("expected CertExists=false")
	}
	if report.Chrome.Present || report.Chrome.State != TrustNotApplicable {
		t.Fatalf("Chrome = %+v, want absent", report.Chrome)
	}
	if report.Firefox.Present || report.Firefox.State != TrustNotApplicable {
		t.Fatalf("Firefox = %+v, want absent", report.Firefox)
	}
	if got := len(report.PresentStores()); got != 1 {
		t.Fatalf("PresentStores len = %d, want 1 (System only)", got)
	}

	if err := InstallChromeCert(filepath.Join(home, "missing.crt")); !errors.Is(err, ErrChromeNSSNotFound) {
		t.Fatalf("InstallChromeCert = %v, want ErrChromeNSSNotFound", err)
	}
	if err := InstallFirefoxCert(filepath.Join(home, "missing.crt")); !errors.Is(err, ErrNoFirefoxProfiles) {
		t.Fatalf("InstallFirefoxCert = %v, want ErrNoFirefoxProfiles", err)
	}
}
