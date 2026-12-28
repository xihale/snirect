package sysproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func resetTrustSeams(t *testing.T) {
	t.Helper()
	origLookPath := lookPathFn
	origRunCmd := runCmdFn
	origCmdOutput := cmdOutputFn
	origStat := statFn
	origUserHome := userHomeDirFn
	origGetEnv := getEnvFn
	origGOOS := currentGOOS
	origCheckCert := checkCertStatusFn
	origWinReadPolicy := winReadFirefoxPolicyFn
	origWinWritePolicy := winWriteFirefoxPolicyFn
	origWinDeletePolicy := winDeleteFirefoxPolicyFn
	origWinReadManaged := winReadFirefoxManagedFn
	origWinSetManaged := winSetFirefoxManagedFn
	t.Cleanup(func() {
		lookPathFn = origLookPath
		runCmdFn = origRunCmd
		cmdOutputFn = origCmdOutput
		statFn = origStat
		userHomeDirFn = origUserHome
		getEnvFn = origGetEnv
		currentGOOS = origGOOS
		checkCertStatusFn = origCheckCert
		winReadFirefoxPolicyFn = origWinReadPolicy
		winWriteFirefoxPolicyFn = origWinWritePolicy
		winDeleteFirefoxPolicyFn = origWinDeletePolicy
		winReadFirefoxManagedFn = origWinReadManaged
		winSetFirefoxManagedFn = origWinSetManaged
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

func TestWindowsFirefoxPolicyNeverInvokesCertutil(t *testing.T) {
	resetTrustSeams(t)

	appData := t.TempDir()
	ffProfile := filepath.Join(appData, "Mozilla", "Firefox", "Profiles", "abc.default-release")
	if err := os.MkdirAll(ffProfile, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ffProfile, "cert9.db"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(appData, "root.crt")
	if err := os.WriteFile(certPath, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}

	currentGOOS = func() string { return "windows" }
	getEnvFn = func(key string) string {
		if key == "APPDATA" {
			return appData
		}
		return ""
	}
	checkCertStatusFn = func(string) (bool, error) { return true, nil }
	lookPathFn = func(file string) (string, error) {
		t.Fatalf("Windows Firefox trust must never call LookPath(%q)", file)
		return "", errors.New("unexpected")
	}
	runCmdFn = func(name string, args ...string) error {
		t.Fatalf("Windows Firefox trust must never invoke %q with args %v", name, args)
		return errors.New("unexpected")
	}

	t.Run("installs, inspects, and uninstalls Snirect-managed HKCU policy", func(t *testing.T) {
		var policyVal uint32
		policyExists := false
		managed := false

		winReadFirefoxPolicyFn = func() (uint32, bool, error) { return policyVal, policyExists, nil }
		winWriteFirefoxPolicyFn = func(v uint32) error {
			policyVal = v
			policyExists = true
			return nil
		}
		winDeleteFirefoxPolicyFn = func() error {
			policyVal = 0
			policyExists = false
			return nil
		}
		winReadFirefoxManagedFn = func() (bool, error) { return managed, nil }
		winSetFirefoxManagedFn = func(m bool) error {
			managed = m
			return nil
		}

		// Before install: not installed.
		report := InspectTrust(certPath)
		if !report.Firefox.Present || report.Firefox.State != TrustNotInstalled {
			t.Fatalf("before install Firefox = %+v, want present + not installed", report.Firefox)
		}

		if err := InstallFirefoxCert(certPath); err != nil {
			t.Fatalf("InstallFirefoxCert error: %v", err)
		}
		if !policyExists || policyVal != 1 || !managed {
			t.Fatalf("policy state = (exists=%v, val=%d, managed=%v), want (true, 1, true)", policyExists, policyVal, managed)
		}

		ok, err := CheckFirefoxCert()
		if err != nil || !ok {
			t.Fatalf("CheckFirefoxCert = (%v, %v), want (true, nil)", ok, err)
		}

		report = InspectTrust(certPath)
		if report.Firefox.State != TrustInstalled {
			t.Fatalf("after install Firefox = %+v, want installed", report.Firefox)
		}

		if err := UninstallFirefoxCert(); err != nil {
			t.Fatalf("UninstallFirefoxCert error: %v", err)
		}
		if policyExists || managed {
			t.Fatalf("after uninstall policy state = (exists=%v, managed=%v), want (false, false)", policyExists, managed)
		}
	})

	t.Run("preserves pre-existing enterprise ImportEnterpriseRoots=1 on install and uninstall", func(t *testing.T) {
		policyVal := uint32(1)
		policyExists := true
		managed := false
		writeCalled := false
		deleteCalled := false

		winReadFirefoxPolicyFn = func() (uint32, bool, error) { return policyVal, policyExists, nil }
		winWriteFirefoxPolicyFn = func(v uint32) error {
			writeCalled = true
			policyVal = v
			return nil
		}
		winDeleteFirefoxPolicyFn = func() error {
			deleteCalled = true
			policyExists = false
			return nil
		}
		winReadFirefoxManagedFn = func() (bool, error) { return managed, nil }
		winSetFirefoxManagedFn = func(m bool) error {
			managed = m
			return nil
		}

		if err := InstallFirefoxCert(certPath); err != nil {
			t.Fatalf("InstallFirefoxCert error: %v", err)
		}
		if writeCalled || managed {
			t.Fatalf("must not overwrite or claim pre-existing enterprise policy (writeCalled=%v, managed=%v)", writeCalled, managed)
		}

		if err := UninstallFirefoxCert(); err != nil {
			t.Fatalf("UninstallFirefoxCert error: %v", err)
		}
		if deleteCalled || !policyExists {
			t.Fatalf("must not delete pre-existing enterprise policy (deleteCalled=%v, policyExists=%v)", deleteCalled, policyExists)
		}
	})

	t.Run("refuses to overwrite pre-existing enterprise ImportEnterpriseRoots=0", func(t *testing.T) {
		winReadFirefoxPolicyFn = func() (uint32, bool, error) { return 0, true, nil }
		winReadFirefoxManagedFn = func() (bool, error) { return false, nil }
		winWriteFirefoxPolicyFn = func(uint32) error {
			t.Fatal("must not overwrite pre-existing ImportEnterpriseRoots=0")
			return nil
		}

		if err := InstallFirefoxCert(certPath); err == nil {
			t.Fatal("expected error when pre-existing ImportEnterpriseRoots=0")
		}
	})

	t.Run("warns with about:config fallback when Windows Firefox fork is detected", func(t *testing.T) {
		zenProfile := filepath.Join(appData, "Zen", "Profiles", "zen.default")
		if err := os.MkdirAll(zenProfile, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(zenProfile, "cert9.db"), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}

		winReadFirefoxPolicyFn = func() (uint32, bool, error) { return 1, true, nil }
		warn := WindowsFirefoxForkWarning()
		if !strings.Contains(warn, "Zen") || !strings.Contains(warn, "about:config") || !strings.Contains(warn, "security.enterprise_roots.enabled") {
			t.Fatalf("WindowsFirefoxForkWarning = %q, want Zen + about:config + security.enterprise_roots.enabled", warn)
		}

		report := InspectTrust(certPath)
		if !strings.Contains(report.Firefox.Detail, "about:config") {
			t.Fatalf("InspectTrust Firefox.Detail = %q, want about:config fallback", report.Firefox.Detail)
		}
	})
}

func TestResolveNSSCertutil_DarwinHomebrewProbes(t *testing.T) {
	resetTrustSeams(t)

	execFile := filepath.Join(t.TempDir(), "certutil")
	if err := os.WriteFile(execFile, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	execInfo, err := os.Stat(execFile)
	if err != nil {
		t.Fatal(err)
	}

	currentGOOS = func() string { return "darwin" }
	lookPathFn = func(string) (string, error) { return "", errors.New("not in PATH") }
	cmdOutputFn = func(string, ...string) ([]byte, error) { return nil, errors.New("no brew") }

	t.Run("finds /opt/homebrew/opt/nss/bin/certutil", func(t *testing.T) {
		statFn = func(p string) (os.FileInfo, error) {
			if p == "/opt/homebrew/opt/nss/bin/certutil" {
				return execInfo, nil
			}
			return nil, os.ErrNotExist
		}

		got, err := resolveNSSCertutil()
		if err != nil {
			t.Fatalf("resolveNSSCertutil error: %v", err)
		}
		if got != "/opt/homebrew/opt/nss/bin/certutil" {
			t.Fatalf("resolveNSSCertutil = %q, want /opt/homebrew/opt/nss/bin/certutil", got)
		}
	})

	t.Run("finds /usr/local/opt/nss/bin/certutil", func(t *testing.T) {
		statFn = func(p string) (os.FileInfo, error) {
			if p == "/usr/local/opt/nss/bin/certutil" {
				return execInfo, nil
			}
			return nil, os.ErrNotExist
		}

		got, err := resolveNSSCertutil()
		if err != nil {
			t.Fatalf("resolveNSSCertutil error: %v", err)
		}
		if got != "/usr/local/opt/nss/bin/certutil" {
			t.Fatalf("resolveNSSCertutil = %q, want /usr/local/opt/nss/bin/certutil", got)
		}
	})

	t.Run("falls back to brew --prefix nss", func(t *testing.T) {
		customPrefix := "/custom/homebrew/opt/nss"
		customBin := filepath.Join(customPrefix, "bin", "certutil")
		statFn = func(p string) (os.FileInfo, error) {
			if p == customBin {
				return execInfo, nil
			}
			return nil, os.ErrNotExist
		}
		cmdOutputFn = func(name string, args ...string) ([]byte, error) {
			if name == "brew" && len(args) == 2 && args[0] == "--prefix" && args[1] == "nss" {
				return []byte(customPrefix + "\n"), nil
			}
			return nil, errors.New("unexpected")
		}

		got, err := resolveNSSCertutil()
		if err != nil {
			t.Fatalf("resolveNSSCertutil error: %v", err)
		}
		if got != customBin {
			t.Fatalf("resolveNSSCertutil = %q, want %q", got, customBin)
		}
	})

	t.Run("InstallFirefoxCert on macOS uses resolved Homebrew path", func(t *testing.T) {
		home := t.TempDir()
		userHomeDirFn = func() (string, error) { return home, nil }
		ffProfile := filepath.Join(home, "Library", "Application Support", "Firefox", "Profiles", "def.default")
		if err := os.MkdirAll(ffProfile, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ffProfile, "cert9.db"), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}

		statFn = func(p string) (os.FileInfo, error) {
			if p == "/opt/homebrew/opt/nss/bin/certutil" {
				return execInfo, nil
			}
			return nil, os.ErrNotExist
		}

		var invokedBin string
		runCmdFn = func(name string, args ...string) error {
			invokedBin = name
			return nil
		}

		if err := InstallFirefoxCert(filepath.Join(home, "root.crt")); err != nil {
			t.Fatalf("InstallFirefoxCert error: %v", err)
		}
		if invokedBin != "/opt/homebrew/opt/nss/bin/certutil" {
			t.Fatalf("invoked binary = %q, want /opt/homebrew/opt/nss/bin/certutil", invokedBin)
		}
	})
}

func TestLinuxNSSAndFirefoxDiscoveryAndAutoInit(t *testing.T) {
	resetTrustSeams(t)

	home := t.TempDir()
	xdgData := filepath.Join(t.TempDir(), "xdg-data")
	certPath := filepath.Join(home, "root.crt")
	if err := os.WriteFile(certPath, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Existing ~/.pki/nssdb with cert9.db
	nativeNSS := filepath.Join(home, ".pki", "nssdb")
	if err := os.MkdirAll(nativeNSS, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nativeNSS, "cert9.db"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Existing $XDG_DATA_HOME/pki/nssdb with cert9.db
	xdgNSS := filepath.Join(xdgData, "pki", "nssdb")
	if err := os.MkdirAll(xdgNSS, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(xdgNSS, "cert9.db"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Snap Chromium existing parent WITHOUT cert9.db (should be auto-initialized)
	snapChromiumRoot := filepath.Join(home, "snap", "chromium", "current")
	if err := os.MkdirAll(snapChromiumRoot, 0o700); err != nil {
		t.Fatal(err)
	}

	// 4. Flatpak Steam & Flatpak Chromium-family apps existing parents WITHOUT cert9.db
	flatpakIDs := []string{
		"com.valvesoftware.Steam",
		"com.google.Chrome",
		"org.chromium.Chromium",
		"com.microsoft.Edge",
		"com.brave.Browser",
	}
	for _, id := range flatpakIDs {
		if err := os.MkdirAll(filepath.Join(home, ".var", "app", id), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// 5. Snap Firefox & Flatpak Firefox profiles with cert9.db
	snapFF := filepath.Join(home, "snap", "firefox", "common", ".mozilla", "firefox", "snap.default")
	flatpakFF := filepath.Join(home, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox", "fp.default")
	for _, dir := range []string{snapFF, flatpakFF} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cert9.db"), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	currentGOOS = func() string { return "linux" }
	userHomeDirFn = func() (string, error) { return home, nil }
	getEnvFn = func(key string) string {
		if key == "XDG_DATA_HOME" {
			return xdgData
		}
		return ""
	}
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }
	checkCertStatusFn = func(string) (bool, error) { return true, nil }

	// Verify Firefox discovery includes Snap and Flatpak Firefox.
	ffProfiles, err := findFirefoxProfiles()
	if err != nil {
		t.Fatalf("findFirefoxProfiles error: %v", err)
	}
	if len(ffProfiles) != 2 {
		t.Fatalf("findFirefoxProfiles = %v, want 2 profiles (Snap + Flatpak)", ffProfiles)
	}

	// Verify Linux NSS discovery detects all 8 stores.
	stores, err := findLinuxNSSStores()
	if err != nil {
		t.Fatalf("findLinuxNSSStores error: %v", err)
	}
	if len(stores) != 8 {
		t.Fatalf("findLinuxNSSStores len = %d (%+v), want 8", len(stores), stores)
	}

	// Verify InstallChromeCert runs certutil -N -d sql:<dir> --empty-password for uninitialized stores, then -A.
	type cmdCall struct {
		name string
		args []string
	}
	var callsMu sync.Mutex
	var calls []cmdCall
	runCmdFn = func(name string, args ...string) error {
		callsMu.Lock()
		calls = append(calls, cmdCall{name: name, args: append([]string(nil), args...)})
		callsMu.Unlock()
		return nil
	}

	if err := InstallChromeCert(certPath); err != nil {
		t.Fatalf("InstallChromeCert error: %v", err)
	}

	initDirs := make(map[string]bool)
	addDirs := make(map[string]bool)
	for _, c := range calls {
		if len(c.args) >= 4 && c.args[0] == "-N" && c.args[1] == "-d" && c.args[3] == "--empty-password" {
			initDirs[c.args[2]] = true
		}
		if len(c.args) >= 9 && c.args[0] == "-A" && c.args[2] == rootCACommonName && c.args[7] == "-d" {
			addDirs[c.args[8]] = true
		}
	}

	// Uninitialized stores (Snap Chromium + 5 Flatpak apps = 6) must have been initialized with -N.
	steamNSS := filepath.Join(home, ".var", "app", "com.valvesoftware.Steam", ".pki", "nssdb")
	snapChromNSS := filepath.Join(snapChromiumRoot, ".pki", "nssdb")
	for _, wantInit := range []string{"sql:" + steamNSS, "sql:" + snapChromNSS} {
		if !initDirs[wantInit] {
			t.Fatalf("expected certutil -N for %s, got initDirs=%v", wantInit, initDirs)
		}
	}
	if initDirs["sql:"+nativeNSS] || initDirs["sql:"+xdgNSS] {
		t.Fatalf("must not run certutil -N on already-initialized stores: %v", initDirs)
	}
	if len(addDirs) != 8 {
		t.Fatalf("expected certutil -A on all 8 stores, got %d (%v)", len(addDirs), addDirs)
	}

	// Verify InspectTrust reports per-store SubStores including uninitialized state.
	runCmdFn = func(name string, args ...string) error {
		if len(args) >= 3 && args[2] == "sql:"+nativeNSS {
			return nil
		}
		return errors.New("not found")
	}
	report := InspectTrust(certPath)
	if !report.Chrome.Present || report.Chrome.State != TrustNotInstalled {
		t.Fatalf("Chrome = %+v, want present + not installed", report.Chrome)
	}
	if len(report.Chrome.SubStores) != 8 {
		t.Fatalf("Chrome.SubStores len = %d, want 8", len(report.Chrome.SubStores))
	}
	if !strings.Contains(report.Chrome.Detail, "1/8 stores trusted") {
		t.Fatalf("Chrome.Detail = %q, want 1/8 stores trusted", report.Chrome.Detail)
	}
}

func TestInspectTrust_RunsStoreChecksConcurrently(t *testing.T) {
	resetTrustSeams(t)

	home := t.TempDir()
	certPath := filepath.Join(home, "root.crt")
	if err := os.WriteFile(certPath, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}

	chromeDir := filepath.Join(home, ".pki", "nssdb")
	if err := os.MkdirAll(chromeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(chromeDir, "cert9.db"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}

	ffDir := filepath.Join(home, ".mozilla", "firefox", "abc.default-release")
	if err := os.MkdirAll(ffDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ffDir, "cert9.db"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}

	currentGOOS = func() string { return "linux" }
	userHomeDirFn = func() (string, error) { return home, nil }
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }

	started := make(chan string, 3)
	release := make(chan struct{})
	waitBarrier := func(name string) {
		started <- name
		select {
		case <-release:
		case <-time.After(2 * time.Second):
		}
	}

	checkCertStatusFn = func(string) (bool, error) {
		waitBarrier("system")
		return true, nil
	}
	runCmdFn = func(name string, args ...string) error {
		if len(args) >= 3 {
			switch args[2] {
			case "sql:" + chromeDir:
				waitBarrier("chrome")
				return nil
			case "sql:" + ffDir:
				waitBarrier("firefox")
				return nil
			}
		}
		return errors.New("unexpected dir")
	}

	done := make(chan TrustReport, 1)
	go func() {
		done <- InspectTrust(certPath)
	}()

	seen := make(map[string]bool, 3)
	timeout := time.After(1 * time.Second)
	for len(seen) < 3 {
		select {
		case name := <-started:
			seen[name] = true
		case <-timeout:
			close(release)
			t.Fatalf("expected system, chrome, and firefox trust checks to overlap concurrently, only saw %v", seen)
		}
	}
	close(release)

	report := <-done
	if !report.CertExists {
		t.Fatal("expected CertExists=true")
	}
	if report.System.State != TrustInstalled {
		t.Fatalf("System.State = %q, want installed", report.System.State)
	}
	if !report.Chrome.Present || report.Chrome.State != TrustInstalled {
		t.Fatalf("Chrome = %+v, want present + installed", report.Chrome)
	}
	if !report.Firefox.Present || report.Firefox.State != TrustInstalled {
		t.Fatalf("Firefox = %+v, want present + installed", report.Firefox)
	}
}

func TestCountTrustedFirefoxProfiles_BoundedConcurrency(t *testing.T) {
	resetTrustSeams(t)

	home := t.TempDir()
	const totalProfiles = 8
	trustedTargets := make(map[string]bool)
	for i := 0; i < totalProfiles; i++ {
		dir := filepath.Join(home, ".mozilla", "firefox", fmt.Sprintf("prof-%d.default", i))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cert9.db"), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
		if i < 5 {
			trustedTargets["sql:"+dir] = true
		}
	}

	currentGOOS = func() string { return "linux" }
	userHomeDirFn = func() (string, error) { return home, nil }
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	runCmdFn = func(name string, args ...string) error {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		inFlight.Add(-1)

		if len(args) >= 3 && trustedTargets[args[2]] {
			return nil
		}
		return errors.New("not trusted")
	}

	trusted, total, err := countTrustedFirefoxProfiles()
	if err != nil {
		t.Fatalf("countTrustedFirefoxProfiles error: %v", err)
	}
	if trusted != 5 || total != totalProfiles {
		t.Fatalf("got (%d, %d), want (5, %d)", trusted, total, totalProfiles)
	}
	if peak := maxInFlight.Load(); peak < 2 {
		t.Fatalf("max concurrent certutil calls = %d, want >= 2 (concurrent execution)", peak)
	} else if peak > 4 {
		t.Fatalf("max concurrent certutil calls = %d, want <= 4 (bounded concurrency)", peak)
	}
}

func makeTestCACertPEM(t *testing.T, serial int64) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{
			CommonName: rootCACommonName,
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func setup8LinuxNSSStores(t *testing.T, home, xdgData string, uninitFlatpakBrave bool) []string {
	t.Helper()
	dirs := []string{
		filepath.Join(home, ".pki", "nssdb"),
		filepath.Join(xdgData, "pki", "nssdb"),
		filepath.Join(home, "snap", "chromium", "current", ".pki", "nssdb"),
		filepath.Join(home, ".var", "app", "com.valvesoftware.Steam", ".pki", "nssdb"),
		filepath.Join(home, ".var", "app", "com.google.Chrome", ".pki", "nssdb"),
		filepath.Join(home, ".var", "app", "org.chromium.Chromium", ".pki", "nssdb"),
		filepath.Join(home, ".var", "app", "com.microsoft.Edge", ".pki", "nssdb"),
		filepath.Join(home, ".var", "app", "com.brave.Browser", ".pki", "nssdb"),
	}
	for i, dir := range dirs {
		if uninitFlatpakBrave && i == len(dirs)-1 {
			if err := os.MkdirAll(filepath.Join(home, ".var", "app", "com.brave.Browser"), 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cert9.db"), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dirs
}

func TestInspectLinuxNSSStores_BoundedConcurrencyAndOrder(t *testing.T) {
	resetTrustSeams(t)

	home := t.TempDir()
	xdgData := filepath.Join(t.TempDir(), "xdg-data")
	dirs := setup8LinuxNSSStores(t, home, xdgData, true)

	currentGOOS = func() string { return "linux" }
	userHomeDirFn = func() (string, error) { return home, nil }
	getEnvFn = func(key string) string {
		if key == "XDG_DATA_HOME" {
			return xdgData
		}
		return ""
	}
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }

	trustedDirs := map[string]bool{
		"sql:" + dirs[0]: true,
		"sql:" + dirs[2]: true,
		"sql:" + dirs[5]: true,
	}

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	runCmdFn = func(name string, args ...string) error {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		// Reverse-bias delay so earlier stores finish later, proving SubStores keeps discovery order.
		if len(args) >= 3 && args[2] == "sql:"+dirs[0] {
			time.Sleep(45 * time.Millisecond)
		} else {
			time.Sleep(25 * time.Millisecond)
		}
		inFlight.Add(-1)

		if len(args) >= 3 && trustedDirs[args[2]] {
			return nil
		}
		return errors.New("not trusted")
	}

	trusted, total, subStores, err := inspectLinuxNSSStores()
	if err != nil {
		t.Fatalf("inspectLinuxNSSStores error: %v", err)
	}
	if trusted != 3 || total != 8 {
		t.Fatalf("got (%d, %d), want (3, 8)", trusted, total)
	}
	if peak := maxInFlight.Load(); peak < 2 {
		t.Fatalf("max concurrent certutil calls = %d, want >= 2", peak)
	} else if peak > 4 {
		t.Fatalf("max concurrent certutil calls = %d, want <= 4", peak)
	}

	wantOrder := []struct {
		name   string
		state  TrustState
		detail string
	}{
		{name: "~/.pki/nssdb", state: TrustInstalled},
		{name: "XDG NSS", state: TrustNotInstalled},
		{name: "Snap Chromium", state: TrustInstalled},
		{name: "Flatpak Steam", state: TrustNotInstalled},
		{name: "Flatpak Chrome", state: TrustNotInstalled},
		{name: "Flatpak Chromium", state: TrustInstalled},
		{name: "Flatpak Edge", state: TrustNotInstalled},
		{name: "Flatpak Brave", state: TrustNotInstalled, detail: "uninitialized"},
	}
	if len(subStores) != len(wantOrder) {
		t.Fatalf("subStores len = %d, want %d", len(subStores), len(wantOrder))
	}
	for i, want := range wantOrder {
		got := subStores[i]
		if got.Name != want.name || got.State != want.state || got.Detail != want.detail {
			t.Fatalf("subStores[%d] = %+v, want {Name:%q State:%q Detail:%q}", i, got, want.name, want.state, want.detail)
		}
	}
}

func TestInstallAndUninstallNSS_BoundedConcurrencyAndPartialFailure(t *testing.T) {
	resetTrustSeams(t)

	home := t.TempDir()
	xdgData := filepath.Join(t.TempDir(), "xdg-data")
	certPath := filepath.Join(home, "root.crt")
	if err := os.WriteFile(certPath, makeTestCACertPEM(t, 1), 0o600); err != nil {
		t.Fatal(err)
	}

	chromeDirs := setup8LinuxNSSStores(t, home, xdgData, false)
	for i := 0; i < 8; i++ {
		dir := filepath.Join(home, ".mozilla", "firefox", fmt.Sprintf("prof-%d.default", i))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cert9.db"), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	currentGOOS = func() string { return "linux" }
	userHomeDirFn = func() (string, error) { return home, nil }
	getEnvFn = func(key string) string {
		if key == "XDG_DATA_HOME" {
			return xdgData
		}
		return ""
	}
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }

	measurePeak := func(t *testing.T, op string, failArg string, fn func() error) {
		t.Helper()
		var inFlight atomic.Int32
		var maxInFlight atomic.Int32
		runCmdFn = func(name string, args ...string) error {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
			inFlight.Add(-1)
			if failArg != "" && len(args) > 0 && args[0] == "-A" {
				for _, a := range args {
					if a == failArg {
						return errors.New("simulated failure")
					}
				}
			}
			return nil
		}

		if err := fn(); err != nil {
			t.Fatalf("%s returned unexpected error: %v", op, err)
		}
		if peak := maxInFlight.Load(); peak < 2 || peak > 4 {
			t.Fatalf("%s max concurrent certutil calls = %d, want in [2, 4]", op, peak)
		}
	}

	t.Run("InstallChromeCert bounded concurrency and partial failure succeeds", func(t *testing.T) {
		measurePeak(t, "InstallChromeCert", "sql:"+chromeDirs[0], func() error {
			return InstallChromeCert(certPath)
		})
	})

	t.Run("InstallChromeCert all failures returns error", func(t *testing.T) {
		runCmdFn = func(name string, args ...string) error {
			if len(args) > 0 && args[0] == "-A" {
				return errors.New("db locked")
			}
			return nil
		}
		if err := InstallChromeCert(certPath); err == nil || !strings.Contains(err.Error(), "db locked") {
			t.Fatalf("InstallChromeCert = %v, want wrapped db locked error", err)
		}
	})

	t.Run("InstallFirefoxCert bounded concurrency and partial failure succeeds", func(t *testing.T) {
		failProf := filepath.Join(home, ".mozilla", "firefox", "prof-0.default")
		measurePeak(t, "InstallFirefoxCert", "sql:"+failProf, func() error {
			return InstallFirefoxCert(certPath)
		})
	})

	t.Run("InstallFirefoxCert all failures returns error", func(t *testing.T) {
		runCmdFn = func(name string, args ...string) error {
			if len(args) > 0 && args[0] == "-A" {
				return errors.New("profile locked")
			}
			return nil
		}
		if err := InstallFirefoxCert(certPath); err == nil {
			t.Fatal("InstallFirefoxCert expected error when all profiles fail")
		}
	})

	t.Run("UninstallChromeCert bounded concurrency", func(t *testing.T) {
		measurePeak(t, "UninstallChromeCert", "", func() error {
			UninstallChromeCert()
			return nil
		})
	})

	t.Run("UninstallFirefoxCert bounded concurrency", func(t *testing.T) {
		measurePeak(t, "UninstallFirefoxCert", "", UninstallFirefoxCert)
	})
}

func TestEnsureChromeAndFirefoxCert_IdempotencyAndRotation(t *testing.T) {
	resetTrustSeams(t)

	home := t.TempDir()
	xdgData := filepath.Join(t.TempDir(), "xdg-data")
	certA := makeTestCACertPEM(t, 100)
	certB := makeTestCACertPEM(t, 200)

	certPath := filepath.Join(home, "root.crt")
	if err := os.WriteFile(certPath, certA, 0o600); err != nil {
		t.Fatal(err)
	}

	// 2 initialized Linux NSS stores + 1 uninitialized (Snap Chromium).
	nativeNSS := filepath.Join(home, ".pki", "nssdb")
	xdgNSS := filepath.Join(xdgData, "pki", "nssdb")
	snapRoot := filepath.Join(home, "snap", "chromium", "current")
	snapNSS := filepath.Join(snapRoot, ".pki", "nssdb")
	for _, dir := range []string{nativeNSS, xdgNSS} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cert9.db"), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(snapRoot, 0o700); err != nil {
		t.Fatal(err)
	}

	// 2 Firefox profiles.
	ff1 := filepath.Join(home, ".mozilla", "firefox", "p1.default")
	ff2 := filepath.Join(home, ".mozilla", "firefox", "p2.default")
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
	getEnvFn = func(key string) string {
		if key == "XDG_DATA_HOME" {
			return xdgData
		}
		return ""
	}
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }

	var mu sync.Mutex
	storePEM := map[string][]byte{
		"sql:" + nativeNSS: certA,
		"sql:" + xdgNSS:    certA,
		"sql:" + ff1:       certA,
		"sql:" + ff2:       certA,
	}
	var writeCalls []string

	cmdOutputFn = func(name string, args ...string) ([]byte, error) {
		// Expected: -L -d sql:<dir> -n "Snirect Root CA" -a
		if len(args) >= 6 && args[0] == "-L" && args[1] == "-d" && args[5] == "-a" {
			mu.Lock()
			pemData, ok := storePEM[args[2]]
			mu.Unlock()
			if ok {
				return pemData, nil
			}
			return nil, errors.New("not found")
		}
		return nil, errors.New("unexpected command")
	}
	runCmdFn = func(name string, args ...string) error {
		mu.Lock()
		writeCalls = append(writeCalls, strings.Join(args, " "))
		mu.Unlock()
		return nil
	}

	// 1. EnsureChromeCert: already-trusted initialized stores skip -D/-A, uninitialized Snap store runs -N/-D/-A.
	if err := EnsureChromeCert(certPath); err != nil {
		t.Fatalf("EnsureChromeCert error: %v", err)
	}
	for _, c := range writeCalls {
		if strings.Contains(c, nativeNSS) || strings.Contains(c, xdgNSS) {
			t.Fatalf("EnsureChromeCert must skip write calls on already-trusted store, got %q", c)
		}
	}
	if len(writeCalls) == 0 || !strings.Contains(strings.Join(writeCalls, "\n"), snapNSS) {
		t.Fatalf("EnsureChromeCert must initialize and install uninitialized store %s, got %v", snapNSS, writeCalls)
	}

	// Mark Snap store initialized and trusted with certA too.
	if err := os.MkdirAll(snapNSS, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapNSS, "cert9.db"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	storePEM["sql:"+snapNSS] = certA

	// 2. Repeated EnsureChromeCert + EnsureFirefoxCert: zero write calls across all stores and profiles.
	writeCalls = nil
	if err := EnsureChromeCert(certPath); err != nil {
		t.Fatalf("second EnsureChromeCert error: %v", err)
	}
	if err := EnsureFirefoxCert(certPath); err != nil {
		t.Fatalf("EnsureFirefoxCert error: %v", err)
	}
	if len(writeCalls) != 0 {
		t.Fatalf("expected 0 write calls when all stores trust current cert, got %v", writeCalls)
	}

	// 3. Rotate root.crt to certB (same nickname, different cert): must reinstall everywhere.
	if err := os.WriteFile(certPath, certB, 0o600); err != nil {
		t.Fatal(err)
	}
	writeCalls = nil
	if err := EnsureChromeCert(certPath); err != nil {
		t.Fatalf("rotated EnsureChromeCert error: %v", err)
	}
	if err := EnsureFirefoxCert(certPath); err != nil {
		t.Fatalf("rotated EnsureFirefoxCert error: %v", err)
	}
	// Expect -D and -A for 3 Chrome stores + 2 Firefox profiles = 10 write calls.
	if len(writeCalls) != 10 {
		t.Fatalf("expected 10 write calls (-D and -A for 5 DBs) after CA rotation, got %d: %v", len(writeCalls), writeCalls)
	}

	// 4. Forced InstallChromeCert / InstallFirefoxCert always write even when stores already match certB.
	for k := range storePEM {
		storePEM[k] = certB
	}
	writeCalls = nil
	if err := InstallChromeCert(certPath); err != nil {
		t.Fatalf("InstallChromeCert error: %v", err)
	}
	if err := InstallFirefoxCert(certPath); err != nil {
		t.Fatalf("InstallFirefoxCert error: %v", err)
	}
	if len(writeCalls) != 10 {
		t.Fatalf("expected 10 write calls for forced Install*, got %d: %v", len(writeCalls), writeCalls)
	}
}
