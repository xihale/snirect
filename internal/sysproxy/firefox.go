package sysproxy

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/xihale/snirect/internal/logger"
)

const rootCACommonName = "Snirect Root CA"

var (
	// ErrNoFirefoxProfiles is returned when no Firefox-family profile with cert9.db exists.
	ErrNoFirefoxProfiles = errors.New("no Firefox profiles found")
	// ErrChromeNSSNotFound is returned when the Linux Chrome/Chromium NSS database is absent.
	ErrChromeNSSNotFound = errors.New("chrome NSS database not found")
)

// Test seams for deterministic unit tests without touching host stores.
var (
	lookPathFn    = exec.LookPath
	runCmdFn      = func(name string, args ...string) error { return exec.Command(name, args...).Run() }
	userHomeDirFn = os.UserHomeDir
	currentGOOS   = func() string { return runtime.GOOS }
)

// CertutilNotFoundError returns an actionable error explaining how to install certutil.
func CertutilNotFoundError() error {
	return errors.New("certutil not found. Install libnss3-tools (Debian/Ubuntu), nss (Fedora/Arch), or brew install nss (macOS)")
}

// InstallFirefoxCert installs the CA certificate to all Firefox-based browser profiles.
// Supports: Firefox, Zen Browser, Waterfox, LibreWolf, Floorp.
func InstallFirefoxCert(certPath string) error {
	profiles, err := findFirefoxProfiles()
	if err != nil {
		return err
	}

	if len(profiles) == 0 {
		return ErrNoFirefoxProfiles
	}

	if _, err := lookPathFn("certutil"); err != nil {
		return CertutilNotFoundError()
	}

	installed := 0
	for _, profile := range profiles {
		if err := installCertToFirefoxProfile(certPath, profile); err != nil {
			logger.System().Warn("failed to install cert to Firefox profile", "profile", filepath.Base(profile), "error", err)
		} else {
			installed++
			logger.System().Info("certificate installed to Firefox profile", "profile", filepath.Base(profile))
		}
	}

	if installed == 0 {
		return fmt.Errorf("failed to install certificate to any Firefox profile")
	}

	logger.System().Info("certificate installed to Firefox profiles", "count", installed)
	return nil
}

// UninstallFirefoxCert removes the CA certificate from all Firefox profiles.
func UninstallFirefoxCert() error {
	profiles, err := findFirefoxProfiles()
	if err != nil {
		return err
	}

	if len(profiles) == 0 {
		logger.System().Info("no Firefox profiles found")
		return nil
	}

	if _, err := lookPathFn("certutil"); err != nil {
		return CertutilNotFoundError()
	}

	removed := 0
	for _, profile := range profiles {
		if err := runCmdFn("certutil", "-D", "-n", rootCACommonName, "-d", "sql:"+profile); err == nil {
			removed++
			logger.System().Info("certificate removed from Firefox profile", "profile", filepath.Base(profile))
		}
	}

	if removed > 0 {
		logger.System().Info("certificate removed from Firefox profiles", "count", removed)
	}
	return nil
}

// CheckFirefoxCert reports whether the CA is installed in all detected Firefox profiles.
func CheckFirefoxCert() (bool, error) {
	trusted, total, err := countTrustedFirefoxProfiles()
	if err != nil {
		return false, err
	}
	if total == 0 {
		return false, nil
	}
	return trusted == total, nil
}

func countTrustedFirefoxProfiles() (trusted, total int, err error) {
	profiles, err := findFirefoxProfiles()
	if err != nil {
		return 0, 0, err
	}

	if len(profiles) == 0 {
		return 0, 0, nil
	}

	if _, err := lookPathFn("certutil"); err != nil {
		return 0, len(profiles), CertutilNotFoundError()
	}

	for _, profile := range profiles {
		if err := runCmdFn("certutil", "-L", "-d", "sql:"+profile, "-n", rootCACommonName); err == nil {
			trusted++
		}
	}

	return trusted, len(profiles), nil
}

// HasFirefoxProfiles reports whether any Firefox profile directory exists.
func HasFirefoxProfiles() bool {
	profiles, err := findFirefoxProfiles()
	return err == nil && len(profiles) > 0
}

func chromeNSSDir() (string, error) {
	home, err := userHomeDirFn()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".pki", "nssdb"), nil
}

// HasChromeNSSDB reports whether the Linux Chrome/Chromium NSS database exists.
func HasChromeNSSDB() bool {
	if currentGOOS() != "linux" {
		return false
	}
	nssDir, err := chromeNSSDir()
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(nssDir, "cert9.db"))
	return err == nil
}

// CheckChromeCert checks if the CA is installed in Linux Chrome/Chromium's NSS database.
func CheckChromeCert() (bool, error) {
	if currentGOOS() != "linux" {
		return false, nil
	}
	nssDir, err := chromeNSSDir()
	if err != nil {
		return false, err
	}
	if _, err := os.Stat(filepath.Join(nssDir, "cert9.db")); os.IsNotExist(err) {
		return false, nil
	}
	if _, err := lookPathFn("certutil"); err != nil {
		return false, CertutilNotFoundError()
	}
	if err := runCmdFn("certutil", "-L", "-d", "sql:"+nssDir, "-n", rootCACommonName); err != nil {
		return false, nil
	}
	return true, nil
}

// InstallChromeCert installs the CA certificate to Chrome/Chromium's NSS database (~/.pki/nssdb).
func InstallChromeCert(certPath string) error {
	if currentGOOS() != "linux" {
		return ErrChromeNSSNotFound
	}

	nssDir, err := chromeNSSDir()
	if err != nil {
		return err
	}

	// Check if NSS database exists
	if _, err := os.Stat(filepath.Join(nssDir, "cert9.db")); os.IsNotExist(err) {
		return fmt.Errorf("%w at %s", ErrChromeNSSNotFound, nssDir)
	}

	if _, err := lookPathFn("certutil"); err != nil {
		return CertutilNotFoundError()
	}

	// Remove old cert if exists
	_ = runCmdFn("certutil", "-D", "-n", rootCACommonName, "-d", "sql:"+nssDir)

	// Install new cert with trust flags: C,, = Trusted CA for SSL
	if err := runCmdFn("certutil", "-A", "-n", rootCACommonName, "-t", "C,,", "-i", certPath, "-d", "sql:"+nssDir); err != nil {
		return fmt.Errorf("failed to install cert to Chrome NSS database: %w", err)
	}

	logger.System().Info("certificate installed to Chrome/Chromium NSS database")
	return nil
}

// UninstallChromeCert removes the CA certificate from Chrome/Chromium's NSS database.
func UninstallChromeCert() {
	if currentGOOS() != "linux" {
		return
	}
	nssDir, err := chromeNSSDir()
	if err != nil {
		return
	}

	if _, err := os.Stat(filepath.Join(nssDir, "cert9.db")); os.IsNotExist(err) {
		return
	}

	if _, err := lookPathFn("certutil"); err != nil {
		return
	}

	if err := runCmdFn("certutil", "-D", "-n", rootCACommonName, "-d", "sql:"+nssDir); err == nil {
		logger.System().Info("certificate removed from Chrome/Chromium NSS database")
	}
}

// findFirefoxProfiles locates Firefox (and Firefox-based) profile directories.
func findFirefoxProfiles() ([]string, error) {
	var browserDirs []string

	switch currentGOOS() {
	case "linux":
		home, err := userHomeDirFn()
		if err != nil {
			return nil, err
		}
		browserDirs = []string{
			filepath.Join(home, ".mozilla", "firefox"),
			filepath.Join(home, ".zen"),       // Zen Browser
			filepath.Join(home, ".waterfox"),  // Waterfox
			filepath.Join(home, ".librewolf"), // LibreWolf
			filepath.Join(home, ".floorp"),    // Floorp
		}
	case "darwin":
		home, err := userHomeDirFn()
		if err != nil {
			return nil, err
		}
		browserDirs = []string{
			filepath.Join(home, "Library", "Application Support", "Firefox", "Profiles"),
			filepath.Join(home, "Library", "Application Support", "Zen", "Profiles"),
			filepath.Join(home, "Library", "Application Support", "Waterfox", "Profiles"),
			filepath.Join(home, "Library", "Application Support", "LibreWolf", "Profiles"),
		}
	case "windows":
		appData := os.Getenv("APPDATA")
		if appData == "" {
			return nil, fmt.Errorf("APPDATA environment variable not set")
		}
		browserDirs = []string{
			filepath.Join(appData, "Mozilla", "Firefox", "Profiles"),
			filepath.Join(appData, "Zen", "Profiles"),
			filepath.Join(appData, "Waterfox", "Profiles"),
			filepath.Join(appData, "LibreWolf", "Profiles"),
		}
	default:
		return nil, fmt.Errorf("unsupported platform: %s", currentGOOS())
	}

	var profiles []string

	for _, browserDir := range browserDirs {
		if _, err := os.Stat(browserDir); os.IsNotExist(err) {
			continue // Browser not installed
		}

		entries, err := os.ReadDir(browserDir)
		if err != nil {
			logger.System().Warn("failed to read directory", "path", browserDir, "error", err)
			continue
		}

		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			profilePath := filepath.Join(browserDir, entry.Name())
			// Check if cert9.db exists (modern Firefox/Zen/etc)
			if _, err := os.Stat(filepath.Join(profilePath, "cert9.db")); err == nil {
				profiles = append(profiles, profilePath)
			}
		}
	}

	return profiles, nil
}

func installCertToFirefoxProfile(certPath, profilePath string) error {
	// Remove old cert if exists
	_ = runCmdFn("certutil", "-D", "-n", rootCACommonName, "-d", "sql:"+profilePath)

	// Install new cert with trust flags
	// C,, = Trusted CA for SSL
	return runCmdFn("certutil", "-A", "-n", rootCACommonName, "-t", "C,,", "-i", certPath, "-d", "sql:"+profilePath)
}
