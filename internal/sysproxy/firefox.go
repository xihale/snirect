package sysproxy

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/xihale/snirect/internal/logger"
)

const rootCACommonName = "Snirect Root CA"

var (
	// ErrNoFirefoxProfiles is returned when no Firefox-family profile with cert9.db exists.
	ErrNoFirefoxProfiles = errors.New("no Firefox profiles found")
	// ErrChromeNSSNotFound is returned when no Linux Chrome/Chromium/Steam NSS store is detected.
	ErrChromeNSSNotFound = errors.New("chrome NSS database not found")
)

// Test seams for deterministic unit tests without touching host stores.
var (
	lookPathFn               = exec.LookPath
	runCmdFn                 = func(name string, args ...string) error { return exec.Command(name, args...).Run() }
	cmdOutputFn              = func(name string, args ...string) ([]byte, error) { return exec.Command(name, args...).Output() }
	statFn                   = os.Stat
	userHomeDirFn            = os.UserHomeDir
	getEnvFn                 = os.Getenv
	currentGOOS              = func() string { return runtime.GOOS }
	winReadFirefoxPolicyFn   = readWindowsFirefoxEnterpriseRootsPlatform
	winWriteFirefoxPolicyFn  = writeWindowsFirefoxEnterpriseRootsPlatform
	winDeleteFirefoxPolicyFn = deleteWindowsFirefoxEnterpriseRootsPlatform
	winReadFirefoxManagedFn  = readWindowsSnirectFirefoxManagedPlatform
	winSetFirefoxManagedFn   = setWindowsSnirectFirefoxManagedPlatform
)

// CertutilNotFoundError returns an actionable error explaining how to install certutil.
func CertutilNotFoundError() error {
	return errors.New("certutil not found. Install libnss3-tools (Debian/Ubuntu), nss (Fedora/Arch), or brew install nss (macOS)")
}

func isExecutableFile(path string) bool {
	info, err := statFn(path)
	if err != nil || info.IsDir() {
		return false
	}
	return info.Mode()&0o111 != 0
}

// resolveNSSCertutil locates Mozilla NSS certutil on Linux and macOS.
// It explicitly refuses to resolve certutil on Windows to avoid colliding with
// Microsoft's built-in C:\Windows\System32\certutil.exe.
func resolveNSSCertutil() (string, error) {
	if currentGOOS() == "windows" {
		return "", errors.New("NSS certutil is not used on Windows")
	}

	if p, err := lookPathFn("certutil"); err == nil && p != "" {
		return p, nil
	}

	if currentGOOS() == "darwin" {
		for _, candidate := range []string{
			"/opt/homebrew/opt/nss/bin/certutil",
			"/usr/local/opt/nss/bin/certutil",
		} {
			if isExecutableFile(candidate) {
				return candidate, nil
			}
		}

		if out, err := cmdOutputFn("brew", "--prefix", "nss"); err == nil {
			prefix := strings.TrimSpace(string(out))
			if prefix != "" {
				candidate := filepath.Join(prefix, "bin", "certutil")
				if isExecutableFile(candidate) {
					return candidate, nil
				}
			}
		}
	}

	return "", CertutilNotFoundError()
}

// HasNSSCertutil reports whether Mozilla NSS certutil is available on this platform.
func HasNSSCertutil() bool {
	_, err := resolveNSSCertutil()
	return err == nil
}

// InstallFirefoxCert installs the CA certificate to all Firefox-based browser profiles.
// On Windows, it configures the user-scoped HKCU Firefox ImportEnterpriseRoots policy
// instead of invoking certutil.exe.
// Supports: Firefox, Zen Browser, Waterfox, LibreWolf, Floorp.
func InstallFirefoxCert(certPath string) error {
	profiles, err := findFirefoxProfiles()
	if err != nil {
		return err
	}

	if len(profiles) == 0 {
		return ErrNoFirefoxProfiles
	}

	if currentGOOS() == "windows" {
		return installWindowsFirefoxPolicy()
	}

	certutilPath, err := resolveNSSCertutil()
	if err != nil {
		return err
	}

	installed := 0
	for _, profile := range profiles {
		if err := installCertToFirefoxProfile(certutilPath, certPath, profile); err != nil {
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
// On Windows, it only deletes ImportEnterpriseRoots if Snirect created it.
func UninstallFirefoxCert() error {
	if currentGOOS() == "windows" {
		return uninstallWindowsFirefoxPolicy()
	}

	profiles, err := findFirefoxProfiles()
	if err != nil {
		return err
	}

	if len(profiles) == 0 {
		logger.System().Info("no Firefox profiles found")
		return nil
	}

	certutilPath, err := resolveNSSCertutil()
	if err != nil {
		return err
	}

	removed := 0
	for _, profile := range profiles {
		if err := runCmdFn(certutilPath, "-D", "-n", rootCACommonName, "-d", "sql:"+profile); err == nil {
			removed++
			logger.System().Info("certificate removed from Firefox profile", "profile", filepath.Base(profile))
		}
	}

	if removed > 0 {
		logger.System().Info("certificate removed from Firefox profiles", "count", removed)
	}
	return nil
}

// CheckFirefoxCert reports whether the CA is trusted by detected Firefox browsers.
func CheckFirefoxCert() (bool, error) {
	if currentGOOS() == "windows" {
		profiles, err := findFirefoxProfiles()
		if err != nil {
			return false, err
		}
		if len(profiles) == 0 {
			return false, nil
		}
		return checkWindowsFirefoxPolicy()
	}

	trusted, total, err := countTrustedFirefoxProfiles()
	if err != nil {
		return false, err
	}
	if total == 0 {
		return false, nil
	}
	return trusted == total, nil
}

func installWindowsFirefoxPolicy() error {
	val, exists, err := winReadFirefoxPolicyFn()
	if err != nil {
		return err
	}

	if exists {
		if val == 1 {
			logger.System().Info("Windows Firefox ImportEnterpriseRoots policy already enabled")
			if warn := WindowsFirefoxForkWarning(); warn != "" {
				logger.System().Warn(warn)
			}
			return nil
		}
		managed, mErr := winReadFirefoxManagedFn()
		if mErr != nil {
			return mErr
		}
		if !managed {
			return fmt.Errorf("existing HKCU Firefox ImportEnterpriseRoots policy is set to %d; refusing to overwrite pre-existing policy", val)
		}
	}

	if err := winWriteFirefoxPolicyFn(1); err != nil {
		return err
	}
	if err := winSetFirefoxManagedFn(true); err != nil {
		return err
	}

	logger.System().Info("enabled Windows HKCU Firefox ImportEnterpriseRoots policy")
	if warn := WindowsFirefoxForkWarning(); warn != "" {
		logger.System().Warn(warn)
	}
	return nil
}

func uninstallWindowsFirefoxPolicy() error {
	managed, err := winReadFirefoxManagedFn()
	if err != nil {
		return err
	}
	if !managed {
		logger.System().Info("skipping Windows Firefox ImportEnterpriseRoots removal (not created by Snirect)")
		return nil
	}

	if err := winDeleteFirefoxPolicyFn(); err != nil {
		return err
	}
	if err := winSetFirefoxManagedFn(false); err != nil {
		return err
	}
	logger.System().Info("removed Snirect-managed Windows HKCU Firefox ImportEnterpriseRoots policy")
	return nil
}

func checkWindowsFirefoxPolicy() (bool, error) {
	val, exists, err := winReadFirefoxPolicyFn()
	if err != nil {
		return false, err
	}
	return exists && val == 1, nil
}

func detectWindowsFirefoxForks() []string {
	if currentGOOS() != "windows" {
		return nil
	}
	appData := getEnvFn("APPDATA")
	if appData == "" {
		return nil
	}
	candidates := []struct {
		name string
		dir  string
	}{
		{name: "Zen", dir: filepath.Join(appData, "Zen", "Profiles")},
		{name: "Waterfox", dir: filepath.Join(appData, "Waterfox", "Profiles")},
		{name: "LibreWolf", dir: filepath.Join(appData, "LibreWolf", "Profiles")},
	}
	var found []string
	for _, c := range candidates {
		if hasCert9InSubdir(c.dir) {
			found = append(found, c.name)
		}
	}
	return found
}

func hasCert9InSubdir(browserDir string) bool {
	entries, err := os.ReadDir(browserDir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(browserDir, entry.Name(), "cert9.db")); err == nil {
			return true
		}
	}
	return false
}

// WindowsFirefoxForkWarning returns a fallback instruction when Windows Firefox forks
// (which may ignore Mozilla's HKCU policy key) are detected.
func WindowsFirefoxForkWarning() string {
	forks := detectWindowsFirefoxForks()
	if len(forks) == 0 {
		return ""
	}
	return fmt.Sprintf(
		"Detected Firefox fork(s) (%s) that may ignore Mozilla's HKCU policy; if HTTPS fails, open about:config and set security.enterprise_roots.enabled = true",
		strings.Join(forks, ", "),
	)
}

func countTrustedFirefoxProfiles() (trusted, total int, err error) {
	profiles, err := findFirefoxProfiles()
	if err != nil {
		return 0, 0, err
	}

	if len(profiles) == 0 {
		return 0, 0, nil
	}

	if currentGOOS() == "windows" {
		enabled, err := checkWindowsFirefoxPolicy()
		if err != nil {
			return 0, len(profiles), err
		}
		if enabled {
			return len(profiles), len(profiles), nil
		}
		return 0, len(profiles), nil
	}

	certutilPath, err := resolveNSSCertutil()
	if err != nil {
		return 0, len(profiles), err
	}

	const maxFirefoxProbeConcurrency = 4
	results := make([]bool, len(profiles))
	sem := make(chan struct{}, maxFirefoxProbeConcurrency)
	var wg sync.WaitGroup
	wg.Add(len(profiles))
	for i, profile := range profiles {
		go func(idx int, prof string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := runCmdFn(certutilPath, "-L", "-d", "sql:"+prof, "-n", rootCACommonName); err == nil {
				results[idx] = true
			}
		}(i, profile)
	}
	wg.Wait()

	for _, ok := range results {
		if ok {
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

type linuxNSSStore struct {
	Name  string
	Dir   string
	HasDB bool
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func findLinuxNSSStores() ([]linuxNSSStore, error) {
	if currentGOOS() != "linux" {
		return nil, nil
	}
	home, err := userHomeDirFn()
	if err != nil {
		return nil, err
	}

	var stores []linuxNSSStore
	seen := make(map[string]struct{})
	addStore := func(name, dir string, parentPresent bool) {
		clean := filepath.Clean(dir)
		if _, dup := seen[clean]; dup {
			return
		}
		hasDB := fileExists(filepath.Join(clean, "cert9.db"))
		if !hasDB && !parentPresent {
			return
		}
		seen[clean] = struct{}{}
		stores = append(stores, linuxNSSStore{
			Name:  name,
			Dir:   clean,
			HasDB: hasDB,
		})
	}

	// 1. Legacy/native ~/.pki/nssdb (Chrome, Chromium, Edge, Brave, native Steam).
	nativeNSSDir := filepath.Join(home, ".pki", "nssdb")
	nativeParentPresent := dirExists(nativeNSSDir) || dirExists(filepath.Join(home, ".pki"))
	if !nativeParentPresent {
		for _, appDir := range []string{
			filepath.Join(home, ".config", "google-chrome"),
			filepath.Join(home, ".config", "chromium"),
			filepath.Join(home, ".config", "microsoft-edge"),
			filepath.Join(home, ".config", "BraveSoftware"),
			filepath.Join(home, ".local", "share", "Steam"),
			filepath.Join(home, ".steam"),
		} {
			if dirExists(appDir) {
				nativeParentPresent = true
				break
			}
		}
	}
	addStore("~/.pki/nssdb", nativeNSSDir, nativeParentPresent)

	// 2. XDG $XDG_DATA_HOME/pki/nssdb.
	xdgDataHome := getEnvFn("XDG_DATA_HOME")
	if xdgDataHome != "" {
		xdgNSSDir := filepath.Join(xdgDataHome, "pki", "nssdb")
		xdgParentPresent := dirExists(xdgNSSDir) || dirExists(filepath.Join(xdgDataHome, "pki"))
		addStore("XDG NSS", xdgNSSDir, xdgParentPresent)
	} else {
		defaultXDGNSSDir := filepath.Join(home, ".local", "share", "pki", "nssdb")
		defaultXDGParent := dirExists(defaultXDGNSSDir) || dirExists(filepath.Join(home, ".local", "share", "pki"))
		addStore("XDG NSS", defaultXDGNSSDir, defaultXDGParent)
	}

	// 3. Snap Chromium.
	snapChromiumRoot := filepath.Join(home, "snap", "chromium", "current")
	addStore("Snap Chromium", filepath.Join(snapChromiumRoot, ".pki", "nssdb"), dirExists(snapChromiumRoot))

	// 4. Flatpak Steam and Chromium-family browsers.
	flatpakApps := []struct {
		name string
		id   string
	}{
		{name: "Flatpak Steam", id: "com.valvesoftware.Steam"},
		{name: "Flatpak Chrome", id: "com.google.Chrome"},
		{name: "Flatpak Chromium", id: "org.chromium.Chromium"},
		{name: "Flatpak Edge", id: "com.microsoft.Edge"},
		{name: "Flatpak Brave", id: "com.brave.Browser"},
	}
	for _, app := range flatpakApps {
		appRoot := filepath.Join(home, ".var", "app", app.id)
		addStore(app.name, filepath.Join(appRoot, ".pki", "nssdb"), dirExists(appRoot))
	}

	return stores, nil
}

// HasChromeNSSDB reports whether any Linux Chrome/Chromium/Steam NSS store is detected.
func HasChromeNSSDB() bool {
	if currentGOOS() != "linux" {
		return false
	}
	stores, err := findLinuxNSSStores()
	return err == nil && len(stores) > 0
}

// CheckChromeCert checks if the CA is installed across all detected Linux Chrome/Steam NSS databases.
func CheckChromeCert() (bool, error) {
	if currentGOOS() != "linux" {
		return false, nil
	}
	trusted, total, _, err := inspectLinuxNSSStores()
	if err != nil {
		return false, err
	}
	if total == 0 {
		return false, nil
	}
	return trusted == total, nil
}

func inspectLinuxNSSStores() (trusted, total int, subStores []StoreTrust, err error) {
	stores, err := findLinuxNSSStores()
	if err != nil {
		return 0, 0, nil, err
	}
	if len(stores) == 0 {
		return 0, 0, nil, nil
	}

	certutilPath, err := resolveNSSCertutil()
	if err != nil {
		for _, s := range stores {
			detail := ""
			if !s.HasDB {
				detail = "uninitialized"
			}
			subStores = append(subStores, StoreTrust{
				Name:    s.Name,
				Present: true,
				State:   TrustUnknown,
				Detail:  detail,
			})
		}
		return 0, len(stores), subStores, err
	}

	for _, s := range stores {
		if !s.HasDB {
			subStores = append(subStores, StoreTrust{
				Name:    s.Name,
				Present: true,
				State:   TrustNotInstalled,
				Detail:  "uninitialized",
				FixHint: "snirect cert install",
			})
			continue
		}
		if runErr := runCmdFn(certutilPath, "-L", "-d", "sql:"+s.Dir, "-n", rootCACommonName); runErr == nil {
			trusted++
			subStores = append(subStores, StoreTrust{
				Name:    s.Name,
				Present: true,
				State:   TrustInstalled,
			})
		} else {
			subStores = append(subStores, StoreTrust{
				Name:    s.Name,
				Present: true,
				State:   TrustNotInstalled,
				FixHint: "snirect cert install",
			})
		}
	}

	return trusted, len(stores), subStores, nil
}

// InstallChromeCert installs the CA certificate to all discovered Linux Chrome/Chromium/Steam NSS databases,
// auto-initializing missing cert9.db files in existing app directories.
func InstallChromeCert(certPath string) error {
	if currentGOOS() != "linux" {
		return ErrChromeNSSNotFound
	}

	stores, err := findLinuxNSSStores()
	if err != nil {
		return err
	}
	if len(stores) == 0 {
		return ErrChromeNSSNotFound
	}

	certutilPath, err := resolveNSSCertutil()
	if err != nil {
		return err
	}

	installed := 0
	var lastErr error
	for _, store := range stores {
		if !store.HasDB {
			if err := os.MkdirAll(store.Dir, 0o700); err != nil {
				logger.System().Warn("failed to create NSS directory", "store", store.Name, "dir", store.Dir, "error", err)
				lastErr = err
				continue
			}
			if err := runCmdFn(certutilPath, "-N", "-d", "sql:"+store.Dir, "--empty-password"); err != nil {
				logger.System().Warn("failed to initialize NSS database", "store", store.Name, "dir", store.Dir, "error", err)
				lastErr = err
				continue
			}
			logger.System().Info("initialized NSS database", "store", store.Name, "dir", store.Dir)
		}

		// Remove old cert if exists
		_ = runCmdFn(certutilPath, "-D", "-n", rootCACommonName, "-d", "sql:"+store.Dir)

		// Install new cert with trust flags: C,, = Trusted CA for SSL
		if err := runCmdFn(certutilPath, "-A", "-n", rootCACommonName, "-t", "C,,", "-i", certPath, "-d", "sql:"+store.Dir); err != nil {
			logger.System().Warn("failed to install cert to NSS database", "store", store.Name, "dir", store.Dir, "error", err)
			lastErr = err
			continue
		}
		installed++
		logger.System().Info("certificate installed to NSS database", "store", store.Name, "dir", store.Dir)
	}

	if installed == 0 {
		if lastErr != nil {
			return fmt.Errorf("failed to install cert to Chrome/Steam NSS database: %w", lastErr)
		}
		return fmt.Errorf("failed to install cert to any Chrome/Steam NSS database")
	}

	return nil
}

// UninstallChromeCert removes the CA certificate from all discovered Linux Chrome/Chromium/Steam NSS databases.
func UninstallChromeCert() {
	if currentGOOS() != "linux" {
		return
	}
	stores, err := findLinuxNSSStores()
	if err != nil || len(stores) == 0 {
		return
	}

	certutilPath, err := resolveNSSCertutil()
	if err != nil {
		return
	}

	for _, store := range stores {
		if !store.HasDB {
			continue
		}
		if err := runCmdFn(certutilPath, "-D", "-n", rootCACommonName, "-d", "sql:"+store.Dir); err == nil {
			logger.System().Info("certificate removed from NSS database", "store", store.Name, "dir", store.Dir)
		}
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
			filepath.Join(home, "snap", "firefox", "common", ".mozilla", "firefox"),
			filepath.Join(home, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox"),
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
		appData := getEnvFn("APPDATA")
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

func installCertToFirefoxProfile(certutilPath, certPath, profilePath string) error {
	// Remove old cert if exists
	_ = runCmdFn(certutilPath, "-D", "-n", rootCACommonName, "-d", "sql:"+profilePath)

	// Install new cert with trust flags
	// C,, = Trusted CA for SSL
	return runCmdFn(certutilPath, "-A", "-n", rootCACommonName, "-t", "C,,", "-i", certPath, "-d", "sql:"+profilePath)
}
