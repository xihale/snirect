package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/pelletier/go-toml/v2"
	"github.com/xihale/snirect/internal/logger"
)

const (
	// CustomPACFileName is the explicit custom PAC override file in the app data directory.
	CustomPACFileName = "pac.custom"
	// LegacyPACFileName is the static PAC filename written by earlier versions of Snirect.
	LegacyPACFileName = "pac"

	// legacyDefaultPACSHA256 is the SHA-256 hex digest of the normalized
	// (CRLF->LF, trimmed) hardcoded DefaultPAC written by earlier releases.
	legacyDefaultPACSHA256 = "e2d1e1337ccb8589b9308d8a72c704cf23c713e2bbbef1b33e1f631ff01e1fb6"
)

// CustomPACPath returns the path to the optional custom PAC override file.
func CustomPACPath(appDir string) string {
	return filepath.Join(appDir, CustomPACFileName)
}

// IsLegacyDefaultPAC reports whether data matches the untouched hardcoded PAC
// template written by earlier versions of Snirect (ignoring line-ending and
// leading/trailing whitespace differences).
func IsLegacyDefaultPAC(data []byte) bool {
	normalized := strings.TrimSpace(strings.ReplaceAll(string(data), "\r\n", "\n"))
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:]) == legacyDefaultPACSHA256
}

// cloneDefaultConfig returns a deep copy of PreparsedDefaultConfig so that
// TOML decoding cannot overwrite elements of the shared default slices.
func cloneDefaultConfig() Config {
	cfg := PreparsedDefaultConfig
	cfg.CheckHostnameAllow = append([]string(nil), cfg.CheckHostnameAllow...)
	cfg.DNS.Nameserver = append([]string(nil), cfg.DNS.Nameserver...)
	cfg.DNS.BootstrapDNS = append([]string(nil), cfg.DNS.BootstrapDNS...)
	cfg.Rules.Exclude = append([]string(nil), cfg.Rules.Exclude...)
	cfg.Rules.UpstreamURLs = append([]string(nil), cfg.Rules.UpstreamURLs...)

	return cfg

}

// LoadConfig loads configuration from a file.
func LoadConfig(path string) (*Config, error) {
	cfg := cloneDefaultConfig()

	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &cfg, nil
	}
	if err != nil {
		return &cfg, fmt.Errorf("failed to read config file: %w", err)
	}

	data, err = normalizeLegacyTOML(data)
	if err != nil {
		return &cfg, err
	}

	// Direct unmarshal into the default config; fields not present remain as defaults.
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return &cfg, fmt.Errorf("failed to parse user config: %w", err)
	}

	if err := validate(&cfg); err != nil {
		return &cfg, err
	}

	return &cfg, nil
}

// normalizeLegacyTOML rewrites deprecated check_hostname shapes onto the
// canonical keys so the Config struct can stay typed. The old value was a
// union: bool, the strings "false"/"true"/"strict", a bare domain string, or
// a domain list. Mapping:
//
//	false / "false"           -> check_hostname = "off"
//	true / "true"             -> check_hostname = "loose"
//	"strict"                  -> kept
//	bare domain / domain list -> check_hostname_allow
func normalizeLegacyTOML(data []byte) ([]byte, error) {
	var doc map[string]interface{}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return data, err
	}
	raw, ok := doc["check_hostname"]
	if !ok {
		return data, nil
	}
	switch v := raw.(type) {
	case bool:
		if v {
			doc["check_hostname"] = "loose"
		} else {
			doc["check_hostname"] = "off"
		}
	case string:
		switch v {
		case "off", "loose", "strict": // canonical already
		case "false":
			doc["check_hostname"] = "off"
		case "true":
			doc["check_hostname"] = "loose"
		default:
			// Bare domain: legacy single-entry allow list.
			delete(doc, "check_hostname")
			doc["check_hostname_allow"] = []string{v}
		}
	case []interface{}:
		allow := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("check_hostname: expected domain strings, got %T", item)
			}
			allow = append(allow, s)
		}
		delete(doc, "check_hostname")
		doc["check_hostname_allow"] = allow
	default:
		return nil, fmt.Errorf("check_hostname: unsupported value %v (type %T); use \"off\", \"loose\", \"strict\", or check_hostname_allow = [ ... ]", raw, raw)
	}
	return toml.Marshal(doc)
}

// validate rejects removed or misspelled values. It runs only on
// file-loaded configs; check_hostname shapes are fully normalized by
// normalizeLegacyTOML before this point. Programmatically built Configs
// rely on the zero-tolerant default branches in CheckHostnamePolicy and
// the resolver.
func validate(cfg *Config) error {
	if cfg.Server.Port < 1 || cfg.Server.Port > 65535 {
		return fmt.Errorf("server.port: %d is out of range (must be between 1 and 65535)", cfg.Server.Port)
	}

	switch cfg.CAInstall {
	case "", "auto", "always", "never":
	default:
		return fmt.Errorf("ca_install: %q is not one of \"auto\", \"always\", \"never\"", cfg.CAInstall)
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Log.Level)) {
	case "", "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("log.loglevel: %q is not one of \"debug\", \"info\", \"warn\", \"error\"", cfg.Log.Level)
	}

	if cfg.Timeout.Dial < 0 {
		return fmt.Errorf("timeout.dial: %d must not be negative", cfg.Timeout.Dial)
	}
	if cfg.Timeout.DNS < 0 {
		return fmt.Errorf("timeout.dns: %d must not be negative", cfg.Timeout.DNS)
	}

	switch cfg.Preference.Mode {
	case "", IPPreferenceStandard, IPPreferenceIPv6, IPPreferenceIPv4:
	default:
		if cfg.Preference.Mode == IPPreferenceMode("fastest") {
			return fmt.Errorf("preference.mode: \"fastest\" was removed; use \"standard\"")
		}
		return fmt.Errorf("preference.mode: %q is not one of \"standard\", \"ipv6\", \"ipv4\"", cfg.Preference.Mode)
	}

	switch cfg.Server.ProxyMode {
	case "", ProxyModePAC, ProxyModeGlobal, ProxyModeNone:
	default:
		return fmt.Errorf("server.proxy_mode: %q is not one of \"pac\", \"global\", \"none\"", cfg.Server.ProxyMode)
	}

	if cfg.Server.Upstream.Enabled() {
		if _, _, _, _, err := cfg.Server.Upstream.Parsed(); err != nil {
			return err
		}
	} else if cfg.Server.Upstream.Scheme != "" {
		switch cfg.Server.Upstream.Scheme {
		case "http", "socks5":
		default:
			return fmt.Errorf("server.upstream.scheme: %q is not one of \"http\", \"socks5\"", cfg.Server.Upstream.Scheme)
		}
	}

	for i, raw := range cfg.Rules.UpstreamURLs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		u, err := url.Parse(trimmed)
		if err != nil {
			return fmt.Errorf("rules.upstream_urls[%d]: invalid URL %q: %w", i, trimmed, err)
		}
		if !strings.EqualFold(u.Scheme, "https") {
			return fmt.Errorf("rules.upstream_urls[%d]: %q must use https scheme", i, trimmed)
		}
		if u.Hostname() == "" {
			return fmt.Errorf("rules.upstream_urls[%d]: %q must include a host", i, trimmed)
		}
	}

	return nil
}

// EnsureConfig ensures default config files exist. PAC scripts are generated
// dynamically from active rules unless a custom override (pac.custom) exists.
// On non-forced startup, any user-modified legacy "pac" file is migrated to
// "pac.custom", while untouched legacy default "pac" files are ignored.
func EnsureConfig(force bool) (string, error) {
	appDir, err := GetAppDataDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(appDir, 0700); err != nil {
		return "", err
	}

	if err := ensureFile(filepath.Join(appDir, "config.toml"), SampleConfigTOML, force); err != nil {
		return "", err
	}
	if !force {
		handleLegacyPAC(appDir)
	}

	return appDir, nil
}

// ResetConfig writes the default sample configuration to targetPath, creating
// parent directories if needed. When targetPath is empty, it resets the default
// config.toml in the application data directory. Custom PAC overrides,
// certificates, and rule files are preserved.
func ResetConfig(targetPath string) (string, error) {
	if targetPath == "" {
		appDir, err := GetAppDataDir()
		if err != nil {
			return "", err
		}
		targetPath = filepath.Join(appDir, "config.toml")
	}
	if err := os.MkdirAll(filepath.Dir(targetPath), 0700); err != nil {
		return "", err
	}
	if err := ensureFile(targetPath, SampleConfigTOML, true); err != nil {
		return "", err
	}
	return targetPath, nil
}

func handleLegacyPAC(appDir string) {
	legacyPath := filepath.Join(appDir, LegacyPACFileName)
	data, err := os.ReadFile(legacyPath)
	if err != nil {
		return
	}
	if IsLegacyDefaultPAC(data) {
		logger.System().Info("ignoring untouched legacy pac file; using dynamically generated PAC", "path", legacyPath)
		return
	}
	customPath := CustomPACPath(appDir)
	if _, err := os.Stat(customPath); err == nil {
		return
	}
	if err := os.Rename(legacyPath, customPath); err != nil {
		logger.System().Warn("failed to migrate user-modified legacy pac file; continuing to serve it in place", "from", legacyPath, "to", customPath, "error", err)
		return
	}
	logger.System().Info("migrated user-modified legacy pac file to custom override", "from", legacyPath, "to", customPath)
}

func ensureFile(path, content string, force bool) error {
	if _, err := os.Stat(path); os.IsNotExist(err) || force {
		if force {
			logger.System().Info("overwriting file", "path", path)
		} else {
			logger.System().Info("creating default file", "path", path)
		}
		return os.WriteFile(path, []byte(content), 0644)
	} else if err != nil {
		return err
	}
	return nil
}

var (
	appDataDirMu    sync.RWMutex
	userConfigDirFn = os.UserConfigDir
	appDataDirFn    func() (string, error)
)

// GetAppDataDir returns the application data directory.
func GetAppDataDir() (string, error) {
	appDataDirMu.RLock()
	overrideFn := appDataDirFn
	configDirFn := userConfigDirFn
	appDataDirMu.RUnlock()

	if overrideFn != nil {
		return overrideFn()
	}
	configDir, err := configDirFn()
	if err != nil {
		return "", err
	}
	appDir := filepath.Join(configDir, "snirect")
	return appDir, nil
}

// SetAppDataDirForTest overrides GetAppDataDir to return dir for the duration
// of the test and restores the previous hook via t.Cleanup.
//
// Tests calling SetAppDataDirForTest modify package-level state and must not
// run in parallel with other tests that read or override GetAppDataDir.
func SetAppDataDirForTest(t testing.TB, dir string) {
	t.Helper()
	appDataDirMu.Lock()
	prev := appDataDirFn
	appDataDirFn = func() (string, error) {
		return dir, nil
	}
	appDataDirMu.Unlock()

	t.Cleanup(func() {
		appDataDirMu.Lock()
		appDataDirFn = prev
		appDataDirMu.Unlock()
	})
}

// DefaultServiceLogPath returns the default background service log file path
// for the current OS (macOS and Windows). On Linux (where systemd user units
// log to journald) and other platforms, it returns an empty string.
func DefaultServiceLogPath() (string, error) {
	return DefaultServiceLogPathFor(runtime.GOOS)
}

// DefaultServiceLogPathFor returns the default background service log file path
// for the specified GOOS ("darwin", "windows", etc.).
func DefaultServiceLogPathFor(goos string) (string, error) {
	return defaultServiceLogPathFor(goos, os.UserHomeDir, os.Getenv)
}

func defaultServiceLogPathFor(goos string, homeDirFn func() (string, error), getenv func(string) string) (string, error) {
	switch goos {
	case "darwin":
		home, err := homeDirFn()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "Logs", "snirect", "snirect.log"), nil
	case "windows":
		if localAppData := strings.TrimSpace(getenv("LOCALAPPDATA")); localAppData != "" {
			return filepath.Join(localAppData, "snirect", "Logs", "snirect.log"), nil
		}
		home, err := homeDirFn()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "AppData", "Local", "snirect", "Logs", "snirect.log"), nil
	default:
		return "", nil
	}
}

// ResolveLogFile resolves cfg.Log.File consistently across CLI commands.
// Empty values return "". Relative paths are resolved against appDir
// (falling back to GetAppDataDir when appDir is empty).
func ResolveLogFile(cfg *Config, appDir string) string {
	if cfg == nil {
		return ""
	}
	logPath := strings.TrimSpace(cfg.Log.File)
	if logPath == "" {
		return ""
	}
	if filepath.IsAbs(logPath) {
		return filepath.Clean(logPath)
	}
	if appDir == "" {
		if d, err := GetAppDataDir(); err == nil {
			appDir = d
		}
	}
	if appDir != "" {
		return filepath.Join(appDir, logPath)
	}
	return filepath.Clean(logPath)
}
