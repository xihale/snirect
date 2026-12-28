package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/logger"
)

var (
	reCLIURLCreds      = regexp.MustCompile(`(?i)\b((?:https?|socks5h?)://)([^/\s"'<>@]+)@`)
	reCLISnirectToken  = regexp.MustCompile(`(?i)(x-snirect-token\s*[:=]\s*["']?)([^\s"',;}\]]+)(["']?)`)
	reCLIPEMPrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// redactErrorSecrets strips embedded URL credentials, X-Snirect-Token values,
// and PEM private keys from CLI error strings and stderr warnings.
func redactErrorSecrets(s string) string {
	if s == "" {
		return ""
	}
	out := reCLIPEMPrivateKey.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	out = reCLISnirectToken.ReplaceAllString(out, "${1}[REDACTED]${3}")
	out = reCLIURLCreds.ReplaceAllString(out, "${1}***@")
	return out
}

// resolveConfigPath returns configFile when explicitly set, or the default
// config.toml inside appDir otherwise.
func resolveConfigPath(appDir string) string {
	if configFile != "" {
		return configFile
	}
	return filepath.Join(appDir, "config.toml")
}

// loadAppConfig ensures the app dir exists and loads config.toml (or configFile if specified).
//
// config.LoadConfig returns a non-nil fallback config (defaults overlaid with
// whatever decoded before the failure) alongside parse or validation errors.
// This helper propagates the raw error to callers so each command can enforce
// strict failure or explicit degraded fallback according to its role.
func loadAppConfig() (*config.Config, string, error) {
	if _, err := config.EnsureConfig(false); err != nil {
		return nil, "", fmt.Errorf("failed to initialize configuration: %w", err)
	}

	appDir, err := getAppDataDirFn()
	if err != nil {
		return nil, "", fmt.Errorf("failed to initialize configuration: %w", err)
	}

	targetConfig := resolveConfigPath(appDir)

	cfg, err := loadConfigFn(targetConfig)
	return cfg, appDir, err
}

// loadAppConfigOrFallback loads the application configuration and, when
// config.toml fails to parse or validate but a usable fallback config is
// available, writes a warning to errOut and proceeds with the fallback defaults.
// Fatal initialization errors where cfg is nil are still returned.
func loadAppConfigOrFallback(errOut io.Writer) (*config.Config, string, error) {
	cfg, appDir, err := loadAppConfigFn()
	if err != nil {
		if cfg == nil {
			return nil, appDir, err
		}
		targetConfig := resolveConfigPath(appDir)
		safeErr := redactErrorSecrets(err.Error())
		if errOut == nil {
			errOut = os.Stderr
		}
		fmt.Fprintf(errOut, "WARNING: config error in %s, using defaults: %s\n", targetConfig, safeErr)
		logger.Control().Error("config error, falling back to defaults", "error", safeErr)
	}
	return cfg, appDir, nil
}

func certPath(appDir string) string {
	return filepath.Join(appDir, "certs", "root.crt")
}

func certDir(appDir string) string {
	return filepath.Join(appDir, "certs")
}

// pacURL builds the PAC auto-config URL the proxy serves. It is shared by the
// `run`/`serve` lifecycle, the `proxy on` subcommand, and any other caller so
// the URL shape lives in exactly one place.
func pacURL(host string, port int) string {
	return fmt.Sprintf("http://%s:%d/pac/?t=%d", host, port, time.Now().Unix())
}
