package service

import (
	"os"
	"path/filepath"

	"github.com/xihale/snirect/internal/cert"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/logger"
)

// SetupCA initializes the root CA, generating it if missing.
func SetupCA() error {
	logger.System().Info("initializing certificate authority")

	appDir, err := config.EnsureConfig(false)
	if err != nil {
		return err
	}
	certDir := filepath.Join(appDir, "certs")
	if err := os.MkdirAll(certDir, 0700); err != nil {
		return err
	}

	caCertPath := filepath.Join(certDir, "root.crt")
	caKeyPath := filepath.Join(certDir, "root.key")

	// Generate CA if it doesn't exist
	if _, err := cert.NewCertificateManager(caCertPath, caKeyPath); err != nil {
		return err
	}

	return nil
}
