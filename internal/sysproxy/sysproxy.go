package sysproxy

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"

	"github.com/xihale/snirect/internal/logger"
)

// HasTool checks if a system tool is available in PATH
func HasTool(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// GetCertFingerprint returns the SHA256 fingerprint of a certificate file.
func GetCertFingerprint(certPath string) (string, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	return GetCertFingerprintFromPEM(data)
}

// GetCertFingerprintFromPEM returns the SHA256 fingerprint of a PEM-encoded certificate.
func GetCertFingerprintFromPEM(pemData []byte) (string, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return "", errors.New("failed to parse certificate PEM")
	}
	hash := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(hash[:]), nil
}

// GetCertFingerprintSHA1 returns the SHA1 fingerprint of a certificate file.
func GetCertFingerprintSHA1(certPath string) (string, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", errors.New("failed to parse certificate PEM")
	}
	hash := sha1.Sum(block.Bytes)
	return hex.EncodeToString(hash[:]), nil
}

// InstallCert installs the CA certificate to the system trust store.
// Returns true if newly installed, false if already present.
func InstallCert(certPath string) (bool, error) {
	return installCertPlatform(certPath)
}

// ForceInstallCert forces re-installation of the CA certificate.
func ForceInstallCert(certPath string) (bool, error) {
	logger.System().Info("force installing certificate", "path", certPath)

	_ = uninstallCertPlatform(certPath)
	return installCertPlatform(certPath)
}

// UninstallCert removes the CA certificate from the system trust store.
func UninstallCert(certPath string) error {
	return uninstallCertPlatform(certPath)
}

// CheckCertStatus checks if the CA certificate is installed in the system trust store.
func CheckCertStatus(certPath string) (bool, error) {
	return isCertInstalled(certPath), nil
}

// ErrUnsupportedDesktop is returned when the current desktop environment does
// not support automatic system proxy configuration.
var ErrUnsupportedDesktop = errors.New("unsupported desktop environment")

// SetPAC sets the system proxy auto-config URL.
func SetPAC(pacURL string) error {
	return setPACPlatform(pacURL)
}

// ClearPAC removes the system proxy auto-config URL.
func ClearPAC() error {
	return clearPACPlatform()
}

// SetGlobalProxy configures the OS manual HTTP and HTTPS system proxy.
func SetGlobalProxy(host string, port int) error {
	return setGlobalProxyPlatform(host, port)
}

// ClearGlobalProxy disables the OS manual HTTP and HTTPS system proxy if it was
// configured to point to Snirect.
func ClearGlobalProxy() error {
	return clearGlobalProxyPlatform()
}
