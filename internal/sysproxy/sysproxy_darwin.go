//go:build darwin

package sysproxy

import (
	"errors"
	"fmt"
	"github.com/xihale/snirect/internal/logger"
	"os"
	"os/exec"
	"strings"
)

func installCertPlatform(certPath string) (bool, error) {
	if isCertInstalled(certPath) {
		logger.System().Info("root certificate already installed in system trust store")
		return false, nil
	}

	logger.System().Info("installing certificate", "path", certPath)
	keychainPath := os.ExpandEnv("$HOME/Library/Keychains/login.keychain-db")

	cmd := exec.Command("security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", keychainPath, certPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	logger.System().Info("running certificate install command", "command", "security add-trusted-cert", "keychain", keychainPath, "cert_path", certPath)

	if err := cmd.Run(); err != nil {
		return false, fmt.Errorf("安装证书失败: %v，请手动安装证书: %s", err, certPath)
	}

	logger.System().Info("certificate installed")
	return true, nil
}

func isCertInstalled(certPath string) bool {
	fingerprint, err := GetCertFingerprint(certPath)
	if err != nil {
		return false
	}

	cmd := exec.Command("security", "find-certificate", "-a", "-c", "Snirect Root CA", "-p")
	output, err := cmd.Output()
	if err != nil {
		return false
	}

	installedCerts := strings.Split(string(output), "-----END CERTIFICATE-----")

	for _, installedCert := range installedCerts {
		if strings.TrimSpace(installedCert) == "" {
			continue
		}
		pemBlock := strings.TrimSpace(installedCert) + "\n-----END CERTIFICATE-----\n"
		installedFingerprint, err := GetCertFingerprintFromPEM([]byte(pemBlock))
		if err == nil && installedFingerprint == fingerprint {
			return true
		}
	}

	return false
}

func forceInstallCertPlatform(certPath string) (bool, error) {
	logger.System().Info("force installing certificate", "path", certPath)

	uninstallCertPlatform(certPath)
	return installCertPlatform(certPath)
}

func uninstallCertPlatform(certPath string) error {
	logger.System().Info("trying to uninstall certificate")

	keychainPath := os.ExpandEnv("$HOME/Library/Keychains/login.keychain-db")

	cmd := exec.Command("security", "delete-certificate", "-c", "Snirect Root CA", keychainPath)
	output, err := cmd.CombinedOutput()

	if err != nil {
		if strings.Contains(string(output), "SecKeychainSearchCopyNext") {
			logger.System().Info("certificate not found")
			return nil
		}
		return fmt.Errorf("卸载证书失败: %v, 输出: %s", err, string(output))
	}

	logger.System().Info("certificate uninstalled")
	return nil
}

func checkCertStatusPlatform(certPath string) (bool, error) {
	installed := isCertInstalled(certPath)
	return installed, nil
}

func setPACPlatform(pacURL string) error {
	interfaces, err := getNetworkInterfaces()
	if err != nil {
		logger.System().Warn("failed to get network interfaces, cannot set proxy", "error", err)
		return fmt.Errorf("failed to list network interfaces via networksetup: %w", err)
	}

	if len(interfaces) == 0 {
		logger.System().Warn("no active network interfaces found, cannot set proxy")
		return errors.New("no active network interfaces found")
	}

	var errs []error
	succeeded := 0
	for _, iface := range interfaces {
		logger.System().Info("setting PAC proxy for interface", "interface", iface)
		cmd := exec.Command("networksetup", "-setautoproxyurl", iface, pacURL)
		if output, err := cmd.CombinedOutput(); err != nil {
			outStr := strings.TrimSpace(string(output))
			logger.System().Warn("failed to set proxy for interface", "interface", iface, "error", err, "output", outStr)
			if outStr != "" {
				errs = append(errs, fmt.Errorf("%s: %w (%s)", iface, err, outStr))
			} else {
				errs = append(errs, fmt.Errorf("%s: %w", iface, err))
			}
		} else {
			logger.System().Info("proxy set for interface", "interface", iface)
			succeeded++
		}
	}

	if succeeded == 0 {
		return fmt.Errorf("failed to set PAC proxy on network interfaces: %w", errors.Join(errs...))
	}
	return nil
}

func clearPACPlatform() error {
	interfaces, err := getNetworkInterfaces()
	if err != nil {
		logger.System().Warn("failed to get network interfaces", "error", err)
		return fmt.Errorf("failed to list network interfaces via networksetup: %w", err)
	}

	if len(interfaces) == 0 {
		return nil
	}

	var errs []error
	succeeded := 0
	for _, iface := range interfaces {
		logger.System().Info("clearing PAC proxy for interface", "interface", iface)
		cmd := exec.Command("networksetup", "-setautoproxystate", iface, "off")
		if output, err := cmd.CombinedOutput(); err != nil {
			outStr := strings.TrimSpace(string(output))
			logger.System().Warn("failed to clear proxy for interface", "interface", iface, "error", err, "output", outStr)
			if outStr != "" {
				errs = append(errs, fmt.Errorf("%s: %w (%s)", iface, err, outStr))
			} else {
				errs = append(errs, fmt.Errorf("%s: %w", iface, err))
			}
		} else {
			succeeded++
		}
	}

	if succeeded == 0 && len(errs) > 0 {
		return fmt.Errorf("failed to clear PAC proxy on network interfaces: %w", errors.Join(errs...))
	}
	return nil
}

func setGlobalProxyPlatform(host string, port int) error {
	interfaces, err := getNetworkInterfaces()
	if err != nil {
		logger.System().Warn("failed to get network interfaces, cannot set global proxy", "error", err)
		return fmt.Errorf("failed to list network interfaces via networksetup: %w", err)
	}

	if len(interfaces) == 0 {
		logger.System().Warn("no active network interfaces found, cannot set global proxy")
		return errors.New("no active network interfaces found")
	}

	var errs []error
	succeeded := 0
	for _, iface := range interfaces {
		logger.System().Info("setting global HTTP/HTTPS proxy for interface", "interface", iface, "host", host, "port", port)
		ifaceErr := false
		for _, argv := range macOSGlobalSetCommands(iface, host, port) {
			cmd := exec.Command(argv[0], argv[1:]...)
			if output, err := cmd.CombinedOutput(); err != nil {
				outStr := strings.TrimSpace(string(output))
				logger.System().Warn("failed to set global proxy for interface", "interface", iface, "args", argv[1:], "error", err, "output", outStr)
				if outStr != "" {
					errs = append(errs, fmt.Errorf("%s: %w (%s)", iface, err, outStr))
				} else {
					errs = append(errs, fmt.Errorf("%s: %w", iface, err))
				}
				ifaceErr = true
				break
			}
		}
		if !ifaceErr {
			logger.System().Info("global proxy set for interface", "interface", iface)
			succeeded++
		}
	}

	if succeeded == 0 {
		return fmt.Errorf("failed to set global proxy on network interfaces: %w", errors.Join(errs...))
	}
	return nil
}

func clearGlobalProxyPlatform() error {
	interfaces, err := getNetworkInterfaces()
	if err != nil {
		logger.System().Warn("failed to get network interfaces", "error", err)
		return fmt.Errorf("failed to list network interfaces via networksetup: %w", err)
	}

	if len(interfaces) == 0 {
		return nil
	}

	var errs []error
	succeeded := 0
	attempted := 0
	for _, iface := range interfaces {
		clearHTTP := false
		if out, err := exec.Command("networksetup", "-getwebproxy", iface).Output(); err == nil {
			clearHTTP = IsMacOSGlobalProxyEnabled(string(out))
		}
		clearHTTPS := false
		if out, err := exec.Command("networksetup", "-getsecurewebproxy", iface).Output(); err == nil {
			clearHTTPS = IsMacOSGlobalProxyEnabled(string(out))
		}
		cmds := macOSGlobalClearCommands(iface, clearHTTP, clearHTTPS)
		if len(cmds) == 0 {
			continue
		}
		attempted++
		ifaceErr := false
		for _, argv := range cmds {
			cmd := exec.Command(argv[0], argv[1:]...)
			if output, err := cmd.CombinedOutput(); err != nil {
				outStr := strings.TrimSpace(string(output))
				logger.System().Warn("failed to clear global proxy for interface", "interface", iface, "args", argv[1:], "error", err, "output", outStr)
				if outStr != "" {
					errs = append(errs, fmt.Errorf("%s: %w (%s)", iface, err, outStr))
				} else {
					errs = append(errs, fmt.Errorf("%s: %w", iface, err))
				}
				ifaceErr = true
			}
		}
		if !ifaceErr {
			succeeded++
		}
	}

	if attempted > 0 && succeeded == 0 && len(errs) > 0 {
		return fmt.Errorf("failed to clear global proxy on network interfaces: %w", errors.Join(errs...))
	}
	return nil
}

func getNetworkInterfaces() ([]string, error) {
	cmd := exec.Command("networksetup", "-listallnetworkservices")
	output, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	lines := strings.Split(string(output), "\n")
	var interfaces []string

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "*") || strings.Contains(line, "An asterisk") {
			continue
		}
		interfaces = append(interfaces, line)
	}

	return interfaces, nil
}
