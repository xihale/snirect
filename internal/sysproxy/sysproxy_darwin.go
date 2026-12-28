//go:build darwin

package sysproxy

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/xihale/snirect/internal/logger"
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

func uninstallCertPlatform() error {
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

func execMacOSOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}

func execMacOSCombinedOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func runMacOSInterfaceOp(op macOSInterfaceOp) error {
	return runMacOSInterfaceOpWithRunner(
		context.Background(),
		op,
		defaultMacOSMaxConcurrency,
		execMacOSOutput,
		execMacOSCombinedOutput,
	)
}

func setPACPlatform(pacURL string) error {
	return runMacOSInterfaceOp(macOSInterfaceOp{
		listErrMsg:    "failed to get network interfaces, cannot set proxy",
		emptyErrMsg:   "no active network interfaces found, cannot set proxy",
		failOnEmpty:   true,
		failErrPrefix: "failed to set PAC proxy on network interfaces",
		commandsFor: func(iface string) [][]string {
			return [][]string{{"networksetup", "-setautoproxyurl", iface, pacURL}}
		},
		onBeforeIface: func(iface string) {
			logger.System().Info("setting PAC proxy for interface", "interface", iface)
		},
		onAfterIface: func(iface string) {
			logger.System().Info("proxy set for interface", "interface", iface)
		},
		onCmdError: func(iface string, _ []string, err error, outStr string) {
			logger.System().Warn("failed to set proxy for interface", "interface", iface, "error", err, "output", outStr)
		},
	})
}

func clearPACPlatform() error {
	return runMacOSInterfaceOp(macOSInterfaceOp{
		listErrMsg:    "failed to get network interfaces",
		failOnEmpty:   false,
		failErrPrefix: "failed to clear PAC proxy on network interfaces",
		commandsFor: func(iface string) [][]string {
			return [][]string{{"networksetup", "-setautoproxystate", iface, "off"}}
		},
		onBeforeIface: func(iface string) {
			logger.System().Info("clearing PAC proxy for interface", "interface", iface)
		},
		onCmdError: func(iface string, _ []string, err error, outStr string) {
			logger.System().Warn("failed to clear proxy for interface", "interface", iface, "error", err, "output", outStr)
		},
	})
}

func setGlobalProxyPlatform(host string, port int) error {
	return runMacOSInterfaceOp(macOSInterfaceOp{
		listErrMsg:       "failed to get network interfaces, cannot set global proxy",
		emptyErrMsg:      "no active network interfaces found, cannot set global proxy",
		failOnEmpty:      true,
		failErrPrefix:    "failed to set global proxy on network interfaces",
		failFastPerIface: true,
		commandsFor: func(iface string) [][]string {
			return macOSGlobalSetCommands(iface, host, port)
		},
		onBeforeIface: func(iface string) {
			logger.System().Info("setting global HTTP/HTTPS proxy for interface", "interface", iface, "host", host, "port", port)
		},
		onAfterIface: func(iface string) {
			logger.System().Info("global proxy set for interface", "interface", iface)
		},
		onCmdError: func(iface string, argv []string, err error, outStr string) {
			logger.System().Warn("failed to set global proxy for interface", "interface", iface, "args", argv[1:], "error", err, "output", outStr)
		},
	})
}

func clearGlobalProxyPlatform() error {
	return runMacOSInterfaceOp(macOSInterfaceOp{
		listErrMsg:            "failed to get network interfaces",
		failOnEmpty:           false,
		failErrPrefix:         "failed to clear global proxy on network interfaces",
		commandsForWithRunner: macOSGlobalClearCommandsForService,
		onCmdError: func(iface string, argv []string, err error, outStr string) {
			logger.System().Warn("failed to clear global proxy for interface", "interface", iface, "args", argv[1:], "error", err, "output", outStr)
		},
	})
}
