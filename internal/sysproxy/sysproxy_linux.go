//go:build linux

package sysproxy

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/xihale/snirect/internal/logger"
)

// privExec wraps a command with the available privilege escalation mechanism.
// As root (proot/chroot/containers, where sudo is typically not installed)
// commands run directly; otherwise they go through sudo; without either we
// fail with an actionable error instead of "exec: sudo: not found".
func privExec(name string, args ...string) (*exec.Cmd, error) {
	if os.Geteuid() == 0 {
		return exec.Command(name, args...), nil
	}
	if _, err := exec.LookPath("sudo"); err == nil {
		return exec.Command("sudo", append([]string{name}, args...)...), nil
	}
	return nil, fmt.Errorf("当前非 root 且未找到 sudo，无法执行 %s；请以 root 运行或安装 sudo 后重试", name)
}

func installCertPlatform(certPath string) (bool, error) {
	if isCertInstalled(certPath) {
		logger.System().Info("root certificate already installed in system trust store")
		return false, nil
	}

	logger.System().Info("installing certificate", "path", certPath)

	// Remove any previously installed Snirect CA from p11-kit trust source
	// to prevent duplicates (trust anchor --store creates .1, .2, ... suffixes)
	cleanSnirectPK11TrustAnchors()

	// Prefer the p11-kit trust tool on any distro that ships it. Distro
	// detection via directory layout is unreliable: /usr/local/share/ca-certificates
	// can exist on Arch/Manjaro too (mkcert/reqable create it), which made the
	// old Debian-first check misroute Manjaro into update-ca-certificates.
	if path, err := exec.LookPath("trust"); err == nil {
		logger.System().Info("installing certificate with trust tool")
		cmd, err := privExec(path, "anchor", "--store", certPath)
		if err != nil {
			return false, err
		}
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		logger.System().Info("running certificate install command", "command", cmd.Path, "args", cmd.Args[1:])
		if err := cmd.Run(); err != nil {
			// Distro-specific failure: Debian ships the trust tool but a
			// read-only p11-kit trust module, so anchor --store always fails
			// with "p11-kit: no configured writable location to store
			// anchors". Fall through to the distro anchor directories below.
			logger.System().Warn("trust tool install failed, falling back to distro anchor directories", "error", err)
		} else {
			refreshLinuxTrustBundle()

			if isCertInstalled(certPath) {
				return true, nil
			}
			// trust anchor succeeded but the system bundle does not include the
			// anchor (e.g. Debian layouts that only rebuild via
			// update-ca-certificates) — fall through to the anchors path below.
			logger.System().Warn("trust tool install not visible in system bundle, falling back to distro anchor directories")
		}
	}

	// No trust tool, or its result did not verify: copy the CA into the
	// distro's anchor directory and refresh with the matching update command.
	logger.System().Info("installing certificate via distro anchor directories")
	return installCertViaAnchors(certPath)
}

// refreshLinuxTrustBundle rebuilds the merged system CA bundle with whatever
// update command the distro ships. Best-effort: callers verify the install
// against the on-disk bundle afterwards.
func refreshLinuxTrustBundle() {
	if _, err := exec.LookPath("update-ca-trust"); err == nil {
		if cmd, err := privExec("update-ca-trust", "extract"); err == nil {
			_ = cmd.Run()
		}
	} else if _, err := exec.LookPath("update-ca-certificates"); err == nil {
		if cmd, err := privExec("update-ca-certificates"); err == nil {
			_ = cmd.Run()
		}
	}
}

// installCertViaAnchors copies the CA into the distro's anchor directory and
// refreshes the system bundle with the matching update command.
func installCertViaAnchors(certPath string) (bool, error) {
	var destPath string
	var updateCmd string
	var updateArgs []string

	if _, err := os.Stat("/etc/pki/ca-trust/source/anchors/"); err == nil {
		destPath = "/etc/pki/ca-trust/source/anchors/snirect-root.pem"
		updateCmd = "update-ca-trust"
		updateArgs = []string{"extract"}
	} else if _, err := os.Stat("/usr/local/share/ca-certificates/"); err == nil {
		destPath = "/usr/local/share/ca-certificates/snirect-root.crt"
		updateCmd = "update-ca-certificates"
	} else if _, err := os.Stat("/etc/ca-certificates/trust-source/anchors/"); err == nil {
		destPath = "/etc/ca-certificates/trust-source/anchors/snirect-root.crt"
		// p11-kit-managed layout (Arch-style). update-ca-trust is canonical
		// where present; without it, rebuild the compat bundle with
		// `trust extract-compat` (mkcert's choice) instead of assuming
		// update-ca-certificates exists.
		updateCmd = "update-ca-certificates"
		if _, err := exec.LookPath("update-ca-trust"); err == nil {
			updateCmd = "update-ca-trust"
			updateArgs = []string{"extract"}
		} else if _, err := exec.LookPath("trust"); err == nil {
			updateCmd = "trust"
			updateArgs = []string{"extract-compat"}
		}
	} else if _, err := os.Stat("/usr/share/pki/trust/anchors/"); err == nil {
		destPath = "/usr/share/pki/trust/anchors/snirect-root.pem"
		updateCmd = "update-ca-certificates"
	} else {
		return false, fmt.Errorf("不支持的 Linux 发行版：无法检测到标准的 CA 安装路径，且未找到 trust 工具。\n请将证书手动添加到系统信任库中。")
	}

	// 读取证书数据
	data, err := os.ReadFile(certPath)
	if err != nil {
		return false, err
	}

	// 写入证书文件
	logger.System().Info("writing certificate", "path", destPath)
	teeCmd, err := privExec("tee", destPath)
	if err != nil {
		return false, err
	}
	teeCmd.Stdin = strings.NewReader(string(data))
	teeCmd.Stdout = nil
	teeCmd.Stderr = os.Stderr
	if err := teeCmd.Run(); err != nil {
		return false, fmt.Errorf("写入证书文件失败: %v\n请手动将证书复制到 %s", err, destPath)
	}

	// 运行更新命令
	logger.System().Info("updating trust store", "command", updateCmd)
	upCmd, err := privExec(updateCmd, updateArgs...)
	if err != nil {
		return false, err
	}
	upCmd.Stdout = os.Stdout
	upCmd.Stderr = os.Stderr
	if err := upCmd.Run(); err != nil {
		return false, fmt.Errorf("更新信任库失败: %v\n请尝试手动运行: sudo %s %s", err, updateCmd, strings.Join(updateArgs, " "))
	}

	// 验证安装
	if !isCertInstalled(certPath) {
		return false, fmt.Errorf("安装似乎完成了，但在系统信任库中仍未检测到证书。\n请重启应用或尝试手动安装。")
	}

	return true, nil
}

func isCertInstalled(certPath string) bool {
	// Parse our CA certificate.
	pemData, err := os.ReadFile(certPath)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(pemData)
	if block == nil {
		return false
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}

	// Match the CA against the system trust store *as it currently exists on
	// disk*. We deliberately do NOT use x509.SystemCertPool(): on Linux that
	// function is backed by a sync.Once that reads the bundle
	// (/etc/ssl/certs/ca-certificates.crt and friends) exactly once per process
	// and serves a stale snapshot on every later call. Because installCertPlatform
	// checks isCertInstalled both before and after running update-ca-certificates,
	// the pre-install check would warm the cache against a bundle that does not
	// yet contain our CA — making the post-install check report a false "not
	// installed" right after a successful install. Re-reading the bundle fresh
	// each call avoids that whole class of staleness bugs.
	pool := loadLinuxSystemRoots()
	if pool == nil {
		return false
	}
	_, err = caCert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err == nil
}

// loadLinuxSystemRoots reads the system root CA bundle directly from disk,
// mirroring the file/directory search order Go's crypto/x509 uses internally
// (see root_linux.go) but bypassing the process-wide sync.Once cache. We honor
// SSL_CERT_FILE / SSL_CERT_DIR the same way the stdlib does so the result stays
// consistent with everything else that trusts the system store.
func loadLinuxSystemRoots() *x509.CertPool {
	files := []string{
		"/etc/ssl/certs/ca-certificates.crt",                // Debian/Ubuntu/Gentoo etc.
		"/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora/RHEL 6
		"/etc/ssl/ca-bundle.pem",                            // OpenSUSE
		"/etc/pki/tls/cacert.pem",                           // OpenELEC
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS/RHEL 7
		"/etc/ssl/cert.pem",                                 // Alpine Linux
	}
	if f := os.Getenv("SSL_CERT_FILE"); f != "" {
		files = []string{f}
	}
	dirs := []string{
		"/etc/ssl/certs",     // SLES10/SLES11
		"/etc/pki/tls/certs", // Fedora/RHEL
	}
	explicitDir := false
	if d := os.Getenv("SSL_CERT_DIR"); d != "" {
		explicitDir = true
		rawDirs := strings.Split(d, ":")
		dirs = make([]string, 0, len(rawDirs))
		for _, dir := range rawDirs {
			if dir != "" {
				dirs = append(dirs, dir)
			}
		}
	}

	return loadLinuxSystemRootsFrom(files, dirs, explicitDir)
}

func loadLinuxSystemRootsFrom(files, dirs []string, explicitDir bool) *x509.CertPool {
	pool := x509.NewCertPool()
	loadedFromFile := false
	for _, file := range files {
		if file == "" {
			continue
		}
		if data, err := os.ReadFile(file); err == nil {
			if pool.AppendCertsFromPEM(data) {
				loadedFromFile = true
				break // first bundle with valid certs wins
			}
		}
	}
	if !loadedFromFile || explicitDir {
		for _, dir := range dirs {
			if dir == "" {
				continue
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				if data, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil {
					pool.AppendCertsFromPEM(data)
				}
			}
		}
	}
	return pool
}

func forceInstallCertPlatform(certPath string) (bool, error) {
	logger.System().Info("force installing certificate", "path", certPath)

	_ = uninstallCertPlatform(certPath)
	return installCertPlatform(certPath)
}

func uninstallCertPlatform(certPath string) error {
	logger.System().Info("trying to uninstall certificate")

	// Clean p11-kit trust source entries
	cleanSnirectPK11TrustAnchors()

	certPaths := []string{
		"/usr/local/share/ca-certificates/snirect-root.crt",
		"/etc/pki/ca-trust/source/anchors/snirect-root.crt",
		"/etc/pki/ca-trust/source/anchors/snirect-root.pem",
		"/etc/ca-certificates/trust-source/anchors/snirect-root.crt",
		"/usr/share/pki/trust/anchors/snirect-root.pem",
		// Legacy builds symlinked the anchor into /etc/ssl/certs directly;
		// removing the anchor leaves this dangling.
		"/etc/ssl/certs/snirect-root.pem",
	}

	removed := false

	for _, path := range certPaths {
		if _, err := os.Stat(path); err == nil {
			logger.System().Info("removing certificate", "path", path)
			rmCmd, err := privExec("rm", path)
			if err != nil {
				return err
			}
			rmCmd.Stdout = os.Stdout
			rmCmd.Stderr = os.Stderr
			if err := rmCmd.Run(); err != nil {
				logger.System().Warn("failed to remove certificate", "path", path, "error", err)
			} else {
				removed = true
			}
		}
	}

	// Refresh every store whose update tool exists; systems can carry both
	// layouts (e.g. p11-kit plus a Debian-style bundle), and each removal
	// above only takes effect in the store it was refreshed from.
	if path, err := exec.LookPath("update-ca-certificates"); err == nil {
		logger.System().Info("updating CA certificates")
		upCmd, err := privExec(path)
		if err != nil {
			return err
		}
		upCmd.Stdout = os.Stdout
		upCmd.Stderr = os.Stderr
		if err := upCmd.Run(); err != nil {
			return fmt.Errorf("failed to update trust store: %v", err)
		}
		removed = true
	}
	if path, err := exec.LookPath("update-ca-trust"); err == nil {
		logger.System().Info("updating CA trust store")
		upCmd, err := privExec(path)
		if err != nil {
			return err
		}
		upCmd.Stdout = os.Stdout
		upCmd.Stderr = os.Stderr
		if err := upCmd.Run(); err != nil {
			return fmt.Errorf("failed to update trust store: %v", err)
		}
		removed = true
	}

	if removed {
		logger.System().Info("certificate uninstalled")
	} else {
		logger.System().Info("certificate not found in system trust store")
	}

	return nil
}

func checkCertStatusPlatform(certPath string) (bool, error) {
	installed := isCertInstalled(certPath)
	return installed, nil
}

func setPACPlatform(pacURL string) error {
	de := getDesktopEnvironment()
	switch de {
	case "gnome":
		if !HasTool("gsettings") {
			logger.System().Warn("detected GNOME-like environment but gsettings not found, cannot set proxy")
			return fmt.Errorf("detected GNOME desktop but gsettings was not found; configure proxy environment variables with `snirect proxy env`")
		}
		logger.System().Info("detected GNOME-like environment, setting proxy via gsettings")
		return setGnomeProxy(pacURL)
	case "kde":
		tool, ok := FindKWriteConfig(exec.LookPath)
		if !ok {
			logger.System().Warn("detected KDE but neither kwriteconfig6 nor kwriteconfig5 found, cannot set proxy")
			return fmt.Errorf("detected KDE desktop but neither kwriteconfig6 nor kwriteconfig5 was found; configure proxy environment variables with `snirect proxy env`")
		}
		logger.System().Info("detected KDE, setting proxy", "tool", tool)
		return setKDEProxy(tool, pacURL)
	default:
		logger.System().Warn("auto-proxy setting not supported for desktop environment", "desktop_environment", de)
		if de == "" {
			return fmt.Errorf("%w: automatic system proxy is not supported in this desktop environment (XDG_CURRENT_DESKTOP/DESKTOP_SESSION is unset); configure proxy environment variables with `snirect proxy env`", ErrUnsupportedDesktop)
		}
		return fmt.Errorf("%w: automatic system proxy is not supported for desktop environment %q; configure proxy environment variables with `snirect proxy env`", ErrUnsupportedDesktop, de)
	}
}

func clearPACPlatform() error {
	de := getDesktopEnvironment()
	switch de {
	case "gnome":
		if !HasTool("gsettings") {
			logger.System().Warn("detected GNOME-like environment but gsettings not found, cannot clear proxy")
			return fmt.Errorf("detected GNOME desktop but gsettings was not found; clear proxy environment variables manually if set")
		}
		return clearGnomeProxy()
	case "kde":
		tool, ok := FindKWriteConfig(exec.LookPath)
		if !ok {
			logger.System().Warn("detected KDE but neither kwriteconfig6 nor kwriteconfig5 found, cannot clear proxy")
			return fmt.Errorf("detected KDE desktop but neither kwriteconfig6 nor kwriteconfig5 was found; clear proxy environment variables manually if set")
		}
		return clearKDEProxy(tool)
	default:
		logger.System().Warn("auto-proxy clearing not supported for desktop environment", "desktop_environment", de)
		if de == "" {
			return fmt.Errorf("%w: automatic system proxy is not supported in this desktop environment (XDG_CURRENT_DESKTOP/DESKTOP_SESSION is unset)", ErrUnsupportedDesktop)
		}
		return fmt.Errorf("%w: automatic system proxy is not supported for desktop environment %q", ErrUnsupportedDesktop, de)
	}
}

func setGlobalProxyPlatform(host string, port int) error {
	de := getDesktopEnvironment()
	switch de {
	case "gnome":
		if !HasTool("gsettings") {
			logger.System().Warn("detected GNOME-like environment but gsettings not found, cannot set global proxy")
			return fmt.Errorf("detected GNOME desktop but gsettings was not found; configure proxy environment variables with `snirect proxy env`")
		}
		logger.System().Info("detected GNOME-like environment, setting global proxy via gsettings")
		return setGnomeGlobalProxy(host, port)
	case "kde":
		tool, ok := FindKWriteConfig(exec.LookPath)
		if !ok {
			logger.System().Warn("detected KDE but neither kwriteconfig6 nor kwriteconfig5 found, cannot set global proxy")
			return fmt.Errorf("detected KDE desktop but neither kwriteconfig6 nor kwriteconfig5 was found; configure proxy environment variables with `snirect proxy env`")
		}
		logger.System().Info("detected KDE, setting global proxy", "tool", tool)
		return setKDEGlobalProxy(tool, host, port)
	default:
		logger.System().Warn("global proxy setting not supported for desktop environment", "desktop_environment", de)
		if de == "" {
			return fmt.Errorf("%w: automatic system proxy is not supported in this desktop environment (XDG_CURRENT_DESKTOP/DESKTOP_SESSION is unset); configure proxy environment variables with `snirect proxy env`", ErrUnsupportedDesktop)
		}
		return fmt.Errorf("%w: automatic system proxy is not supported for desktop environment %q; configure proxy environment variables with `snirect proxy env`", ErrUnsupportedDesktop, de)
	}
}

func clearGlobalProxyPlatform() error {
	de := getDesktopEnvironment()
	switch de {
	case "gnome":
		if !HasTool("gsettings") {
			logger.System().Warn("detected GNOME-like environment but gsettings not found, cannot clear global proxy")
			return fmt.Errorf("detected GNOME desktop but gsettings was not found; clear proxy environment variables manually if set")
		}
		return clearGnomeGlobalProxy()
	case "kde":
		tool, ok := FindKWriteConfig(exec.LookPath)
		if !ok {
			logger.System().Warn("detected KDE but neither kwriteconfig6 nor kwriteconfig5 found, cannot clear global proxy")
			return fmt.Errorf("detected KDE desktop but neither kwriteconfig6 nor kwriteconfig5 was found; clear proxy environment variables manually if set")
		}
		return clearKDEGlobalProxy(tool)
	default:
		logger.System().Warn("global proxy clearing not supported for desktop environment", "desktop_environment", de)
		if de == "" {
			return fmt.Errorf("%w: automatic system proxy is not supported in this desktop environment (XDG_CURRENT_DESKTOP/DESKTOP_SESSION is unset)", ErrUnsupportedDesktop)
		}
		return fmt.Errorf("%w: automatic system proxy is not supported for desktop environment %q", ErrUnsupportedDesktop, de)
	}
}

func getDesktopEnvironment() string {
	xdg := os.Getenv("XDG_CURRENT_DESKTOP")
	if xdg == "" {
		xdg = os.Getenv("DESKTOP_SESSION")
	}
	xdg = strings.ToLower(xdg)

	if strings.Contains(xdg, "gnome") || strings.Contains(xdg, "unity") || strings.Contains(xdg, "deepin") || strings.Contains(xdg, "pantheon") {
		return "gnome"
	}
	if strings.Contains(xdg, "kde") || strings.Contains(xdg, "plasma") {
		return "kde"
	}
	return xdg
}

func setGnomeProxy(pacURL string) error {
	if err := runCommand("gsettings", "set", "org.gnome.system.proxy", "mode", "auto"); err != nil {
		return err
	}
	return runCommand("gsettings", "set", "org.gnome.system.proxy", "autoconfig-url", pacURL)
}

func clearGnomeProxy() error {
	if err := runCommand("gsettings", "set", "org.gnome.system.proxy", "mode", "none"); err != nil {
		return err
	}
	return runCommand("gsettings", "set", "org.gnome.system.proxy", "autoconfig-url", "")
}

func setKDEProxy(tool, pacURL string) error {
	if err := runCommand(tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "2"); err != nil {
		return err
	}
	if err := runCommand(tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "Proxy Config Script", pacURL); err != nil {
		return err
	}

	if HasTool("dbus-send") {
		_ = runCommand("dbus-send", "--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:''")
	}
	return nil
}

func clearKDEProxy(tool string) error {
	if err := runCommand(tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"); err != nil {
		return err
	}
	if err := runCommand(tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "Proxy Config Script", ""); err != nil {
		return err
	}

	if HasTool("dbus-send") {
		_ = runCommand("dbus-send", "--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:''")
	}
	return nil
}

func setGnomeGlobalProxy(host string, port int) error {
	for _, argv := range gnomeGlobalSetCommands(host, port) {
		if err := runCommand(argv[0], argv[1:]...); err != nil {
			return err
		}
	}
	return nil
}

func clearGnomeGlobalProxy() error {
	// Guardrail: only clear GNOME manual proxy settings if manual mode is active
	// and the configured host is a local loopback host that Snirect could have set.
	if modeOut, err := exec.Command("gsettings", "get", "org.gnome.system.proxy", "mode").Output(); err == nil {
		if !IsGnomeManualMode(string(modeOut)) {
			return nil
		}
		if hostOut, hostErr := exec.Command("gsettings", "get", "org.gnome.system.proxy.http", "host").Output(); hostErr == nil {
			h := strings.Trim(strings.TrimSpace(string(hostOut)), `"'`)
			if h != "" && !IsLoopbackHost(h) {
				logger.System().Info("skipping GNOME global proxy clear for non-loopback host", "host", h)
				return nil
			}
		}
	}

	for _, argv := range gnomeGlobalClearCommands() {
		if err := runCommand(argv[0], argv[1:]...); err != nil {
			return err
		}
	}
	return nil
}

func setKDEGlobalProxy(tool, host string, port int) error {
	for _, argv := range kdeGlobalSetCommands(tool, host, port) {
		if err := runCommand(argv[0], argv[1:]...); err != nil {
			return err
		}
	}

	if HasTool("dbus-send") {
		_ = runCommand("dbus-send", "--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:''")
	}
	return nil
}

func clearKDEGlobalProxy(tool string) error {
	// Guardrail: if kreadconfig is available, only clear KDE manual proxy
	// settings when ProxyType=1 and httpProxy points to a local loopback proxy.
	if readTool, ok := FindKReadConfig(exec.LookPath); ok {
		if typeOut, err := exec.Command(readTool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType").Output(); err == nil {
			if strings.TrimSpace(string(typeOut)) != "1" {
				return nil
			}
			if httpOut, httpErr := exec.Command(readTool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy").Output(); httpErr == nil {
				val := strings.TrimSpace(string(httpOut))
				if val != "" && !IsSnirectGlobalProxyAddr(val) {
					logger.System().Info("skipping KDE global proxy clear for non-loopback proxy", "httpProxy", val)
					return nil
				}
			}
		}
	}

	for _, argv := range kdeGlobalClearCommands(tool) {
		if err := runCommand(argv[0], argv[1:]...); err != nil {
			return err
		}
	}

	if HasTool("dbus-send") {
		_ = runCommand("dbus-send", "--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:''")
	}
	return nil
}

func runCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	if output, err := cmd.CombinedOutput(); err != nil {
		outStr := strings.TrimSpace(string(output))
		logger.System().Debug("command failed", "command", name, "args", args, "error", err, "output", outStr)
		if outStr != "" {
			return fmt.Errorf("%s failed: %w (%s)", name, err, outStr)
		}
		return fmt.Errorf("%s failed: %w", name, err)
	}
	logger.System().Debug("command executed", "command", name, "args", args)
	return nil
}

func cleanSnirectPK11TrustAnchors() {
	// p11-kit trust anchor --store creates files in /etc/ca-certificates/trust-source/
	// with .p11-kit extension. Repeated installs get .1, .2, ... suffixes.
	patterns := []string{
		"/etc/ca-certificates/trust-source/Snirect_Root_CA*.p11-kit",
	}
	for _, pattern := range patterns {
		matches, _ := filepath.Glob(pattern)
		for _, f := range matches {
			logger.System().Info("removing old p11-kit trust anchor", "path", f)
			rmCmd, err := privExec("rm", "-f", f)
			if err != nil {
				logger.System().Warn("failed to remove p11-kit anchor", "path", f, "error", err)
				continue
			}
			rmCmd.Stdout = os.Stdout
			rmCmd.Stderr = os.Stderr
			if err := rmCmd.Run(); err != nil {
				logger.System().Warn("failed to remove p11-kit anchor", "path", f, "error", err)
			}
		}
	}
}
