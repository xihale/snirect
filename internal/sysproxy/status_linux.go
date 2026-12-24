//go:build linux

package sysproxy

import (
	"os/exec"
)

// systemProxyStatus reports whether a PAC or global system proxy is currently
// active on Linux. It inspects the desktop environment's proxy backend so the
// answer is symmetric with SetPAC/SetGlobalProxy/ClearPAC/ClearGlobalProxy.
func systemProxyStatus() ProxyStatus {
	var mode ProxyMode
	switch getDesktopEnvironment() {
	case "gnome":
		mode = gnomeProxyMode()
	case "kde":
		mode = kdeProxyMode()
	default:
		// Unknown DE: fall back to the GNOME check so we don't silently regress on
		// GNOME derivatives that getDesktopEnvironment() doesn't recognize as "gnome".
		mode = gnomeProxyMode()
	}
	return ProxyStatus{
		Enabled: mode != ProxyModeNone,
		Mode:    mode,
	}
}

// gnomeProxyMode inspects GNOME's org.gnome.system.proxy mode ("auto" -> pac,
// "manual" -> global).
func gnomeProxyMode() ProxyMode {
	if !HasTool("gsettings") {
		return ProxyModeNone
	}
	out, err := exec.Command("gsettings", "get", "org.gnome.system.proxy", "mode").Output()
	if err != nil {
		return ProxyModeNone
	}
	return ParseGnomeProxyMode(string(out))
}

// kdeProxyMode inspects KDE kioslaverc ProxyType (1 = manual global proxy,
// 2 = PAC script). Prefers Plasma 6's kreadconfig6 with fallback to Plasma 5's
// kreadconfig5.
func kdeProxyMode() ProxyMode {
	tool, ok := FindKReadConfig(exec.LookPath)
	if !ok {
		return ProxyModeNone
	}
	out, err := exec.Command(tool,
		"--file", "kioslaverc",
		"--group", "Proxy Settings",
		"--key", "ProxyType",
	).Output()
	if err != nil {
		return ProxyModeNone
	}
	return ParseKDEProxyMode(string(out))
}
