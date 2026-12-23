package sysproxy

import (
	"os/exec"
	"strings"
)

func isSystemProxySet() bool {
	out, err := exec.Command("reg", "query",
		WindowsInternetSettingsRegPath,
		"/v", "AutoConfigURL",
	).Output()
	if err == nil && strings.Contains(string(out), "http://") {
		return true
	}

	enableOut, err := exec.Command("reg", "query",
		WindowsInternetSettingsRegPath,
		"/v", "ProxyEnable",
	).Output()
	if err != nil {
		return false
	}
	serverOut, err := exec.Command("reg", "query",
		WindowsInternetSettingsRegPath,
		"/v", "ProxyServer",
	).Output()
	if err != nil {
		return false
	}
	return IsWindowsGlobalProxyEnabled(string(enableOut), string(serverOut))
}
