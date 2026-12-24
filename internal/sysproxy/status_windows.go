package sysproxy

import "os/exec"

func systemProxyStatus() ProxyStatus {
	var autoOut string
	if out, err := exec.Command("reg", "query",
		WindowsInternetSettingsRegPath,
		"/v", "AutoConfigURL",
	).Output(); err == nil {
		autoOut = string(out)
	}
	if mode := ParseWindowsProxyMode(autoOut, "", ""); mode != ProxyModeNone {
		return ProxyStatus{Enabled: true, Mode: mode}
	}

	enableOut, err := exec.Command("reg", "query",
		WindowsInternetSettingsRegPath,
		"/v", "ProxyEnable",
	).Output()
	if err != nil {
		return ProxyStatus{Mode: ProxyModeNone}
	}
	serverOut, err := exec.Command("reg", "query",
		WindowsInternetSettingsRegPath,
		"/v", "ProxyServer",
	).Output()
	if err != nil {
		return ProxyStatus{Mode: ProxyModeNone}
	}
	mode := ParseWindowsProxyMode("", string(enableOut), string(serverOut))
	return ProxyStatus{
		Enabled: mode != ProxyModeNone,
		Mode:    mode,
	}
}
