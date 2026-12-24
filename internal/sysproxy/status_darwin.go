package sysproxy

import (
	"os/exec"
	"strings"
)

func systemProxyStatus() ProxyStatus {
	if !HasTool("networksetup") {
		return ProxyStatus{Mode: ProxyModeNone}
	}
	services, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return ProxyStatus{Mode: ProxyModeNone}
	}
	for _, line := range strings.Split(string(services), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "*") || strings.Contains(line, "An asterisk") {
			continue
		}
		var autoOut, webOut, secureOut string
		if out, err := exec.Command("networksetup", "-getautoproxyurl", line).Output(); err == nil {
			autoOut = string(out)
		}
		if mode := ParseMacOSProxyMode(autoOut, "", ""); mode != ProxyModeNone {
			return ProxyStatus{Enabled: true, Mode: mode}
		}
		if out, err := exec.Command("networksetup", "-getwebproxy", line).Output(); err == nil {
			webOut = string(out)
		}
		if out, err := exec.Command("networksetup", "-getsecurewebproxy", line).Output(); err == nil {
			secureOut = string(out)
		}
		if mode := ParseMacOSProxyMode("", webOut, secureOut); mode != ProxyModeNone {
			return ProxyStatus{Enabled: true, Mode: mode}
		}
	}
	return ProxyStatus{Mode: ProxyModeNone}
}
