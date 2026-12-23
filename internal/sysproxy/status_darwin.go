package sysproxy

import (
	"os/exec"
	"strings"
)

func isSystemProxySet() bool {
	if !HasTool("networksetup") {
		return false
	}
	services, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(services), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "*") || strings.Contains(line, "An asterisk") {
			continue
		}
		out, err := exec.Command("networksetup", "-getautoproxyurl", line).Output()
		if err == nil && IsMacOSAutoProxyEnabled(string(out)) {
			return true
		}
		out, err = exec.Command("networksetup", "-getwebproxy", line).Output()
		if err == nil && IsMacOSGlobalProxyEnabled(string(out)) {
			return true
		}
		out, err = exec.Command("networksetup", "-getsecurewebproxy", line).Output()
		if err == nil && IsMacOSGlobalProxyEnabled(string(out)) {
			return true
		}
	}
	return false
}
