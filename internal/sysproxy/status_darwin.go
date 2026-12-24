package sysproxy

import (
	"os/exec"
)

func isSystemProxySet() bool {
	if !HasTool("networksetup") {
		return false
	}
	interfaces, err := getNetworkInterfaces()
	if err != nil {
		return false
	}
	for _, iface := range interfaces {
		out, err := exec.Command("networksetup", "-getautoproxyurl", iface).Output()
		if err == nil && IsMacOSAutoProxyEnabled(string(out)) {
			return true
		}
		out, err = exec.Command("networksetup", "-getwebproxy", iface).Output()
		if err == nil && IsMacOSGlobalProxyEnabled(string(out)) {
			return true
		}
		out, err = exec.Command("networksetup", "-getsecurewebproxy", iface).Output()
		if err == nil && IsMacOSGlobalProxyEnabled(string(out)) {
			return true
		}
	}
	return false
}
