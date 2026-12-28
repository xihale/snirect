package sysproxy

import (
	"context"
)

func systemProxyStatus() ProxyStatus {
	if !HasTool("networksetup") {
		return ProxyStatus{Mode: ProxyModeNone}
	}
	ctx := context.Background()
	servicesOut, err := execMacOSOutput(ctx, "networksetup", "-listallnetworkservices")
	if err != nil {
		return ProxyStatus{Mode: ProxyModeNone}
	}
	services := parseMacOSNetworkServices(string(servicesOut))
	return probeMacOSProxyStatus(ctx, services, defaultMacOSMaxConcurrency, execMacOSOutput)
}
