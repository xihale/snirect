package sysproxy

// ProxyMode represents the active OS system proxy mode.
type ProxyMode string

const (
	ProxyModeNone   ProxyMode = "none"
	ProxyModePAC    ProxyMode = "pac"
	ProxyModeGlobal ProxyMode = "global"
)

// ProxyStatus describes the active OS system proxy state and mode.
type ProxyStatus struct {
	Enabled bool
	Mode    ProxyMode
}

// SystemProxyStatus reports whether the OS system proxy is active and which
// mode ("pac", "global", or "none") is configured.
func SystemProxyStatus() ProxyStatus {
	return systemProxyStatus()
}

func IsSystemProxySet() bool {
	return SystemProxyStatus().Enabled
}
