package sysproxy

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// WindowsDefaultProxyOverride is the standard loopback and LAN bypass list
// applied when Snirect enables the Windows manual global proxy.
const WindowsDefaultProxyOverride = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"

// IsLoopbackHost reports whether host refers to a local loopback address
// (127.0.0.1, ::1, localhost, etc.). Surrounding quotes (such as gsettings
// single-quoted string output) are stripped before checking.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	h = strings.Trim(h, `"'`)
	h = strings.TrimSpace(h)
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// IsSnirectGlobalProxyAddr reports whether raw represents a local loopback
// proxy endpoint that Snirect could have configured (e.g. "127.0.0.1:7654",
// "http://127.0.0.1:7654", or "http=127.0.0.1:7654;https=127.0.0.1:7654").
func IsSnirectGlobalProxyAddr(raw string) bool {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`)
	if s == "" {
		return false
	}

	// Windows ProxyServer may be semicolon-separated per-protocol entries.
	parts := strings.Split(s, ";")
	matchedAny := false
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if idx := strings.IndexByte(part, '='); idx >= 0 {
			part = strings.TrimSpace(part[idx+1:])
		}
		if !isLoopbackHostPort(part) {
			return false
		}
		matchedAny = true
	}
	return matchedAny
}

func isLoopbackHostPort(s string) bool {
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return false
		}
		return IsLoopbackHost(u.Hostname()) && u.Port() != ""
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	return IsLoopbackHost(host) && port != ""
}

// ParseGnomeProxyMode parses `gsettings get org.gnome.system.proxy mode` output
// into a typed ProxyMode ("pac" for auto, "global" for manual, "none" otherwise).
func ParseGnomeProxyMode(modeOutput string) ProxyMode {
	mode := strings.TrimSpace(modeOutput)
	mode = strings.Trim(mode, `"'`)
	switch mode {
	case "auto":
		return ProxyModePAC
	case "manual":
		return ProxyModeGlobal
	default:
		return ProxyModeNone
	}
}

// IsGnomeProxyActive reports whether `gsettings get org.gnome.system.proxy mode`
// output indicates either PAC ("auto") or manual global ("manual") proxy mode.
func IsGnomeProxyActive(modeOutput string) bool {
	return ParseGnomeProxyMode(modeOutput) != ProxyModeNone
}

// IsGnomeManualMode reports whether `gsettings get org.gnome.system.proxy mode`
// output indicates manual proxy mode.
func IsGnomeManualMode(modeOutput string) bool {
	return ParseGnomeProxyMode(modeOutput) == ProxyModeGlobal
}

// ParseKDEProxyMode parses KDE kioslaverc ProxyType output into a typed
// ProxyMode ("global" for "1", "pac" for "2", "none" otherwise).
func ParseKDEProxyMode(proxyTypeOutput string) ProxyMode {
	switch strings.TrimSpace(proxyTypeOutput) {
	case "2":
		return ProxyModePAC
	case "1":
		return ProxyModeGlobal
	default:
		return ProxyModeNone
	}
}

// IsKDEProxyActive reports whether KDE kioslaverc ProxyType output indicates
// either manual global proxy ("1") or PAC ("2").
func IsKDEProxyActive(proxyTypeOutput string) bool {
	return ParseKDEProxyMode(proxyTypeOutput) != ProxyModeNone
}

// ParseMacOSProxyMode combines the outputs of `networksetup -getautoproxyurl`,
// `-getwebproxy`, and `-getsecurewebproxy` into a typed ProxyMode.
func ParseMacOSProxyMode(autoProxyOut, webProxyOut, secureWebProxyOut string) ProxyMode {
	if IsMacOSAutoProxyEnabled(autoProxyOut) {
		return ProxyModePAC
	}
	if IsMacOSGlobalProxyEnabled(webProxyOut) || IsMacOSGlobalProxyEnabled(secureWebProxyOut) {
		return ProxyModeGlobal
	}
	return ProxyModeNone
}

// ParseWindowsProxyMode combines the outputs of `reg query` for AutoConfigURL,
// ProxyEnable, and ProxyServer into a typed ProxyMode.
func ParseWindowsProxyMode(autoConfigOut, enableOut, serverOut string) ProxyMode {
	if strings.Contains(autoConfigOut, "http://") {
		return ProxyModePAC
	}
	if IsWindowsGlobalProxyEnabled(enableOut, serverOut) {
		return ProxyModeGlobal
	}
	return ProxyModeNone
}

// IsMacOSGlobalProxyEnabled parses the output of `networksetup -getwebproxy` or
// `networksetup -getsecurewebproxy` and returns true when Enabled is Yes and
// Server points to a local loopback host with a non-zero port.
func IsMacOSGlobalProxyEnabled(output string) bool {
	var enabled, loopbackServer, hasPort bool
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Enabled:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "Enabled:"))
			if strings.EqualFold(val, "Yes") {
				enabled = true
			}
		case strings.HasPrefix(line, "Server:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "Server:"))
			if IsLoopbackHost(val) {
				loopbackServer = true
			}
		case strings.HasPrefix(line, "Port:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "Port:"))
			if val != "" && val != "0" {
				hasPort = true
			}
		}
	}
	return enabled && loopbackServer && hasPort
}

// IsWindowsGlobalProxyEnabled parses the outputs of `reg query ... /v ProxyEnable`
// and `reg query ... /v ProxyServer` and returns true when ProxyEnable is 0x1
// and ProxyServer is non-empty.
func IsWindowsGlobalProxyEnabled(enableOut, serverOut string) bool {
	enabled := false
	for _, line := range strings.Split(enableOut, "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if strings.EqualFold(f, "ProxyEnable") && i+2 < len(fields) {
				val := strings.ToLower(fields[i+2])
				if val == "0x1" || val == "1" {
					enabled = true
				}
			}
		}
	}
	if !enabled {
		return false
	}
	for _, line := range strings.Split(serverOut, "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if strings.EqualFold(f, "ProxyServer") && i+2 < len(fields) {
				if strings.TrimSpace(fields[i+2]) != "" {
					return true
				}
			}
		}
	}
	return false
}

// gnomeGlobalSetCommands returns the gsettings commands needed to configure
// GNOME manual HTTP and HTTPS proxy settings.
func gnomeGlobalSetCommands(host string, port int) [][]string {
	portStr := strconv.Itoa(port)
	return [][]string{
		{"gsettings", "set", "org.gnome.system.proxy", "mode", "manual"},
		{"gsettings", "set", "org.gnome.system.proxy.http", "host", host},
		{"gsettings", "set", "org.gnome.system.proxy.http", "port", portStr},
		{"gsettings", "set", "org.gnome.system.proxy.https", "host", host},
		{"gsettings", "set", "org.gnome.system.proxy.https", "port", portStr},
	}
}

// gnomeGlobalClearCommands returns the gsettings commands needed to disable
// GNOME manual HTTP and HTTPS proxy settings.
func gnomeGlobalClearCommands() [][]string {
	return [][]string{
		{"gsettings", "set", "org.gnome.system.proxy", "mode", "none"},
		{"gsettings", "set", "org.gnome.system.proxy.http", "host", ""},
		{"gsettings", "set", "org.gnome.system.proxy.http", "port", "0"},
		{"gsettings", "set", "org.gnome.system.proxy.https", "host", ""},
		{"gsettings", "set", "org.gnome.system.proxy.https", "port", "0"},
	}
}

// kdeGlobalSetCommands returns the kwriteconfig commands needed to configure
// KDE manual HTTP and HTTPS proxy settings (ProxyType=1).
func kdeGlobalSetCommands(tool, host string, port int) [][]string {
	proxyURL := fmt.Sprintf("http://%s", net.JoinHostPort(host, strconv.Itoa(port)))
	return [][]string{
		{tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"},
		{tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", proxyURL},
		{tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", proxyURL},
	}
}

// kdeGlobalClearCommands returns the kwriteconfig commands needed to disable
// KDE manual HTTP and HTTPS proxy settings (ProxyType=0).
func kdeGlobalClearCommands(tool string) [][]string {
	return [][]string{
		{tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"},
		{tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", ""},
		{tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", ""},
	}
}

// macOSGlobalSetCommands returns the networksetup commands needed to configure
// HTTP and HTTPS manual proxy settings on a macOS network service.
func macOSGlobalSetCommands(iface, host string, port int) [][]string {
	portStr := strconv.Itoa(port)
	return [][]string{
		{"networksetup", "-setwebproxy", iface, host, portStr},
		{"networksetup", "-setsecurewebproxy", iface, host, portStr},
		{"networksetup", "-setwebproxystate", iface, "on"},
		{"networksetup", "-setsecurewebproxystate", iface, "on"},
	}
}

// macOSGlobalClearCommands returns the networksetup commands needed to disable
// whichever manual proxy states (HTTP and/or HTTPS) Snirect enabled on iface.
func macOSGlobalClearCommands(iface string, clearHTTP, clearHTTPS bool) [][]string {
	var cmds [][]string
	if clearHTTP {
		cmds = append(cmds, []string{"networksetup", "-setwebproxystate", iface, "off"})
	}
	if clearHTTPS {
		cmds = append(cmds, []string{"networksetup", "-setsecurewebproxystate", iface, "off"})
	}
	return cmds
}
