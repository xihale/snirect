package sysproxy

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	// WindowsInternetSettingsSubkey is the HKCU registry subkey storing Windows
	// WinINet proxy settings (including AutoConfigURL).
	WindowsInternetSettingsSubkey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	// WindowsInternetSettingsRegPath is the full reg.exe key path matching
	// WindowsInternetSettingsSubkey under HKCU.
	WindowsInternetSettingsRegPath = `HKCU\` + WindowsInternetSettingsSubkey
)

// IsSnirectPACURL reports whether rawURL points to a local Snirect PAC endpoint
// of the form http://127.0.0.1:<port>/pac/...
func IsSnirectPACURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") || u.User != nil {
		return false
	}
	if u.Hostname() != "127.0.0.1" || u.Port() == "" {
		return false
	}
	return strings.HasPrefix(u.Path, "/pac/")
}

// IsMacOSAutoProxyEnabled parses the output of `networksetup -getautoproxyurl`
// and returns true only when the PAC URL points to http://127.0.0.1 and
// Enabled is Yes.
func IsMacOSAutoProxyEnabled(output string) bool {
	var hasURL, enabled bool
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "URL:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "URL:"))
			if strings.Contains(val, "http://127.0.0.1") {
				hasURL = true
			}
		} else if strings.HasPrefix(line, "Enabled:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "Enabled:"))
			if strings.EqualFold(val, "Yes") {
				enabled = true
			}
		}
	}
	return hasURL && enabled
}

// parseMacOSNetworkServices parses the output of `networksetup -listallnetworkservices`,
// filtering blank lines, disabled services prefixed with '*', and the header note.
func parseMacOSNetworkServices(output string) []string {
	var interfaces []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "*") || strings.Contains(line, "An asterisk") {
			continue
		}
		interfaces = append(interfaces, line)
	}
	return interfaces
}

func formatMacOSInterfaceError(iface string, err error, outStr string) error {
	if outStr != "" {
		return fmt.Errorf("%s: %w (%s)", iface, err, outStr)
	}
	return fmt.Errorf("%s: %w", iface, err)
}

func aggregateMacOSInterfaceErrors(prefix string, attempted, succeeded int, errs []error) error {
	if attempted > 0 && succeeded == 0 && len(errs) > 0 {
		return fmt.Errorf("%s: %w", prefix, errors.Join(errs...))
	}
	return nil
}

// FindKWriteConfig selects the KDE config writer binary, preferring KDE Plasma
// 6's kwriteconfig6 and falling back to Plasma 5's kwriteconfig5.
func FindKWriteConfig(lookPath func(string) (string, error)) (string, bool) {
	for _, bin := range []string{"kwriteconfig6", "kwriteconfig5"} {
		if _, err := lookPath(bin); err == nil {
			return bin, true
		}
	}
	return "", false
}

// FindKReadConfig selects the KDE config reader binary, preferring KDE Plasma
// 6's kreadconfig6 and falling back to Plasma 5's kreadconfig5.
func FindKReadConfig(lookPath func(string) (string, error)) (string, bool) {
	for _, bin := range []string{"kreadconfig6", "kreadconfig5"} {
		if _, err := lookPath(bin); err == nil {
			return bin, true
		}
	}
	return "", false
}
