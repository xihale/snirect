// Package config defines configuration structures and provides loading, validation, and default
// management for Snirect. It supports TOML configuration and compile-time default values.
package config

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/xihale/snirect/internal/rules"
)

// Config represents the main configuration for Snirect.
type Config struct {
	// CheckHostname controls certificate hostname verification:
	// "off" (skip), "loose" (default; subdomains may match), or "strict"
	// (standard library matching only).
	CheckHostname string `toml:"check_hostname"`

	// CheckHostnameAllow, when non-empty, restricts verification to hosts
	// matching these patterns (certificates for transit proxies etc.).
	// Non-empty overrides the CheckHostname mode entirely.
	CheckHostnameAllow []string `toml:"check_hostname_allow"`

	SetProxy bool `toml:"set_proxy"`

	// CAInstall controls the root CA installation policy ("auto", "always", "never").
	CAInstall string `toml:"ca_install"`

	// IPv6 enables or disables IPv6 support.
	IPv6 bool `toml:"ipv6"`

	// ECS (EDNS Client Subnet) configuration ("auto", CIDR, or empty).
	ECS string `toml:"ecs"`

	// DNS contains upstream resolver settings.
	DNS DNSConfig `toml:"DNS"`

	// Timeout contains various timeout settings.
	Timeout TimeoutConfig `toml:"timeout"`

	// Limit contains resource usage limit settings.
	Limit LimitConfig `toml:"limit"`

	// Log contains logging configuration.
	Log LogConfig `toml:"log"`

	// Server contains local proxy server settings.
	Server ServerConfig `toml:"server"`

	// Preference contains DNS IP preference settings.
	Preference PreferenceConfig `toml:"preference"`

	// Rules contains custom rule overlay, exclusion, and upstream sync settings.
	Rules RulesConfig `toml:"rules"`
}

// IPPreferenceMode defines how IP selection works when both IPv6 and IPv4 are available.
type IPPreferenceMode string

const (
	IPPreferenceStandard IPPreferenceMode = "standard" // Prefer v6 if enabled, then first
	IPPreferenceIPv6     IPPreferenceMode = "ipv6"     // Always prefer IPv6 if available
	IPPreferenceIPv4     IPPreferenceMode = "ipv4"     // Always prefer IPv4
)

// PreferenceConfig contains DNS IP preference settings.
type PreferenceConfig struct {
	Mode IPPreferenceMode `toml:"mode"` // Selection mode
}

// TimeoutConfig contains timeout settings in seconds.
type TimeoutConfig struct {
	Dial int `toml:"dial"` // Dial timeout for remote connections
	DNS  int `toml:"dns"`  // DNS query timeout
}

// LimitConfig contains resource limit settings.
type LimitConfig struct {
	MaxConns     int `toml:"max_connections"` // Maximum concurrent connections (0 = unlimited)
	DNSCacheSize int `toml:"dns_cache_size"`  // Maximum DNS cache entries
}

// DNSConfig contains DNS resolver settings.
type DNSConfig struct {
	Nameserver   []string `toml:"nameserver"`    // Upstream DNS servers (UDP/TCP/TLS/DoH)
	BootstrapDNS []string `toml:"bootstrap_dns"` // DNS servers for bootstrapping encryption
}

// LogConfig contains logging settings.
type LogConfig struct {
	Level string `toml:"loglevel"` // Log level (DEBUG, INFO, WARN, ERROR)
	File  string `toml:"logfile"`  // Path to log file
}

// ProxyMode defines how Snirect configures the OS system proxy.
type ProxyMode string

const (
	ProxyModePAC    ProxyMode = "pac"
	ProxyModeGlobal ProxyMode = "global"
	ProxyModeNone   ProxyMode = "none"
)

// UpstreamConfig configures an optional upstream HTTP CONNECT or SOCKS5 proxy
// for outbound connections.
type UpstreamConfig struct {
	URL      string `toml:"url"`      // Upstream proxy URL (e.g., "http://127.0.0.1:8080" or "socks5://127.0.0.1:1080")
	Scheme   string `toml:"scheme"`   // Optional scheme ("http" or "socks5") if omitted from URL
	Username string `toml:"username"` // Optional authentication username
	Password string `toml:"password"` // Optional authentication password
}

// Enabled reports whether an upstream proxy URL is configured.
func (u UpstreamConfig) Enabled() bool {
	return strings.TrimSpace(u.URL) != ""
}

// Parsed validates and normalizes the upstream proxy configuration into its
// scheme ("http" or "socks5"), host:port address, and optional credentials.
// Explicit Username/Password fields take precedence over credentials embedded
// in the URL.
func (u UpstreamConfig) Parsed() (scheme, hostPort, username, password string, err error) {
	rawURL := strings.TrimSpace(u.URL)
	if rawURL == "" {
		return "", "", "", "", nil
	}

	explicitScheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if explicitScheme != "" && explicitScheme != "http" && explicitScheme != "socks5" {
		return "", "", "", "", fmt.Errorf("server.upstream.scheme: %q is not one of \"http\", \"socks5\"", u.Scheme)
	}

	parseInput := rawURL
	if !strings.Contains(parseInput, "://") {
		if explicitScheme != "" {
			parseInput = explicitScheme + "://" + parseInput
		} else {
			parseInput = "http://" + parseInput
		}
	}

	parsed, err := url.Parse(parseInput)
	if err != nil {
		return "", "", "", "", fmt.Errorf("server.upstream.url: invalid URL")
	}

	scheme = strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "socks5" {
		return "", "", "", "", fmt.Errorf("server.upstream.url: unsupported scheme %q (must be \"http\" or \"socks5\")", parsed.Scheme)
	}
	if explicitScheme != "" && explicitScheme != scheme {
		return "", "", "", "", fmt.Errorf("server.upstream.scheme: %q conflicts with URL scheme %q", explicitScheme, scheme)
	}

	host := parsed.Hostname()
	if host == "" {
		return "", "", "", "", fmt.Errorf("server.upstream.url: missing host")
	}
	port := parsed.Port()
	if port == "" {
		if scheme == "socks5" {
			port = "1080"
		} else {
			port = "80"
		}
	}
	hostPort = net.JoinHostPort(host, port)

	if parsed.User != nil {
		username = parsed.User.Username()
		password, _ = parsed.User.Password()
	}
	if u.Username != "" {
		username = u.Username
	}
	if u.Password != "" {
		password = u.Password
	}

	return scheme, hostPort, username, password, nil
}

// RedactedURL returns a log-safe representation of the upstream proxy URL with
// any credentials stripped.
func (u UpstreamConfig) RedactedURL() string {
	scheme, hostPort, username, password, err := u.Parsed()
	if err != nil || hostPort == "" {
		return ""
	}
	if username != "" || password != "" {
		return fmt.Sprintf("%s://***@%s", scheme, hostPort)
	}
	return fmt.Sprintf("%s://%s", scheme, hostPort)
}

// ServerConfig contains proxy server settings.
type ServerConfig struct {
	Address    string         `toml:"address"`     // Bind address (e.g., "127.0.0.1")
	Port       int            `toml:"port"`        // Listen port
	PACHost    string         `toml:"pac_host"`    // Hostname for PAC file generation
	BufferSize int            `toml:"buffer_size"` // Tunnel copy buffer size in bytes (default 65536, min 4096, max 1048576)
	ProxyMode  ProxyMode      `toml:"proxy_mode"`  // System proxy mode: "pac" (default), "global", or "none"
	Upstream   UpstreamConfig `toml:"upstream"`    // Optional upstream proxy configuration
}

// EffectiveProxyMode returns the configured proxy mode, defaulting to ProxyModePAC
// when unset.
func (s ServerConfig) EffectiveProxyMode() ProxyMode {
	if s.ProxyMode == "" {
		return ProxyModePAC
	}
	return s.ProxyMode
}

// RulesConfig contains custom rule overlay, domain exclusion, and upstream sync settings.
type RulesConfig struct {
	// CustomFile is the path to a local custom rules overlay file (TOML or JSON).
	// Relative paths resolve against the Snirect application config directory.
	CustomFile string `toml:"custom_file"`

	// CacheFile is an optional override for the cached upstream Cealing-Host JSON path.
	// When empty, defaults to <appDir>/rules_upstream.json.
	CacheFile string `toml:"cache_file"`

	// UpstreamURLs lists Cealing-Host JSON URLs tried in order (primary + mirror fallback).
	UpstreamURLs []string `toml:"upstream_urls"`

	// Exclude lists host patterns (exact, *.domain, *domain) that bypass all routing rules.
	Exclude []string `toml:"exclude"`

	// AutoUpdate enables an opt-in upstream rule sync check during proxy startup.
	// Defaults to false so background/unsolicited network fetches never happen without consent.
	AutoUpdate bool `toml:"auto_update"`
}

// Clone returns a deep copy of c with all slice fields cloned so mutations
// (including TOML unmarshaling into a copy) never alias the source slices.
func (c Config) Clone() Config {
	c.CheckHostnameAllow = slices.Clone(c.CheckHostnameAllow)
	c.DNS.Nameserver = slices.Clone(c.DNS.Nameserver)
	c.DNS.BootstrapDNS = slices.Clone(c.DNS.BootstrapDNS)
	c.Rules.UpstreamURLs = slices.Clone(c.Rules.UpstreamURLs)
	c.Rules.Exclude = slices.Clone(c.Rules.Exclude)
	return c
}

// CheckHostnamePolicy returns the certificate verification policy derived
// from CheckHostname/CheckHostnameAllow.
func (c *Config) CheckHostnamePolicy() rules.CertPolicy {
	if len(c.CheckHostnameAllow) > 0 {
		return rules.CertPolicy{Enabled: true, Allowed: c.CheckHostnameAllow}
	}
	switch c.CheckHostname {
	case "off":
		return rules.CertPolicy{Enabled: false}
	case "strict":
		return rules.CertPolicy{Enabled: true, Strict: true}
	default: // "loose", or the zero value of programmatically built configs
		return rules.CertPolicy{Enabled: true}
	}
}
