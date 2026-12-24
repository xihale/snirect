// Package diag implements Snirect's shared diagnostic engine for CLI, Android, and iOS.
// It provides configured DNS upstream probing, 4-stage per-host connectivity testing
// (rules, DNS, SNI/TLS handshake, certificate verification), failure classification,
// and sanitized diagnostic report generation.
package diag

import (
	"net"
	"time"

	coredns "github.com/xihale/snirect/internal/dns"
)

// Failure categories for diagnostic stage classification.
const (
	CategoryNone              = ""
	CategoryDNSTimeout        = "dns_timeout"
	CategoryDNSError          = "dns_error"
	CategorySinkholeIP        = "sinkhole_ip"
	CategoryTCPTimeout        = "tcp_timeout"
	CategoryTCPRefused        = "tcp_refused"
	CategoryTCPReset          = "tcp_reset"
	CategoryTCPError          = "tcp_error"
	CategoryTLSTimeout        = "tls_timeout"
	CategoryTLSHandshakeAbort = "tls_handshake_abort"
	CategoryTLSError          = "tls_error"
	CategoryCertExpired       = "cert_expired"
	CategoryCertUntrusted     = "cert_untrusted"
	CategoryCertMismatch      = "cert_mismatch"
	CategoryCertMissing       = "cert_missing"
	CategoryCertError         = "cert_error"
	CategoryInvalidInput      = "invalid_input"
)

// Stage names for HostTestResult.
const (
	StageRules = "rules"
	StageDNS   = "dns"
	StageTLS   = "tls"
	StageCert  = "cert"
)

const (
	DefaultProbeHost   = "www.example.com"
	DefaultDNSTimeout  = 5 * time.Second
	DefaultDialTimeout = 5 * time.Second
	DefaultTLSTimeout  = 5 * time.Second
)

// Options configures timeouts, probe targets, and optional outbound socket dialer.
type Options struct {
	// Dialer is an optional custom net.Dialer used for DNS upstream connections
	// and TCP/TLS host probes (e.g. Android VpnService.protect bypass dialer).
	Dialer *net.Dialer

	// Resolver is an optional pre-constructed DNS resolver reused by TestHost.
	// When nil, TestHost constructs a short-lived resolver with Auto-ECS disabled
	// only when DNS resolution is actually required.
	Resolver *coredns.Resolver

	// ProbeHost is the domain queried when probing DNS upstreams.
	// Defaults to DefaultProbeHost ("www.example.com").
	ProbeHost string

	// Per-stage timeouts. Zero values fall back to defaults (5s).
	DNSTimeout  time.Duration
	DialTimeout time.Duration
	TLSTimeout  time.Duration
}

func (o Options) probeHost() string {
	if o.ProbeHost != "" {
		return o.ProbeHost
	}
	return DefaultProbeHost
}

func (o Options) dnsTimeout() time.Duration {
	if o.DNSTimeout > 0 {
		return o.DNSTimeout
	}
	return DefaultDNSTimeout
}

func (o Options) dialTimeout() time.Duration {
	if o.DialTimeout > 0 {
		return o.DialTimeout
	}
	return DefaultDialTimeout
}

func (o Options) tlsTimeout() time.Duration {
	if o.TLSTimeout > 0 {
		return o.TLSTimeout
	}
	return DefaultTLSTimeout
}

// DNSProbeResult represents the outcome of probing a single configured DNS upstream.
type DNSProbeResult struct {
	Upstream   string   `json:"upstream"`
	Scheme     string   `json:"scheme"`
	OK         bool     `json:"ok"`
	DurationMs int64    `json:"duration_ms"`
	Addresses  []string `json:"addresses,omitempty"`
	Category   string   `json:"category,omitempty"`
	Error      string   `json:"error,omitempty"`
	Hint       string   `json:"hint,omitempty"`
}

// DNSProbeSummary aggregates results across all configured DNS upstreams.
type DNSProbeSummary struct {
	ProbeHost string           `json:"probe_host"`
	OK        bool             `json:"ok"`
	Results   []DNSProbeResult `json:"results"`
}

// StageResult describes a single stage of a per-host diagnostic test.
type StageResult struct {
	Name       string `json:"name"`
	OK         bool   `json:"ok"`
	Skipped    bool   `json:"skipped,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	Category   string `json:"category,omitempty"`
	Detail     string `json:"detail,omitempty"`
	Error      string `json:"error,omitempty"`
	Hint       string `json:"hint,omitempty"`
}

// HostTestResult is the complete 4-stage connectivity test result for a host.
type HostTestResult struct {
	Host            string        `json:"host"`
	Port            string        `json:"port"`
	OK              bool          `json:"ok"`
	SNIAction       string        `json:"sni_action"`
	EffectiveSNI    string        `json:"effective_sni"`
	RuleHost        string        `json:"rule_host,omitempty"`
	Excluded        bool          `json:"excluded,omitempty"`
	ExcludePattern  string        `json:"exclude_pattern,omitempty"`
	RuleLayer       string        `json:"rule_layer,omitempty"`
	OutboundRoute   string        `json:"outbound_route,omitempty"`
	CertPolicy      string        `json:"cert_policy"`
	IgnoreExpiry    bool          `json:"ignore_expiry,omitempty"`
	ResolvedIP      string        `json:"resolved_ip,omitempty"`
	DNSSource       string        `json:"dns_source,omitempty"`
	TLSVersion      string        `json:"tls_version,omitempty"`
	ALPN            string        `json:"alpn,omitempty"`
	CertSubject     string        `json:"cert_subject,omitempty"`
	CertSANs        []string      `json:"cert_sans,omitempty"`
	TotalDurationMs int64         `json:"total_duration_ms"`
	Stages          []StageResult `json:"stages"`
}

// TrustStoreSummary is a platform-neutral summary of a single CA trust store.
type TrustStoreSummary struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Detail  string `json:"detail,omitempty"`
	FixHint string `json:"fix_hint,omitempty"`
}

// TrustSummary summarizes Root CA installation and trust status.
type TrustSummary struct {
	CertExists bool                `json:"cert_exists"`
	Status     string              `json:"status"`
	Stores     []TrustStoreSummary `json:"stores,omitempty"`
}

// RuleLayerSummary holds sanitized metadata about active routing rule layers
// without exposing local filesystem paths or custom rule contents.
type RuleLayerSummary struct {
	ActiveLayers         []string `json:"active_layers,omitempty"`
	CustomFileConfigured bool     `json:"custom_file_configured"`
	CacheFileStatus      string   `json:"cache_file_status,omitempty"`
	ExcludeCount         int      `json:"exclude_count,omitempty"`
}

// ConfigSummary holds redacted, non-sensitive configuration settings.
type ConfigSummary struct {
	ConfigStatus       string            `json:"config_status"`
	CheckHostname      string            `json:"check_hostname"`
	CheckHostnameAllow int               `json:"check_hostname_allow_count,omitempty"`
	IPv6               bool              `json:"ipv6"`
	ECS                string            `json:"ecs,omitempty"`
	Nameservers        []string          `json:"nameservers"`
	BootstrapDNS       []string          `json:"bootstrap_dns,omitempty"`
	ServerAddress      string            `json:"server_address,omitempty"`
	ServerPort         int               `json:"server_port,omitempty"`
	ProxyMode          string            `json:"proxy_mode,omitempty"`
	Upstream           string            `json:"upstream,omitempty"`
	RuleLayers         *RuleLayerSummary `json:"rule_layers,omitempty"`
	LogLevel           string            `json:"log_level,omitempty"`
	TimeoutDialSec     int               `json:"timeout_dial_sec,omitempty"`
	TimeoutDNSSec      int               `json:"timeout_dns_sec,omitempty"`
	MaxConns           int               `json:"max_connections,omitempty"`
	DNSCacheSize       int               `json:"dns_cache_size,omitempty"`
	PortOccupied       *bool             `json:"port_occupied,omitempty"`
	PortOwner          string            `json:"port_owner,omitempty"`
	SystemProxySet     *bool             `json:"system_proxy_set,omitempty"`
	ServiceStatus      string            `json:"service_status,omitempty"`
}

// DiagnosticReport is a sanitized, shareable troubleshooting snapshot.
type DiagnosticReport struct {
	GeneratedAt string          `json:"generated_at"`
	AppVersion  string          `json:"app_version"`
	Platform    string          `json:"platform"`
	Arch        string          `json:"arch"`
	GoVersion   string          `json:"go_version"`
	Config      ConfigSummary   `json:"config"`
	Trust       TrustSummary    `json:"trust"`
	DNSProbes   DNSProbeSummary `json:"dns_probes"`
	RecentLogs  []string        `json:"recent_logs,omitempty"`
}
