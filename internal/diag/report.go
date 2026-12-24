package diag

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/xihale/snirect/internal/config"
)

// ReportInput carries caller-provided environment metadata and optional log lines
// into GenerateReport.
type ReportInput struct {
	AppVersion     string
	Platform       string
	Arch           string
	Config         *config.Config
	ConfigErr      string
	Trust          TrustSummary
	PortOccupied   *bool
	PortOwner      string
	SystemProxySet *bool
	ServiceStatus  string
	RuleLayers     *RuleLayerSummary // Optional sanitized active rule layer metadata.
	RecentLogs     []string
	DNSProbes      *DNSProbeSummary // Optional pre-computed DNS probes; if nil, ProbeDNS runs.
}

var (
	rePEMPrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reSnirectToken  = regexp.MustCompile(`(?i)(x-snirect-token\s*[:=]\s*["']?)([^\s"',;}\]]+)(["']?)`)
	reURLCreds      = regexp.MustCompile(`(?i)\b((?:https?|socks5h?)://)([^/\s"'<>@]+)@`)
	reUnixHomePath  = regexp.MustCompile(`(/(?:home|Users)/)([^/\s"'\\:;,]+)`)
	reWinHomePath   = regexp.MustCompile(`(?i)([A-Z]:\\Users\\)([^\\\s"':;,]+)`)
	reLogURL        = regexp.MustCompile(`(?i)(?:https?|socks5h?)://[^\s"'<>]+`)
	reLogHostKV     = regexp.MustCompile(`(?i)\b(host|target|sni|original_sni|target_sni|domain)=([^\s"',;]+)`)
	reConnectHost   = regexp.MustCompile(`(?i)\b(CONNECT\s+)([^\s:]+:\d+)`)
)

// SanitizeText strips private keys, X-Snirect-Token secrets, embedded URL
// credentials, local home directory paths, and OS usernames from text.
func SanitizeText(s string) string {
	if s == "" {
		return ""
	}
	out := rePEMPrivateKey.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	out = reSnirectToken.ReplaceAllString(out, "${1}[REDACTED]${3}")
	out = reURLCreds.ReplaceAllString(out, "${1}***@")

	if home, err := os.UserHomeDir(); err == nil && len(home) > 1 {
		out = strings.ReplaceAll(out, home, "<HOME>")
	}
	out = reUnixHomePath.ReplaceAllString(out, "${1}<USER>")
	out = reWinHomePath.ReplaceAllString(out, "${1}<USER>")

	for _, envKey := range []string{"USER", "USERNAME"} {
		if u := strings.TrimSpace(os.Getenv(envKey)); len(u) >= 3 && u != "root" && u != "app" {
			out = strings.ReplaceAll(out, "/"+u+"/", "/<USER>/")
			out = strings.ReplaceAll(out, `\`+u+`\`, `\<USER>\`)
			out = strings.ReplaceAll(out, "user="+u, "user=<USER>")
		}
	}
	return out
}

// SanitizeLogLine sanitizes secrets/paths and additionally strips raw user
// browsing history (URLs, CONNECT targets, and host/SNI attributes) from log lines.
func SanitizeLogLine(line string) string {
	out := SanitizeText(strings.TrimRight(line, "\r\n"))
	out = reLogURL.ReplaceAllString(out, "[REDACTED_URL]")
	out = reLogHostKV.ReplaceAllString(out, "${1}=[REDACTED_HOST]")
	out = reConnectHost.ReplaceAllString(out, "${1}[REDACTED_HOST]")
	return out
}

// GenerateReport builds a sanitized DiagnosticReport suitable for sharing in bug reports.
func GenerateReport(ctx context.Context, input ReportInput, opts Options) DiagnosticReport {
	platform := input.Platform
	if platform == "" {
		platform = runtime.GOOS
	}
	arch := input.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	appVersion := input.AppVersion
	if appVersion == "" {
		appVersion = "unknown"
	}

	cfgSummary := buildConfigSummary(input)

	var dnsProbes DNSProbeSummary
	if input.DNSProbes != nil {
		dnsProbes = *input.DNSProbes
	} else if input.Config != nil {
		dnsProbes = ProbeDNS(ctx, input.Config, opts)
	} else {
		dnsProbes = DNSProbeSummary{
			ProbeHost: opts.probeHost(),
			Results:   []DNSProbeResult{},
		}
	}

	// Sanitize any error strings in DNS probes and trust details.
	for i := range dnsProbes.Results {
		dnsProbes.Results[i].Error = SanitizeText(dnsProbes.Results[i].Error)
	}

	trust := input.Trust
	trust.Status = SanitizeText(trust.Status)
	for i := range trust.Stores {
		trust.Stores[i].Detail = SanitizeText(trust.Stores[i].Detail)
		trust.Stores[i].FixHint = SanitizeText(trust.Stores[i].FixHint)
	}

	var sanitizedLogs []string
	if len(input.RecentLogs) > 0 {
		sanitizedLogs = make([]string, 0, len(input.RecentLogs))
		for _, line := range input.RecentLogs {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			sanitizedLogs = append(sanitizedLogs, SanitizeLogLine(trimmed))
		}
	}

	return DiagnosticReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		AppVersion:  SanitizeText(appVersion),
		Platform:    platform,
		Arch:        arch,
		GoVersion:   runtime.Version(),
		Config:      cfgSummary,
		Trust:       trust,
		DNSProbes:   dnsProbes,
		RecentLogs:  sanitizedLogs,
	}
}

func buildConfigSummary(input ReportInput) ConfigSummary {
	summary := ConfigSummary{
		ConfigStatus:   "loaded",
		PortOccupied:   input.PortOccupied,
		PortOwner:      SanitizeText(input.PortOwner),
		SystemProxySet: input.SystemProxySet,
		ServiceStatus:  SanitizeText(input.ServiceStatus),
		Nameservers:    []string{},
	}
	if input.ConfigErr != "" {
		summary.ConfigStatus = "error: " + SanitizeText(input.ConfigErr)
	}
	if input.Config == nil {
		if input.ConfigErr == "" {
			summary.ConfigStatus = "not loaded"
		}
		return summary
	}

	cfg := input.Config
	summary.CheckHostname = cfg.CheckHostname
	if summary.CheckHostname == "" {
		summary.CheckHostname = "loose"
	}
	summary.CheckHostnameAllow = len(cfg.CheckHostnameAllow)
	summary.IPv6 = cfg.IPv6
	switch cfg.ECS {
	case "", "auto":
		summary.ECS = cfg.ECS
	default:
		summary.ECS = "[REDACTED_CIDR]"
	}
	summary.Nameservers = append([]string(nil), cfg.DNS.Nameserver...)
	summary.BootstrapDNS = append([]string(nil), cfg.DNS.BootstrapDNS...)
	summary.ServerAddress = cfg.Server.Address
	summary.ServerPort = cfg.Server.Port
	summary.ProxyMode = string(cfg.Server.EffectiveProxyMode())
	if cfg.Server.Upstream.Enabled() {
		if redacted := cfg.Server.Upstream.RedactedURL(); redacted != "" {
			summary.Upstream = redacted
		} else {
			summary.Upstream = "[INVALID_UPSTREAM]"
		}
	}
	if input.RuleLayers != nil {
		rl := &RuleLayerSummary{
			CustomFileConfigured: input.RuleLayers.CustomFileConfigured,
			CacheFileStatus:      SanitizeText(input.RuleLayers.CacheFileStatus),
			ExcludeCount:         input.RuleLayers.ExcludeCount,
		}
		if len(input.RuleLayers.ActiveLayers) > 0 {
			rl.ActiveLayers = make([]string, 0, len(input.RuleLayers.ActiveLayers))
			for _, l := range input.RuleLayers.ActiveLayers {
				rl.ActiveLayers = append(rl.ActiveLayers, SanitizeText(l))
			}
		}
		summary.RuleLayers = rl
	} else {
		layers := []string{"built-in"}
		if len(cfg.Rules.Exclude) > 0 {
			layers = append(layers, "excluded")
		}
		summary.RuleLayers = &RuleLayerSummary{
			ActiveLayers:         layers,
			CustomFileConfigured: strings.TrimSpace(cfg.Rules.CustomFile) != "",
			ExcludeCount:         len(cfg.Rules.Exclude),
		}
	}
	summary.LogLevel = cfg.Log.Level
	summary.TimeoutDialSec = cfg.Timeout.Dial
	summary.TimeoutDNSSec = cfg.Timeout.DNS
	summary.MaxConns = cfg.Limit.MaxConns
	summary.DNSCacheSize = cfg.Limit.DNSCacheSize
	return summary
}

// FormatReportJSON serializes a DiagnosticReport to pretty-printed JSON.
func FormatReportJSON(report DiagnosticReport) (string, error) {
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

// FormatReportText formats a DiagnosticReport as a human-readable support report.
func FormatReportText(report DiagnosticReport) string {
	var b strings.Builder
	b.WriteString("=== Snirect Diagnostic Report ===\n")
	fmt.Fprintf(&b, "Generated:  %s\n", report.GeneratedAt)
	fmt.Fprintf(&b, "Version:    %s\n", report.AppVersion)
	fmt.Fprintf(&b, "Platform:   %s/%s (%s)\n", report.Platform, report.Arch, report.GoVersion)

	b.WriteString("\n[Configuration]\n")
	fmt.Fprintf(&b, "Status:         %s\n", report.Config.ConfigStatus)
	fmt.Fprintf(&b, "CheckHostname:  %s\n", report.Config.CheckHostname)
	fmt.Fprintf(&b, "IPv6:           %v\n", report.Config.IPv6)
	if report.Config.ECS != "" {
		fmt.Fprintf(&b, "ECS:            %s\n", report.Config.ECS)
	}
	if report.Config.ServerPort > 0 || report.Config.ServerAddress != "" {
		fmt.Fprintf(&b, "Proxy Listen:   %s:%d\n", report.Config.ServerAddress, report.Config.ServerPort)
	}
	if report.Config.ProxyMode != "" {
		fmt.Fprintf(&b, "Proxy Mode:     %s\n", report.Config.ProxyMode)
	}
	if report.Config.Upstream != "" {
		fmt.Fprintf(&b, "Upstream Proxy: %s\n", report.Config.Upstream)
	}
	if report.Config.RuleLayers != nil {
		layers := strings.Join(report.Config.RuleLayers.ActiveLayers, ", ")
		if layers == "" {
			layers = "built-in"
		}
		fmt.Fprintf(&b, "Rule Layers:    %s\n", layers)
		fmt.Fprintf(&b, "Custom Rules:   %v\n", report.Config.RuleLayers.CustomFileConfigured)
		if report.Config.RuleLayers.CacheFileStatus != "" {
			fmt.Fprintf(&b, "Rules Cache:    %s\n", report.Config.RuleLayers.CacheFileStatus)
		}
		fmt.Fprintf(&b, "Rule Excludes:  %d\n", report.Config.RuleLayers.ExcludeCount)
	}
	if report.Config.PortOccupied != nil {
		if *report.Config.PortOccupied {
			owner := report.Config.PortOwner
			if owner == "" {
				owner = "unknown"
			}
			fmt.Fprintf(&b, "Daemon Port:    listening (owner: %s)\n", owner)
		} else {
			b.WriteString("Daemon Port:    not listening\n")
		}
	}
	if report.Config.SystemProxySet != nil {
		fmt.Fprintf(&b, "System Proxy:   %v\n", *report.Config.SystemProxySet)
	}
	if report.Config.ServiceStatus != "" {
		fmt.Fprintf(&b, "Service:        %s\n", report.Config.ServiceStatus)
	}
	if len(report.Config.Nameservers) > 0 {
		fmt.Fprintf(&b, "Nameservers:    %s\n", strings.Join(report.Config.Nameservers, ", "))
	} else {
		b.WriteString("Nameservers:    <none>\n")
	}
	if len(report.Config.BootstrapDNS) > 0 {
		fmt.Fprintf(&b, "Bootstrap DNS:  %s\n", strings.Join(report.Config.BootstrapDNS, ", "))
	}

	b.WriteString("\n[CA Trust]\n")
	fmt.Fprintf(&b, "Cert Exists:    %v\n", report.Trust.CertExists)
	if report.Trust.Status != "" {
		fmt.Fprintf(&b, "Status:         %s\n", report.Trust.Status)
	}
	for _, store := range report.Trust.Stores {
		line := fmt.Sprintf("  - %s: %s", store.Name, store.State)
		if store.Detail != "" {
			line += fmt.Sprintf(" (%s)", store.Detail)
		}
		b.WriteString(line + "\n")
	}

	b.WriteString("\n[DNS Upstreams]\n")
	if len(report.DNSProbes.Results) == 0 {
		b.WriteString("  (no configured DNS upstreams)\n")
	} else {
		for _, r := range report.DNSProbes.Results {
			if r.OK {
				fmt.Fprintf(&b, "  [OK]   %-42s %dms (%s)\n", r.Upstream, r.DurationMs, strings.Join(r.Addresses, ", "))
			} else {
				fmt.Fprintf(&b, "  [FAIL] %-42s %dms [%s] %s\n", r.Upstream, r.DurationMs, r.Category, r.Error)
			}
		}
	}

	if len(report.RecentLogs) > 0 {
		b.WriteString("\n[Recent Logs (Redacted)]\n")
		for _, line := range report.RecentLogs {
			b.WriteString("  " + line + "\n")
		}
	}

	return b.String()
}
