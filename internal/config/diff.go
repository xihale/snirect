package config

import (
	"slices"
	"strings"
)

// DiffNonRuleFields compares active and reloaded configurations across all
// non-[rules] sections and returns the TOML field paths that differ.
//
// Only field names (never values) are returned so secrets such as upstream
// proxy credentials cannot be leaked into logs. Changes under [rules] are
// intentionally ignored because [rules] is hot-reloaded at runtime.
func DiffNonRuleFields(active, reloaded *Config) []string {
	if active == nil || reloaded == nil {
		return nil
	}

	var changed []string

	if active.CheckHostname != reloaded.CheckHostname {
		changed = append(changed, "check_hostname")
	}
	if !slices.Equal(active.CheckHostnameAllow, reloaded.CheckHostnameAllow) {
		changed = append(changed, "check_hostname_allow")
	}
	if active.SetProxy != reloaded.SetProxy {
		changed = append(changed, "set_proxy")
	}
	if active.CAInstall != reloaded.CAInstall {
		changed = append(changed, "ca_install")
	}
	if active.IPv6 != reloaded.IPv6 {
		changed = append(changed, "ipv6")
	}
	if active.ECS != reloaded.ECS {
		changed = append(changed, "ecs")
	}

	if !slices.Equal(active.DNS.Nameserver, reloaded.DNS.Nameserver) {
		changed = append(changed, "DNS.nameserver")
	}
	if !slices.Equal(active.DNS.BootstrapDNS, reloaded.DNS.BootstrapDNS) {
		changed = append(changed, "DNS.bootstrap_dns")
	}

	if active.Timeout.Dial != reloaded.Timeout.Dial {
		changed = append(changed, "timeout.dial")
	}
	if active.Timeout.DNS != reloaded.Timeout.DNS {
		changed = append(changed, "timeout.dns")
	}

	if active.Limit.MaxConns != reloaded.Limit.MaxConns {
		changed = append(changed, "limit.max_connections")
	}
	if active.Limit.DNSCacheSize != reloaded.Limit.DNSCacheSize {
		changed = append(changed, "limit.dns_cache_size")
	}

	if !strings.EqualFold(strings.TrimSpace(active.Log.Level), strings.TrimSpace(reloaded.Log.Level)) {
		changed = append(changed, "log.loglevel")
	}
	if active.Log.File != reloaded.Log.File {
		changed = append(changed, "log.logfile")
	}

	if active.Server.Address != reloaded.Server.Address {
		changed = append(changed, "server.address")
	}
	if active.Server.Port != reloaded.Server.Port {
		changed = append(changed, "server.port")
	}
	if active.Server.PACHost != reloaded.Server.PACHost {
		changed = append(changed, "server.pac_host")
	}
	if active.Server.BufferSize != reloaded.Server.BufferSize {
		changed = append(changed, "server.buffer_size")
	}
	if active.Server.EffectiveProxyMode() != reloaded.Server.EffectiveProxyMode() {
		changed = append(changed, "server.proxy_mode")
	}
	if active.Server.Upstream.URL != reloaded.Server.Upstream.URL {
		changed = append(changed, "server.upstream.url")
	}
	if active.Server.Upstream.Scheme != reloaded.Server.Upstream.Scheme {
		changed = append(changed, "server.upstream.scheme")
	}
	if active.Server.Upstream.Username != reloaded.Server.Upstream.Username {
		changed = append(changed, "server.upstream.username")
	}
	if active.Server.Upstream.Password != reloaded.Server.Upstream.Password {
		changed = append(changed, "server.upstream.password")
	}

	if active.Preference.Mode != reloaded.Preference.Mode {
		changed = append(changed, "preference.mode")
	}

	return changed
}
