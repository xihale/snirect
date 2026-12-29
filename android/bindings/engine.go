package core

import (
	"fmt"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	coreconfig "github.com/xihale/snirect/internal/config"
	coredns "github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/keepalive"
	ruleslib "github.com/xihale/snirect/internal/rules"
)

const (
	// androidMemoryLimitBytes is a conservative soft heap limit for Android VPN
	// processes: high enough to avoid GC thrashing under multitasking (unlike
	// iOS's 24 MiB Network Extension cap), while curbing idle heap retention.
	// GOGC is intentionally left at its default to avoid raising active CPU use.
	androidMemoryLimitBytes = 64 << 20
	androidDNSCacheSize     = 1024
	androidBufferSize       = 16384
	androidSessionCacheSize = 128
	androidCertCacheSize    = 128
	androidTCPReceiveWindow = 256 * 1024
	androidTCPMaxInFlight   = 256
	androidIdleTimeout      = 60 * time.Second
	defaultProxyAddress     = "127.0.0.1"
)

var (
	memoryTuneOnce   = new(sync.Once)
	setMemoryLimitFn = debug.SetMemoryLimit
)

func applyMemoryTuning() {
	memoryTuneOnce.Do(func() {
		setMemoryLimitFn(androidMemoryLimitBytes)
	})
}

// Config is the JSON-shaped engine configuration handed in from the Kotlin side
// (SnirectEngineConfig → CoreConfig). It is mobile-specific: the desktop
// config.Config is richer (TOML, security/server sections) and not all of it is
// reachable from Android, so we keep this slim mirror and expand it into a
// core config.Config where the shared resolver/proxy code needs one.
type Config struct {
	NameServers     []string `json:"nameservers"`
	BootstrapDNS    []string `json:"bootstrap_dns"`
	CheckHN         bool     `json:"check_hostname"`
	MTU             int      `json:"mtu"`
	EnableIPv6      bool     `json:"enable_ipv6"`
	LogLevel        string   `json:"log_level"`
	ProxyAddress    string   `json:"proxy_address,omitempty"`
	ProxyPort       int      `json:"proxy_port,omitempty"`
	CustomRulesPath string   `json:"custom_rules_path,omitempty"`
	CustomRulesJSON string   `json:"custom_rules_json,omitempty"`
	ExcludeDomains  []string `json:"exclude_domains,omitempty"`
	RuleUpdateURLs  []string `json:"rule_update_urls,omitempty"`
}

// initEngineWithMode loads rules and builds the resolver from a mobile Config.
// In VPN mode (proxyOnly == false), outbound and DNS dialers wrap VpnService.protect
// so sockets escape the TUN. In proxy-only mode (proxyOnly == true), unprotected
// dialers are used so outbound traffic flows normally through the active network
// or any third-party VPN, and proxy_address / proxy_port are validated and applied.
func initEngineWithMode(config *Config, cb EngineCallbacks, proxyOnly bool) (*coreconfig.Config, *coredns.Resolver, *ruleslib.Rules, *net.Dialer, error) {
	if proxyOnly {
		if config.ProxyPort < 1 || config.ProxyPort > 65535 {
			return nil, nil, nil, nil, fmt.Errorf("invalid proxy port: %d (must be 1-65535)", config.ProxyPort)
		}
	}

	// DNS validation (audit B2). Android has no /etc/resolv.conf, so a Go
	// resolver with an empty upstream list silently produces a nil backend —
	// every query would then be dropped client-side with no error anywhere.
	// An empty nameserver list is therefore a hard startup failure.
	if len(config.NameServers) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("no DNS nameservers configured")
	}
	// Hostname DoH/DoT needs bootstrap DNS: Android has no /etc/resolv.conf,
	// so the Go system resolver hits 127.0.0.1:53 (nothing listens there).
	// The core resolver now resolves those hostnames via BootstrapDNS
	// (IP-literal only). Warn only when a hostname upstream is configured
	// without a usable bootstrap — otherwise the warning was a lie.
	hasHostname := false
	for _, ns := range config.NameServers {
		if strings.TrimSpace(ns) != "" && coredns.IsHostnameEndpoint(ns) {
			hasHostname = true
			break
		}
	}
	if hasHostname && !hasIPLiteralBootstrap(config.BootstrapDNS) {
		LogWarn("Engine: hostname DNS upstreams need an IP-literal bootstrap (bootstrap_dns); they cannot resolve via the Android system resolver")
	} else if hasHostname {
		LogInfo("Engine: hostname DNS upstreams will be resolved via bootstrap %s", strings.Join(config.BootstrapDNS, ", "))
	}

	rules, err := loadAndroidRules(config)
	if err != nil {
		LogWarn("Engine: layered rules load failed (%v); falling back to built-in rules", err)
		rules, err = ruleslib.LoadRules()
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("failed to load built-in rules: %v", err)
		}
	}

	coreCfg := buildCoreConfigForMode(config, proxyOnly)

	var proxyDialer, dnsDialer *net.Dialer
	if proxyOnly {
		// Proxy-only mode: no VpnService is active, so use unprotected dialers
		// with TCP keepalive disabled to avoid mobile radio wakeups. Outbound
		// traffic flows normally through the active network or a third-party VPN.
		proxyDialer = keepalive.NewNoKeepAliveDialer(30 * time.Second)
		dnsDialer = keepalive.NewNoKeepAliveDialer(30 * time.Second)
	} else {
		// protect() bypass dialers: all outbound sockets must escape the VPN's own
		// TUN, and both proxy and DNS dialers disable TCP keepalive to avoid
		// mobile radio wakeups.
		proxyDialer = bypassDialer(cb)
		dnsDialer = dnsBypassDialer(cb)
	}
	resolver := coredns.NewResolver(coreCfg, rules, coredns.WithDialer(dnsDialer))

	// NewResolver eagerly builds its backend; a nil backend means every
	// upstream failed to parse (the empty case was rejected above). Without
	// this check the engine would run with silently dead DNS (audit B2).
	if resolver.Backend() == nil {
		return nil, nil, nil, nil, fmt.Errorf("no usable DNS upstreams: all %d nameservers failed to parse", len(config.NameServers))
	}

	LogInfo("Engine: Initialized with built-in rules (proxyOnly=%v)", proxyOnly)
	return coreCfg, resolver, rules, proxyDialer, nil
}

// protectControl returns a net.Dialer Control hook that routes each outbound
// socket through VpnService.protect(fd) so it escapes the VPN's own TUN.
func protectControl(cb EngineCallbacks) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		// Guard nil callbacks: calling Protect on a nil interface would
		// panic inside the dial path and take down the process.
		if cb == nil {
			return fmt.Errorf("no engine callbacks: cannot protect socket out of the VPN")
		}
		var protectErr error
		controlErr := c.Control(func(fd uintptr) {
			if !cb.Protect(int(fd)) {
				protectErr = fmt.Errorf("VpnService.protect failed for fd %d", fd)
				return
			}
			// Through LogDebug, not log.Printf: stdout writes are
			// invisible on Android, and this fires on every outbound
			// socket (audit L3).
			LogDebug("VPN: protected socket fd %d", fd)
		})
		if controlErr != nil {
			return controlErr
		}
		return protectErr
	}
}

// newProtectedDialer clones base and attaches the VpnService.protect Control
// hook without altering the dialer's Timeout, KeepAlive, or KeepAliveConfig.
func newProtectedDialer(cb EngineCallbacks, base *net.Dialer) *net.Dialer {
	d := *base
	d.Control = protectControl(cb)
	return &d
}

func hasIPLiteralBootstrap(servers []string) bool {
	for _, ns := range servers {
		if strings.TrimSpace(ns) != "" && !coredns.IsHostnameEndpoint(ns) {
			return true
		}
	}
	return false
}

// buildCoreConfig expands the slim mobile Config into a core config.Config for
// VPN mode (or diagnostics).
func buildCoreConfig(c *Config) *coreconfig.Config {
	return buildCoreConfigForMode(c, false)
}

// buildCoreConfigForMode expands the slim mobile Config into a core config.Config.
// When proxyOnly is true, Server.Address and Server.Port reflect the configured
// local proxy bind endpoint (defaulting address to 127.0.0.1).
func buildCoreConfigForMode(c *Config, proxyOnly bool) *coreconfig.Config {
	serverAddr := defaultProxyAddress
	serverPort := 0
	if proxyOnly {
		if trimmed := strings.TrimSpace(c.ProxyAddress); trimmed != "" {
			serverAddr = strings.Trim(trimmed, "[]")
		}
		serverPort = c.ProxyPort
	}
	return &coreconfig.Config{
		IPv6: c.EnableIPv6,
		CheckHostname: func() string {
			if c.CheckHN {
				return "loose"
			}
			return "off"
		}(),
		DNS: coreconfig.DNSConfig{
			Nameserver:   c.NameServers,
			BootstrapDNS: c.BootstrapDNS,
		},
		Timeout: coreconfig.TimeoutConfig{
			Dial: 30,
			DNS:  5,
		},
		Limit: coreconfig.LimitConfig{
			DNSCacheSize: androidDNSCacheSize,
		},
		Preference: coreconfig.PreferenceConfig{
			Mode: coreconfig.IPPreferenceStandard,
		},
		Server: coreconfig.ServerConfig{
			Address:    serverAddr,
			Port:       serverPort,
			BufferSize: androidBufferSize,
		},
	}
}
