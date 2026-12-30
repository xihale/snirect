package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/xihale/snirect/internal/logger"
)

// LifecycleEvent represents an OS-level power or network transition relevant
// to the desktop proxy lifecycle.
type LifecycleEvent uint8

const (
	EventSleep LifecycleEvent = iota + 1
	EventWake
	EventNetworkChange
	EventNetworkForceReset
)

// String returns a human-readable name for the lifecycle event.
func (e LifecycleEvent) String() string {
	switch e {
	case EventSleep:
		return "sleep"
	case EventWake:
		return "wake"
	case EventNetworkChange:
		return "network_change"
	case EventNetworkForceReset:
		return "network_force_reset"
	default:
		return "unknown"
	}
}

const (
	defaultNetworkDebounce = 300 * time.Millisecond
	defaultWakeCooldown    = 2500 * time.Millisecond
)

// defaultRouteState identifies the active default egress interface and local
// source IP for an address family. Both fields are empty when no default route
// exists for that address family.
type defaultRouteState struct {
	Interface string
	SourceIP  string
}

func (r defaultRouteState) String() string {
	if r.SourceIP == "" && r.Interface == "" {
		return "none"
	}
	if r.Interface == "" {
		return r.SourceIP
	}
	return r.Interface + "/" + r.SourceIP
}

// networkFingerprint captures the active IPv4 and IPv6 default egress route
// state and system DNS configuration without transmitting any network packets.
type networkFingerprint struct {
	IPv4 defaultRouteState
	IPv6 defaultRouteState
	DNS  []string
}

// Equal reports whether two network fingerprints represent the same active
// egress route and DNS state.
func (f networkFingerprint) Equal(other networkFingerprint) bool {
	return f.IPv4 == other.IPv4 && f.IPv6 == other.IPv6 && slices.Equal(f.DNS, other.DNS)
}

// Offline reports whether neither IPv4 nor IPv6 has an active default route.
func (f networkFingerprint) Offline() bool {
	return f.IPv4.SourceIP == "" && f.IPv6.SourceIP == ""
}

// String returns a compact human-readable representation for structured logs.
func (f networkFingerprint) String() string {
	if f.Offline() {
		return fmt.Sprintf("offline dns=[%s]", strings.Join(f.DNS, ","))
	}
	return fmt.Sprintf("v4=%s v6=%s dns=[%s]", f.IPv4.String(), f.IPv6.String(), strings.Join(f.DNS, ","))
}

var (
	// Non-routable documentation/test-net addresses (RFC 5737 / RFC 3849) used
	// solely for local kernel UDP route lookup via connect(2); no packets are
	// ever transmitted.
	ipv4RouteProbeAddr = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	ipv6RouteProbeAddr = &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 53}

	// networkFingerprintFn is overridden in unit tests to control observed
	// network state transitions deterministically.
	networkFingerprintFn = computeNetworkFingerprint
)

// computeNetworkFingerprint queries the local OS routing table (via connected
// UDP sockets that transmit zero packets), local interface addresses, and
// system DNS configuration.
func computeNetworkFingerprint() (networkFingerprint, error) {
	v4IP, v4Zone, err := probeDefaultRouteIP("udp4", ipv4RouteProbeAddr)
	if err != nil {
		return networkFingerprint{}, fmt.Errorf("probe IPv4 default route: %w", err)
	}
	v6IP, v6Zone, err := probeDefaultRouteIP("udp6", ipv6RouteProbeAddr)
	if err != nil {
		return networkFingerprint{}, fmt.Errorf("probe IPv6 default route: %w", err)
	}

	var fp networkFingerprint
	var activeIfaces []string

	if v4IP.IsValid() || v6IP.IsValid() {
		ifaces, err := net.Interfaces()
		if err != nil {
			return networkFingerprint{}, fmt.Errorf("list network interfaces: %w", err)
		}
		if v4IP.IsValid() {
			ifaceName := v4Zone
			if ifaceName == "" {
				ifaceName = interfaceNameForIP(v4IP, ifaces)
			}
			fp.IPv4 = defaultRouteState{
				Interface: ifaceName,
				SourceIP:  v4IP.String(),
			}
			if ifaceName != "" {
				activeIfaces = append(activeIfaces, ifaceName)
			}
		}
		if v6IP.IsValid() {
			ifaceName := v6Zone
			if ifaceName == "" {
				ifaceName = interfaceNameForIP(v6IP, ifaces)
			}
			fp.IPv6 = defaultRouteState{
				Interface: ifaceName,
				SourceIP:  v6IP.String(),
			}
			if ifaceName != "" && !slices.Contains(activeIfaces, ifaceName) {
				activeIfaces = append(activeIfaces, ifaceName)
			}
		}
	}

	dnsEntries, err := readSystemDNSConfig(activeIfaces...)
	if err != nil {
		return networkFingerprint{}, fmt.Errorf("read system DNS config: %w", err)
	}
	fp.DNS = dnsEntries
	return fp, nil
}

// probeDefaultRouteIP performs a local kernel route lookup by connecting a UDP
// socket to probeAddr. connect(2) on SOCK_DGRAM never sends network packets; it
// only binds the socket to the local source IP chosen by the routing table.
func probeDefaultRouteIP(network string, probeAddr *net.UDPAddr) (netip.Addr, string, error) {
	conn, err := net.DialUDP(network, nil, probeAddr)
	if err != nil {
		if isNoRouteError(err) {
			return netip.Addr{}, "", nil
		}
		return netip.Addr{}, "", err
	}
	defer func() { _ = conn.Close() }()

	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || localAddr == nil {
		return netip.Addr{}, "", nil
	}
	ip, ok := netip.AddrFromSlice(localAddr.IP)
	if !ok {
		return netip.Addr{}, "", nil
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() {
		return netip.Addr{}, "", nil
	}
	return ip, localAddr.Zone, nil
}

func interfaceNameForIP(target netip.Addr, ifaces []net.Interface) string {
	var fallback string
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var rawIP net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				rawIP = v.IP
			case *net.IPAddr:
				rawIP = v.IP
			default:
				continue
			}
			ip, ok := netip.AddrFromSlice(rawIP)
			if !ok {
				continue
			}
			if ip.Unmap() == target {
				if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 {
					return iface.Name
				}
				if fallback == "" {
					fallback = iface.Name
				}
			}
		}
	}
	return fallback
}

// parseResolvConf extracts normalized nameserver, search, and domain directives
// from a resolv.conf file body.
func parseResolvConf(data []byte) []string {
	var entries []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "nameserver":
			raw := fields[1]
			if addr, err := netip.ParseAddr(raw); err == nil {
				raw = addr.Unmap().String()
			}
			entries = append(entries, "ns:"+raw)
		case "search":
			domains := make([]string, 0, len(fields)-1)
			for _, d := range fields[1:] {
				domains = append(domains, strings.ToLower(d))
			}
			entries = append(entries, "search:"+strings.Join(domains, ","))
		case "domain":
			entries = append(entries, "domain:"+strings.ToLower(fields[1]))
		}
	}
	return entries
}

// lifecycleWatcher emits OS power and network events until closed or until its
// context is cancelled.
type lifecycleWatcher interface {
	Events() <-chan LifecycleEvent
	Close() error
}

// newLifecycleWatcherFn is overridden in unit tests to inject fake watchers or
// simulate initialization failures.
var newLifecycleWatcherFn = startLifecycleWatcher

// startLifecycleWatcherSafe starts the platform lifecycle watcher and returns
// its event channel alongside a cleanup function. If watcher initialization
// fails (for example, in a restricted container without D-Bus), it logs a
// warning and returns a nil channel so the proxy continues serving without any
// polling fallback.
func startLifecycleWatcherSafe(ctx context.Context) (<-chan LifecycleEvent, func()) {
	w, err := newLifecycleWatcherFn(ctx)
	if err != nil {
		logger.Control().Warn("OS lifecycle event watcher unavailable; continuing without automatic sleep/network notifications", "error", err)
		return nil, func() {}
	}
	return w.Events(), func() {
		if closeErr := w.Close(); closeErr != nil {
			logger.Control().Debug("failed to close lifecycle watcher cleanly", "error", closeErr)
		}
	}
}

// sendLifecycleEvent performs a non-blocking send to ch so OS callbacks and
// socket readers never stall if the consumer is busy or shutting down.
func sendLifecycleEvent(ch chan<- LifecycleEvent, ev LifecycleEvent) {
	select {
	case ch <- ev:
	default:
	}
}
