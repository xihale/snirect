package dns

import (
	"net"
	"testing"
	"time"

	miekgdns "github.com/miekg/dns"
	"github.com/xihale/snirect/internal/config"
	ruleslib "github.com/xihale/snirect/internal/rules"
)

func TestEnsureHostPort(t *testing.T) {
	cases := []struct {
		in, port, want string
	}{
		{"223.5.5.5", "853", "223.5.5.5:853"},
		{"223.5.5.5:853", "853", "223.5.5.5:853"},
		{"[2001:db8::1]", "853", "[2001:db8::1]:853"},
		{"[2001:db8::1]:853", "853", "[2001:db8::1]:853"},
		{"dns.google", "853", "dns.google:853"},
		{"dns.google:853", "853", "dns.google:853"},
	}
	for _, tc := range cases {
		got := ensureHostPort(tc.in, tc.port)
		if got != tc.want {
			t.Errorf("ensureHostPort(%q, %q) = %q, want %q", tc.in, tc.port, got, tc.want)
		}
	}
}

func TestIsHostnameEndpoint(t *testing.T) {
	hostnames := []string{
		"https://dnschina1.soraharu.com/dns-query",
		"https://dns.google/dns-query",
		"tls://dns.google",
		"tls://dns.google:853",
		"tcp://dns.google",
		"tcp://dns.google:53",
		"TCP://dns.google",
		"udp://dns.google",
		"udp://dns.google:53",
		"dns.google",
	}
	for _, ns := range hostnames {
		if !IsHostnameEndpoint(ns) {
			t.Errorf("IsHostnameEndpoint(%q) = false, want true", ns)
		}
	}
	literals := []string{
		"tls://223.5.5.5",
		"tls://223.5.5.5:853",
		"https://1.1.1.1/dns-query",
		"https://[::1]/dns-query",
		"https://[2606:4700:4700::1111]/dns-query",
		"1.1.1.1",
		"1.1.1.1:53",
		"tcp://1.1.1.1:53",
		"TCP://8.8.8.8",
		"udp://8.8.8.8:53",
	}
	for _, ns := range literals {
		if IsHostnameEndpoint(ns) {
			t.Errorf("IsHostnameEndpoint(%q) = true, want false", ns)
		}
	}
}

func TestNewBackend_TlsDefaultPort(t *testing.T) {
	cfg := &config.Config{
		DNS:     config.DNSConfig{Nameserver: []string{"tls://223.5.5.5"}},
		Timeout: config.TimeoutConfig{DNS: 5},
	}
	b := newBackend(cfg, ruleslib.NewRules(), nil)
	std, ok := b.(*stdBackend)
	if !ok || len(std.upstreams) != 1 {
		t.Fatalf("expected 1 upstream, got %T %#v", b, b)
	}
	up, ok := std.upstreams[0].(*dnsUpstream)
	if !ok {
		t.Fatalf("expected *dnsUpstream, got %T", std.upstreams[0])
	}
	if up.addr != "223.5.5.5:853" {
		t.Errorf("tls default port: addr = %q, want 223.5.5.5:853", up.addr)
	}
}

func TestNewBackend_HostnameUpstreamWithBootstrap(t *testing.T) {
	cfg := &config.Config{
		DNS: config.DNSConfig{
			Nameserver:   []string{"https://dnschina1.soraharu.com/dns-query", "tls://223.5.5.5"},
			BootstrapDNS: []string{"tls://223.5.5.5"},
		},
		Timeout: config.TimeoutConfig{DNS: 5},
	}
	b := newBackend(cfg, ruleslib.NewRules(), nil)
	if b == nil {
		t.Fatal("expected backend when hostname DoH is paired with IP-literal bootstrap")
	}
	std := b.(*stdBackend)
	if len(std.upstreams) != 2 {
		t.Fatalf("expected 2 upstreams, got %d", len(std.upstreams))
	}
	doh, ok := std.upstreams[0].(*dohUpstream)
	if !ok {
		t.Fatalf("upstream 0: expected *dohUpstream, got %T", std.upstreams[0])
	}
	if doh.addr != "https://dnschina1.soraharu.com/dns-query" {
		t.Errorf("DoH URL rewritten: %q", doh.addr)
	}
}

func TestNewBootstrapResolver_SkipsHostname(t *testing.T) {
	// A hostname-only bootstrap list cannot resolve itself.
	resolve, closer := newBootstrapResolver([]string{"https://dns.google/dns-query"}, 5e9, nil)
	if resolve != nil || closer != nil {
		t.Fatalf("expected nil resolver and closer when every bootstrap entry is a hostname, got resolve=%v closer=%v", resolve != nil, closer)
	}
	resolve, closer = newBootstrapResolver([]string{"tls://223.5.5.5"}, 5e9, nil)
	if resolve == nil || closer == nil {
		t.Fatalf("expected non-nil resolver and closer for IP-literal bootstrap, got resolve=%v closer=%v", resolve != nil, closer)
	}
	if err := closer.Close(); err != nil {
		t.Fatalf("closer.Close: %v", err)
	}
}

func TestStdBackend_CloseClosesBootstrap(t *testing.T) {
	cfg := &config.Config{
		DNS: config.DNSConfig{
			Nameserver:   []string{"https://dns.google/dns-query"},
			BootstrapDNS: []string{"tcp://127.0.0.1:5353"},
		},
		Timeout: config.TimeoutConfig{DNS: 5},
	}
	b := newBackend(cfg, ruleslib.NewRules(), nil)
	std, ok := b.(*stdBackend)
	if !ok {
		t.Fatalf("expected *stdBackend, got %T", b)
	}
	if std.bootstrap == nil {
		t.Fatal("expected stdBackend.bootstrap to be set")
	}
	bootBackend, ok := std.bootstrap.(*stdBackend)
	if !ok || len(bootBackend.upstreams) != 1 {
		t.Fatalf("expected bootstrap *stdBackend with 1 upstream, got %T", std.bootstrap)
	}
	bootUpstream, ok := bootBackend.upstreams[0].(*dnsUpstream)
	if !ok {
		t.Fatalf("expected bootstrap *dnsUpstream, got %T", bootBackend.upstreams[0])
	}

	c1, c2 := net.Pipe()
	defer c2.Close()
	bootUpstream.putPooledConn("127.0.0.1:5353", &miekgdns.Conn{Conn: c1})

	if err := std.Close(); err != nil {
		t.Fatalf("std.Close: %v", err)
	}

	bootUpstream.poolMu.Lock()
	closed := bootUpstream.closed
	poolLen := len(bootUpstream.pool)
	timerNil := bootUpstream.idleTimer == nil
	bootUpstream.poolMu.Unlock()
	if !closed || poolLen != 0 || !timerNil {
		t.Fatalf("expected bootstrap upstream closed with empty pool and nil timer, got closed=%v poolLen=%d timerNil=%v", closed, poolLen, timerNil)
	}

	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected bootstrap pooled connection to be closed by stdBackend.Close")
	}

	// Empty nameservers with valid bootstrap should return nil and close bootstrap cleanly.
	emptyCfg := &config.Config{
		DNS: config.DNSConfig{
			BootstrapDNS: []string{"tcp://127.0.0.1:5353"},
		},
		Timeout: config.TimeoutConfig{DNS: 5},
	}
	if nb := newBackend(emptyCfg, ruleslib.NewRules(), nil); nb != nil {
		t.Fatalf("expected nil backend when no nameservers are configured, got %T", nb)
	}
}
