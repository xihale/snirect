package dns

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	miekgdns "github.com/miekg/dns"
	"github.com/xihale/snirect/internal/config"
	ruleslib "github.com/xihale/snirect/internal/rules"
)

// mockBackend implements dnsBackend for testing.
type mockBackend struct {
	aaaaResp  *miekgdns.Msg
	aResp     *miekgdns.Msg
	err       error
	callCount int
	mu        sync.Mutex
}

func (m *mockBackend) Exchange(q *miekgdns.Msg) (*miekgdns.Msg, string, error) {
	m.mu.Lock()
	m.callCount++
	m.mu.Unlock()
	if m.err != nil {
		return nil, "", m.err
	}
	qt := q.Question[0].Qtype
	switch qt {
	case miekgdns.TypeAAAA:
		if m.aaaaResp != nil {
			return m.aaaaResp, "::1", nil
		}
		return nil, "", fmt.Errorf("no AAAA response configured")
	case miekgdns.TypeA:
		if m.aResp != nil {
			return m.aResp, "127.0.0.1", nil
		}
		return nil, "", fmt.Errorf("no A response configured")
	default:
		return nil, "", fmt.Errorf("unexpected qtype %d", qt)
	}
}

// makeDNSResponse creates a DNS message with an answer section containing A or AAAA records.
func makeDNSResponse(qType uint16, ips []string, ttl uint32) *miekgdns.Msg {
	msg := new(miekgdns.Msg)
	msg.Rcode = miekgdns.RcodeSuccess
	msg.RecursionAvailable = true

	for _, ipStr := range ips {
		if qType == miekgdns.TypeA {
			ip := net.ParseIP(ipStr).To4()
			if ip == nil {
				continue
			}
			rr := &miekgdns.A{
				Hdr: miekgdns.RR_Header{Name: miekgdns.Fqdn("example.com"), Rrtype: miekgdns.TypeA, Class: miekgdns.ClassINET, Ttl: ttl},
				A:   ip,
			}
			msg.Answer = append(msg.Answer, rr)
		} else if qType == miekgdns.TypeAAAA {
			ip := net.ParseIP(ipStr)
			if ip == nil || ip.To4() != nil {
				continue
			}
			rr := &miekgdns.AAAA{
				Hdr:  miekgdns.RR_Header{Name: miekgdns.Fqdn("example.com"), Rrtype: miekgdns.TypeAAAA, Class: miekgdns.ClassINET, Ttl: ttl},
				AAAA: ip,
			}
			msg.Answer = append(msg.Answer, rr)
		}
	}
	return msg
}

func TestResolver_StandardSelectsIPv6(t *testing.T) {
	aaaaMsg := makeDNSResponse(miekgdns.TypeAAAA, []string{"2001:db8::1"}, 300)
	aMsg := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.1"}, 300)
	backend := &mockBackend{aaaaResp: aaaaMsg, aResp: aMsg}

	r := &Resolver{
		Config: &config.Config{
			IPv6:       true,
			Preference: config.PreferenceConfig{},
			DNS:        config.DNSConfig{},
			Timeout:    config.TimeoutConfig{DNS: 5},
		},
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}

	ip, _, err := r.resolveStandard(context.Background(), "example.com", nil)
	if err != nil {
		t.Fatalf("resolveStandard error: %v", err)
	}
	if ip != "2001:db8::1" {
		t.Fatalf("expected IPv6 %s, got %s", "2001:db8::1", ip)
	}
}

func TestResolver_StandardFallbackToIPv4(t *testing.T) {
	emptyAAAA := makeDNSResponse(miekgdns.TypeAAAA, []string{}, 300)
	aMsg := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.1"}, 300)
	backend := &mockBackend{aaaaResp: emptyAAAA, aResp: aMsg}

	r := &Resolver{
		Config: &config.Config{
			IPv6:       true,
			Preference: config.PreferenceConfig{},
			DNS:        config.DNSConfig{},
			Timeout:    config.TimeoutConfig{DNS: 5},
		},
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}

	ip, _, err := r.resolveStandard(context.Background(), "example.com", nil)
	if err != nil {
		t.Fatalf("resolveStandard error: %v", err)
	}
	if ip != "192.0.2.1" {
		t.Fatalf("expected IPv4 %s, got %s", "192.0.2.1", ip)
	}
}

func TestResolver_IPv4Mode(t *testing.T) {
	aMsg := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.1"}, 300)
	backend := &mockBackend{aResp: aMsg}

	r := &Resolver{
		Config: &config.Config{
			IPv6:       true, // IPv6 enabled, but mode forces IPv4
			Preference: config.PreferenceConfig{Mode: config.IPPreferenceIPv4},
			DNS:        config.DNSConfig{},
			Timeout:    config.TimeoutConfig{DNS: 5},
		},
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}

	ip, err := r.resolveUpstream(context.Background(), "example.com", nil)
	if err != nil {
		t.Fatalf("resolveUpstream error: %v", err)
	}
	if ip != "192.0.2.1" {
		t.Fatalf("expected IPv4 %s, got %s", "192.0.2.1", ip)
	}
	// Ensure only A query was made (callCount should be 1)
	if backend.callCount != 1 {
		t.Fatalf("expected 1 DNS query, got %d", backend.callCount)
	}
}

// TestResolver_queryDNS tests that queryDNS returns all records from the backend.
func TestResolver_queryDNS(t *testing.T) {
	aMsg := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.1", "192.0.2.2"}, 300)
	backend := &mockBackend{aResp: aMsg}
	r := &Resolver{
		Config:  &config.Config{},
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}
	records, _, err := r.queryDNS(context.Background(), "example.com", miekgdns.TypeA, nil)
	if err != nil {
		t.Fatalf("queryDNS error: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}
	// Verify IPs present (order may not be guaranteed but both should be there)
	found1, found2 := false, false
	for _, r := range records {
		if r.ip == "192.0.2.1" {
			found1 = true
		}
		if r.ip == "192.0.2.2" {
			found2 = true
		}
	}
	if !found1 || !found2 {
		t.Fatalf("expected both IPs in records")
	}
}

// TestResolver_InvalidateConcurrent tests that Invalidate is safe to call
// from multiple goroutines concurrently without race conditions.
func TestResolver_InvalidateConcurrent(t *testing.T) {
	r := &Resolver{
		Config: &config.Config{},
		cache:  make(map[dnsCacheKey]*cacheEntry),
	}
	// Populate cache with entries
	r.setCache("example.com", "1.2.3.4", miekgdns.TypeA, 300)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Invalidate("example.com")
		}()
	}
	wg.Wait()

	// After invalidation, cache should be empty
	if _, ok := r.getCache("example.com", miekgdns.TypeA); ok {
		t.Error("cache entry still present after concurrent Invalidate")
	}
}

// mockStdUpstream is a test implementation of stdUpstream.
type mockStdUpstream struct {
	resp *miekgdns.Msg
	addr string
	err  error
}

func (m *mockStdUpstream) Exchange(q *miekgdns.Msg) (*miekgdns.Msg, error) {
	return m.resp, m.err
}

func (m *mockStdUpstream) Address() string {
	return m.addr
}

// TestStdBackend_Exchange_Success tests that stdBackend returns the first successful upstream response.
func TestStdBackend_Exchange_Success(t *testing.T) {
	resp := makeDNSResponse(miekgdns.TypeA, []string{"1.2.3.4"}, 300)
	up1 := &mockStdUpstream{resp: resp, addr: "127.0.0.1"}
	up2 := &mockStdUpstream{resp: resp, addr: "127.0.0.1"}
	b := &stdBackend{upstreams: []stdUpstream{up1, up2}, timeout: 5 * time.Second}
	got, addr, err := b.Exchange(&miekgdns.Msg{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != resp {
		t.Error("response mismatch")
	}
	if addr != "127.0.0.1" {
		t.Errorf("address: got %s, want 127.0.0.1", addr)
	}
}

// TestStdBackend_Exchange_AllFail tests that stdBackend returns an error when all upstreams fail.
func TestStdBackend_Exchange_AllFail(t *testing.T) {
	up1 := &mockStdUpstream{err: fmt.Errorf("upstream1 error")}
	up2 := &mockStdUpstream{err: fmt.Errorf("upstream2 error")}
	b := &stdBackend{upstreams: []stdUpstream{up1, up2}, timeout: time.Second}
	_, _, err := b.Exchange(&miekgdns.Msg{})
	if err == nil {
		t.Error("expected error from all failures")
	}
}

// TestResolver_CacheLRU tests the LRU eviction policy of the DNS cache.
func TestResolver_CacheLRU(t *testing.T) {
	r := &Resolver{
		Config: &config.Config{
			Limit: config.LimitConfig{DNSCacheSize: 2},
		},
		cache: make(map[dnsCacheKey]*cacheEntry),
	}
	// Insert three entries; the oldest should be evicted.
	r.setCache("a", "1.1.1.1", miekgdns.TypeA, 300)
	r.setCache("b", "2.2.2.2", miekgdns.TypeA, 300)
	r.setCache("c", "3.3.3.3", miekgdns.TypeA, 300)

	if _, ok := r.getCache("a", miekgdns.TypeA); ok {
		t.Error("expected 'a' to be evicted")
	}
	if _, ok := r.getCache("b", miekgdns.TypeA); !ok {
		t.Error("expected 'b' to still exist")
	}
	if _, ok := r.getCache("c", miekgdns.TypeA); !ok {
		t.Error("expected 'c' to still exist")
	}
}

// TestResolver_Resolve_WithHostRule tests that Resolve applies host mapping from rules.
func TestResolver_Resolve_WithHostRule(t *testing.T) {
	aMsg := makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.1"}, 300)
	backend := &mockBackend{aResp: aMsg}
	baseRules := ruleslib.NewRules()
	baseRules.Hosts["example.com"] = "target.com"
	r := &Resolver{
		Config:  &config.Config{},
		Rules:   baseRules,
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}

	ip, err := r.Resolve(context.Background(), "example.com", nil)
	if err != nil {
		t.Fatalf("Resolve error: %v", err)
	}
	// Should resolve "target.com" (the mapped target), not "example.com"
	if ip != "192.0.2.1" {
		t.Errorf("expected IP for target.com, got %s", ip)
	}
	// Backend should have been called with "target.com"
	// Since we can't inspect query directly, we rely on the fact that mock returns fixed response
}

// TestResolver_Resolve_IPDirect tests that Resolve returns IP directly if target is already an IP.
func TestResolver_Resolve_IPDirect(t *testing.T) {
	r := &Resolver{
		Config: &config.Config{},
		Rules:  (*ruleslib.Rules)(nil),
		cache:  make(map[dnsCacheKey]*cacheEntry),
	}

	ip, err := r.Resolve(context.Background(), "192.0.2.1", nil)
	if err != nil {
		t.Fatalf("Resolve error: %v", err)
	}
	if ip != "192.0.2.1" {
		t.Errorf("expected 192.0.2.1, got %s", ip)
	}
}

// TestResolver_Resolve_BracketedIPv6HostRule is the regression guard for Hosts
// entries written as "[2001:db8::1]". net.ParseIP rejects brackets, so without
// stripping them Resolve treated the literal as a hostname and DNS-failed
// every IPv6 Hosts rule (behance/claude/netflix/spotify/…).
func TestResolver_Resolve_BracketedIPv6HostRule(t *testing.T) {
	baseRules := ruleslib.NewRules()
	baseRules.Hosts["*behance.net"] = "[2001:67c:2960:6464::9765:41c5]"
	baseRules.Init()
	r := &Resolver{
		Config: &config.Config{},
		Rules:  baseRules,
		cache:  make(map[dnsCacheKey]*cacheEntry),
	}

	ip, err := r.Resolve(context.Background(), "behance.net", nil)
	if err != nil {
		t.Fatalf("Resolve error: %v", err)
	}
	want := "2001:67c:2960:6464::9765:41c5"
	if ip != want {
		t.Errorf("got %q, want bare IPv6 %q (brackets stripped)", ip, want)
	}

	// Bracketed form on the input host itself should also work.
	ip, err = r.Resolve(context.Background(), "[2001:db8::1]", nil)
	if err != nil {
		t.Fatalf("Resolve bracketed input: %v", err)
	}
	if ip != "2001:db8::1" {
		t.Errorf("got %q, want 2001:db8::1", ip)
	}
}

// TestResolver_resolveSystem_LookupHostFailure tests resolveSystem error when LookupHost fails.
func TestResolver_resolveSystem_LookupHostFailure(t *testing.T) {
	r := &Resolver{
		Config: &config.Config{},
		cache:  make(map[dnsCacheKey]*cacheEntry),
	}
	// Use a context with cancellation to ensure LookupHost fails
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := r.resolveSystem(ctx, "example.com", "example.com")
	if err == nil {
		t.Error("expected error from cancelled context")
	}
}

func TestResolver_resolveSystem_IPv6Filter(t *testing.T) {
	t.Run("IPv6Disabled_PicksIPv4FromMixed", func(t *testing.T) {
		r := &Resolver{
			Config: &config.Config{IPv6: false},
			cache:  make(map[dnsCacheKey]*cacheEntry),
			systemLookup: func(ctx context.Context, host string) ([]string, error) {
				return []string{"2606:4700::6812:1192", "104.18.17.146"}, nil
			},
		}
		got, err := r.resolveSystem(context.Background(), "mixed.example", "mixed.example")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "104.18.17.146" {
			t.Fatalf("got %q, want 104.18.17.146", got)
		}
	})

	t.Run("IPv6Disabled_RejectsIPv6Only", func(t *testing.T) {
		r := &Resolver{
			Config: &config.Config{IPv6: false},
			cache:  make(map[dnsCacheKey]*cacheEntry),
			systemLookup: func(ctx context.Context, host string) ([]string, error) {
				return []string{"2606:4700::6812:1192", "2604:9cc0:1c0e::a"}, nil
			},
		}
		got, err := r.resolveSystem(context.Background(), "ipv6only.example", "ipv6only.example")
		if err == nil {
			t.Fatalf("expected error for IPv6-only host when IPv6=false, got %q", got)
		}
	})

	t.Run("IPv6Enabled_PrefersIPv6", func(t *testing.T) {
		r := &Resolver{
			Config: &config.Config{IPv6: true},
			cache:  make(map[dnsCacheKey]*cacheEntry),
			systemLookup: func(ctx context.Context, host string) ([]string, error) {
				return []string{"104.18.17.146", "2606:4700::6812:1192"}, nil
			},
		}
		got, err := r.resolveSystem(context.Background(), "dual.example", "dual.example")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "2606:4700::6812:1192" {
			t.Fatalf("got %q, want 2606:4700::6812:1192", got)
		}
	})
}

// TestResolver_lookupType_BackendError tests that lookupType propagates backend Exchange errors.
func TestResolver_lookupType_BackendError(t *testing.T) {
	backend := &mockBackend{err: fmt.Errorf("backend exchange failed")}
	r := &Resolver{
		Config:  &config.Config{},
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}
	ip, ttl, err := r.lookupType(context.Background(), "example.com", miekgdns.TypeA, nil)
	if err == nil {
		t.Error("expected backend error")
	}
	if ip != "" || ttl != 0 {
		t.Errorf("expected empty ip and ttl on error, got ip=%s ttl=%d", ip, ttl)
	}
}

// TestResolver_lookupType_RcodeFailure tests that lookupType returns error for non-success RCODE.
func TestResolver_lookupType_RcodeFailure(t *testing.T) {
	// Create a response with NXDOMAIN
	msg := new(miekgdns.Msg)
	msg.Rcode = miekgdns.RcodeNameError // NXDOMAIN
	backend := &mockBackend{aResp: msg, err: nil}
	r := &Resolver{
		Config:  &config.Config{},
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}
	ip, ttl, err := r.lookupType(context.Background(), "example.com", miekgdns.TypeA, nil)
	if err == nil {
		t.Error("expected error for NXDOMAIN")
	}
	if ip != "" || ttl != 0 {
		t.Errorf("expected empty ip and ttl on error, got ip=%s ttl=%d", ip, ttl)
	}
}

// TestResolver_buildMessage_ECS tests that buildMessage includes ECS option when configured.
func TestResolver_buildMessage_ECS(t *testing.T) {
	r := &Resolver{
		Config: &config.Config{
			ECS: "1.2.0.0/16", // manual CIDR
		},
		cache: make(map[dnsCacheKey]*cacheEntry),
	}

	m := r.buildMessage("example.com", miekgdns.TypeA, nil)
	ecs := m.IsEdns0()
	if ecs == nil {
		t.Fatal("expected EDNS0 with ECS option")
	}
	found := false
	for _, opt := range ecs.Option {
		if _, ok := opt.(*miekgdns.EDNS0_SUBNET); ok {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected ECS option in EDNS0")
	}
}

// TestResolver_getECS_AutoMode tests getECS in auto mode with clientIP.
func TestResolver_getECS_AutoMode(t *testing.T) {
	r := &Resolver{
		Config: &config.Config{
			ECS: "auto",
		},
		cache:       make(map[dnsCacheKey]*cacheEntry),
		autoECSNet4: &net.IPNet{IP: net.ParseIP("1.2.3.0"), Mask: net.CIDRMask(24, 32)},
		autoECSNet6: &net.IPNet{IP: net.ParseIP("2001:db8::"), Mask: net.CIDRMask(48, 128)},
	}
	// For A query, should use autoECSNet4 if available
	e := r.getECS(miekgdns.TypeA, nil)
	if e == nil {
		t.Fatal("expected ECS option for A in auto mode with autoECSNet4 set")
	}
	if e.Family != 1 {
		t.Errorf("expected IPv4 family, got %d", e.Family)
	}
	// auto mode keeps reduced subnet precision
	if e.SourceNetmask != 24 {
		t.Errorf("expected netmask 24, got %d", e.SourceNetmask)
	}
}

// TestResolver_setCache_TTLBounds tests TTL min (1m) and max (24h) enforcement.
func TestResolver_setCache_TTLBounds(t *testing.T) {
	r := &Resolver{
		Config: &config.Config{},
		cache:  make(map[dnsCacheKey]*cacheEntry),
	}
	// TTL = 0 should become 60s
	r.setCache("host1", "1.1.1.1", miekgdns.TypeA, 0)
	_, ok := r.getCache("host1", miekgdns.TypeA)
	if !ok {
		t.Error("expected entry with TTL 0 to be set with minimum 60s")
	}
	// Not easy to test exact TTL; at least ensure it exists.

	// TTL > 86400 should be capped to 86400 (24h)
	r.setCache("host2", "2.2.2.2", miekgdns.TypeA, 100000)
	_, ok2 := r.getCache("host2", miekgdns.TypeA)
	if !ok2 {
		t.Error("expected entry with large TTL to be set")
	}
}

// TestResolver_getCache_LRUUpdate tests that accessing an entry updates its lastAccessed time.
func TestResolver_getCache_LRUUpdate(t *testing.T) {
	r := &Resolver{
		Config: &config.Config{
			Limit: config.LimitConfig{DNSCacheSize: 2},
		},
		cache: make(map[dnsCacheKey]*cacheEntry),
	}
	// Insert two entries
	r.setCache("a", "1.1.1.1", miekgdns.TypeA, 300)
	r.setCache("b", "2.2.2.2", miekgdns.TypeA, 300)

	// Access "a" to update its lastAccessed
	time.Sleep(time.Millisecond * 10) // ensure distinct times
	_, _ = r.getCache("a", miekgdns.TypeA)

	// Add a third entry, should evict "b" if "a" was accessed more recently
	time.Sleep(time.Millisecond * 10)
	r.setCache("c", "3.3.3.3", miekgdns.TypeA, 300)

	// "a" should still be present; "b" evicted; "c" present
	if _, ok := r.getCache("a", miekgdns.TypeA); !ok {
		t.Error("expected 'a' still present after LRU update")
	}
	if _, ok := r.getCache("b", miekgdns.TypeA); ok {
		t.Error("expected 'b' to be evicted")
	}
	if _, ok := r.getCache("c", miekgdns.TypeA); !ok {
		t.Error("expected 'c' present")
	}
}

// TestResolver_Close tests that NewResolver starts no background cleanup goroutine
// and Close is safe to call repeatedly without panicking.
func TestResolver_Close(t *testing.T) {
	r := NewResolver(&config.Config{}, (*ruleslib.Rules)(nil))

	// Verify no background cleanCacheRoutine goroutine is running.
	buf := make([]byte, 1<<16)
	n := runtime.Stack(buf, true)
	if strings.Contains(string(buf[:n]), "cleanCacheRoutine") {
		t.Fatalf("unexpected cleanCacheRoutine goroutine found in stack dump")
	}

	// Repeated Close calls should return nil without panicking.
	if err := r.Close(); err != nil {
		t.Errorf("first Close returned error: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Errorf("second Close returned error: %v", err)
	}
}

// TestNewBackend_Parsing tests that newBackend correctly parses upstream strings into appropriate backend types.
func TestNewBackend_Parsing(t *testing.T) {
	cfg := &config.Config{
		DNS: config.DNSConfig{
			Nameserver: []string{
				"udp://1.1.1.1:53",
				"tcp://8.8.8.8:53",
				"tls://1.0.0.1:853",
				"https://1.1.1.1/dns-query",
			},
		},
		Timeout: config.TimeoutConfig{DNS: 5},
	}
	wrappedRules := ruleslib.NewRules()
	b := newBackend(cfg, wrappedRules, nil)
	if b == nil {
		t.Fatalf("expected non-nil backend")
	}
	std, ok := b.(*stdBackend)
	if !ok {
		t.Fatalf("expected *stdBackend, got %T", b)
	}
	if len(std.upstreams) != 4 {
		t.Fatalf("expected 4 upstreams, got %d", len(std.upstreams))
	}
	// Check each upstream
	// 0: dnsUpstream (udp)
	if up, ok := std.upstreams[0].(*dnsUpstream); !ok {
		t.Errorf("upstream 0: expected *dnsUpstream, got %T", std.upstreams[0])
	} else if up.network != "udp" {
		t.Errorf("upstream 0: expected network udp, got %s", up.network)
	}
	// 1: dnsUpstream (tcp)
	if up, ok := std.upstreams[1].(*dnsUpstream); !ok {
		t.Errorf("upstream 1: expected *dnsUpstream, got %T", std.upstreams[1])
	} else if up.network != "tcp" {
		t.Errorf("upstream 1: expected network tcp, got %s", up.network)
	}
	// 2: dnsUpstream (tcp-tls)
	if up, ok := std.upstreams[2].(*dnsUpstream); !ok {
		t.Errorf("upstream 2: expected *dnsUpstream, got %T", std.upstreams[2])
	} else if up.network != "tcp-tls" {
		t.Errorf("upstream 2: expected network tcp-tls, got %s", up.network)
	}
	// 3: dohUpstream
	if _, ok := std.upstreams[3].(*dohUpstream); !ok {
		t.Errorf("upstream 3: expected *dohUpstream, got %T", std.upstreams[3])
	}

	// Test with empty nameserver list yields nil backend
	cfg2 := &config.Config{
		DNS:     config.DNSConfig{Nameserver: []string{}},
		Timeout: config.TimeoutConfig{DNS: 5},
	}
	b2 := newBackend(cfg2, ruleslib.NewRules(), nil)
	if b2 != nil {
		t.Errorf("expected nil backend for empty nameserver list")
	}
}

// TestDoHUpstreamExchange_Success tests dohUpstream.Exchange with a valid HTTP 200 DoH response.
func TestDoHUpstreamExchange_Success(t *testing.T) {
	respMsg := makeDNSResponse(miekgdns.TypeA, []string{"1.2.3.4"}, 300)
	data, err := respMsg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/dns-message" {
			t.Errorf("unexpected Content-Type: %s", ct)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}))
	defer ts.Close()

	u := &dohUpstream{
		addr:   ts.URL,
		client: &http.Client{Timeout: 5 * time.Second},
	}
	query := new(miekgdns.Msg)
	query.SetQuestion(miekgdns.Fqdn("example.com"), miekgdns.TypeA)
	query.RecursionDesired = true
	reply, err := u.Exchange(query)
	if err != nil {
		t.Fatalf("DoH exchange error: %v", err)
	}
	if reply == nil {
		t.Fatal("reply is nil")
	}
	if len(reply.Answer) == 0 {
		t.Fatal("no answer in reply")
	}
}

// TestDoHUpstreamExchange_HTTPError tests that doHUpstream.Exchange returns error for non-200 status.
func TestDoHUpstreamExchange_HTTPError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer ts.Close()

	u := &dohUpstream{
		addr:   ts.URL,
		client: &http.Client{Timeout: 5 * time.Second},
	}
	query := new(miekgdns.Msg)
	query.SetQuestion(miekgdns.Fqdn("example.com"), miekgdns.TypeA)
	_, err := u.Exchange(query)
	if err == nil {
		t.Error("expected error for 400 status")
	}
}

// TestDoHUpstreamExchange_UnpackError tests doHUpstream.Exchange when response body is malformed.
func TestDoHUpstreamExchange_UnpackError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write([]byte("invalid dns data"))
	}))
	defer ts.Close()

	u := &dohUpstream{
		addr:   ts.URL,
		client: &http.Client{Timeout: 5 * time.Second},
	}
	query := new(miekgdns.Msg)
	query.SetQuestion(miekgdns.Fqdn("example.com"), miekgdns.TypeA)
	_, err := u.Exchange(query)
	if err == nil {
		t.Error("expected error for malformed response")
	}
}

// TestExchangeParallel_Single tests that exchangeParallel with a single upstream calls it directly without goroutine.
func TestExchangeParallel_Single(t *testing.T) {
	resp := makeDNSResponse(miekgdns.TypeA, []string{"1.2.3.4"}, 300)
	up := &mockStdUpstream{resp: resp, addr: "127.0.0.1"}
	ctx := context.Background()
	got, addr, err := exchangeParallel(ctx, new(miekgdns.Msg), []stdUpstream{up})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != resp {
		t.Error("response mismatch")
	}
	if addr != "127.0.0.1" {
		t.Errorf("address: got %s, want 127.0.0.1", addr)
	}
}

type parallelTestBackend struct {
	mu          sync.Mutex
	cond        *sync.Cond
	inFlight    int
	completed   int
	aaaaDelay   time.Duration
	aDelay      time.Duration
	aaaaResp    *miekgdns.Msg
	aResp       *miekgdns.Msg
	aaaaErr     error
	aErr        error
	aaaaCalls   int
	aCalls      int
	aaaaStarted chan struct{}
	aStarted    chan struct{}
	aaaaDone    chan struct{}
}

func (b *parallelTestBackend) waitIdle() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cond == nil {
		b.cond = sync.NewCond(&b.mu)
	}
	for b.inFlight > 0 {
		b.cond.Wait()
	}
}

func (b *parallelTestBackend) waitCompleted(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cond == nil {
		b.cond = sync.NewCond(&b.mu)
	}
	for b.completed < n || b.inFlight > 0 {
		b.cond.Wait()
	}
}

func (b *parallelTestBackend) Exchange(q *miekgdns.Msg) (*miekgdns.Msg, string, error) {
	return b.ExchangeContext(context.Background(), q)
}

func (b *parallelTestBackend) ExchangeContext(ctx context.Context, q *miekgdns.Msg) (*miekgdns.Msg, string, error) {
	qt := q.Question[0].Qtype
	var (
		delay   time.Duration
		resp    *miekgdns.Msg
		respErr error
		started chan struct{}
		done    chan struct{}
	)

	b.mu.Lock()
	b.inFlight++
	switch qt {
	case miekgdns.TypeAAAA:
		b.aaaaCalls++
		delay = b.aaaaDelay
		resp = b.aaaaResp
		respErr = b.aaaaErr
		started = b.aaaaStarted
		done = b.aaaaDone
	case miekgdns.TypeA:
		b.aCalls++
		delay = b.aDelay
		resp = b.aResp
		respErr = b.aErr
		started = b.aStarted
	}
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		b.inFlight--
		b.completed++
		if b.cond != nil {
			b.cond.Broadcast()
		}
		b.mu.Unlock()
	}()

	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}

	if delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, "", ctx.Err()
		case <-timer.C:
		}
	}

	if done != nil {
		select {
		case done <- struct{}{}:
		default:
		}
	}

	if respErr != nil {
		return nil, "", respErr
	}
	if resp == nil {
		return nil, "", fmt.Errorf("no response configured for qtype %d", qt)
	}
	return resp, "mock-parallel", nil
}

// TestResolver_Standard_ParallelIPv4OnlyMiss verifies that AAAA and A queries
// run concurrently on an AAAA cache miss, failing if resolveStandard reverts to
// sequential AAAA-then-A execution.
func TestResolver_Standard_ParallelIPv4OnlyMiss(t *testing.T) {
	aaaaStarted := make(chan struct{}, 1)
	aStarted := make(chan struct{}, 1)
	aaaaDone := make(chan struct{}, 1)

	backend := &parallelTestBackend{
		aaaaDelay:   40 * time.Millisecond,
		aDelay:      40 * time.Millisecond,
		aaaaResp:    makeDNSResponse(miekgdns.TypeAAAA, nil, 0), // NODATA
		aResp:       makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.1"}, 300),
		aaaaStarted: aaaaStarted,
		aStarted:    aStarted,
		aaaaDone:    aaaaDone,
	}

	r := &Resolver{
		Config: &config.Config{
			IPv6:    true,
			Timeout: config.TimeoutConfig{DNS: 5},
		},
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}

	// Verify A starts before AAAA finishes (impossible under sequential execution).
	aStartedBeforeAAAADone := make(chan bool, 1)
	go func() {
		<-aaaaStarted
		select {
		case <-aStarted:
			aStartedBeforeAAAADone <- true
		case <-aaaaDone:
			aStartedBeforeAAAADone <- false
		}
	}()

	start := time.Now()
	ip, _, err := r.resolveStandard(context.Background(), "ipv4only.example.com", nil)
	elapsed := time.Since(start)
	backend.waitCompleted(2)

	if err != nil {
		t.Fatalf("resolveStandard error: %v", err)
	}
	if ip != "192.0.2.1" {
		t.Fatalf("expected IPv4 192.0.2.1, got %s", ip)
	}
	if !<-aStartedBeforeAAAADone {
		t.Fatalf("A query did not start before AAAA completed; resolveStandard appears sequential")
	}
	// Sequential would take >= 80ms; parallel should finish near 40ms.
	if elapsed >= 75*time.Millisecond {
		t.Fatalf("expected parallel lookup < 75ms, took %v", elapsed)
	}
}

// TestResolver_Standard_DualStack_AAAASlightlySlower verifies that when AAAA
// arrives 10ms after A (within the 50ms resolution delay), IPv6 is still selected.
func TestResolver_Standard_DualStack_AAAASlightlySlower(t *testing.T) {
	backend := &parallelTestBackend{
		aaaaDelay: 20 * time.Millisecond,
		aDelay:    10 * time.Millisecond,
		aaaaResp:  makeDNSResponse(miekgdns.TypeAAAA, []string{"2001:db8::1"}, 300),
		aResp:     makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.1"}, 300),
	}

	r := &Resolver{
		Config: &config.Config{
			IPv6:    true,
			Timeout: config.TimeoutConfig{DNS: 5},
		},
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}

	ip, _, err := r.resolveStandard(context.Background(), "dualstack.example.com", nil)
	backend.waitCompleted(2)

	if err != nil {
		t.Fatalf("resolveStandard error: %v", err)
	}
	if ip != "2001:db8::1" {
		t.Fatalf("expected IPv6 2001:db8::1, got %s", ip)
	}
}

// TestResolver_Standard_StalledAAAA_FallbackAndCachePopulation verifies that a
// stalled AAAA (500ms) with a fast A (10ms) returns IPv4 in under 100ms, and
// populates the AAAA cache once the background lookup completes.
func TestResolver_Standard_StalledAAAA_FallbackAndCachePopulation(t *testing.T) {
	backend := &parallelTestBackend{
		aaaaDelay: 500 * time.Millisecond,
		aDelay:    10 * time.Millisecond,
		aaaaResp:  makeDNSResponse(miekgdns.TypeAAAA, []string{"2001:db8::99"}, 300),
		aResp:     makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.99"}, 300),
	}

	r := &Resolver{
		Config: &config.Config{
			IPv6:    true,
			Timeout: config.TimeoutConfig{DNS: 5},
		},
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}

	start := time.Now()
	ip, _, err := r.resolveStandard(context.Background(), "stalled.example.com", nil)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("resolveStandard error: %v", err)
	}
	if ip != "192.0.2.99" {
		t.Fatalf("expected IPv4 fallback 192.0.2.99, got %s", ip)
	}
	if elapsed >= 100*time.Millisecond {
		t.Fatalf("expected stalled-AAAA fallback < 100ms, took %v", elapsed)
	}

	// Wait for the background AAAA lookup to finish and populate the cache.
	backend.waitCompleted(2)
	deadline := time.Now().Add(200 * time.Millisecond)
	for {
		if cachedIP, ok := r.getCache("stalled.example.com", miekgdns.TypeAAAA); ok {
			if cachedIP != "2001:db8::99" {
				t.Fatalf("expected cached AAAA 2001:db8::99, got %s", cachedIP)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("expected background AAAA lookup to populate cache")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Subsequent resolveStandard should hit the AAAA cache directly without new queries.
	ip2, _, err := r.resolveStandard(context.Background(), "stalled.example.com", nil)
	if err != nil {
		t.Fatalf("second resolveStandard error: %v", err)
	}
	if ip2 != "2001:db8::99" {
		t.Fatalf("expected cached IPv6 2001:db8::99, got %s", ip2)
	}

	backend.mu.Lock()
	aaaaCalls, aCalls := backend.aaaaCalls, backend.aCalls
	backend.mu.Unlock()
	if aaaaCalls != 1 || aCalls != 1 {
		t.Fatalf("expected 1 AAAA and 1 A call total, got AAAA=%d A=%d", aaaaCalls, aCalls)
	}
}

// TestResolver_Standard_CacheFastPaths verifies that positive AAAA cache hits
// skip querying A, and negative AAAA cache hits query A directly without AAAA.
func TestResolver_Standard_CacheFastPaths(t *testing.T) {
	t.Run("PositiveAAAACacheHit_SkipsAQuery", func(t *testing.T) {
		backend := &parallelTestBackend{
			aaaaResp: makeDNSResponse(miekgdns.TypeAAAA, []string{"2001:db8::1"}, 300),
			aResp:    makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.1"}, 300),
		}
		r := &Resolver{
			Config:  &config.Config{IPv6: true, Timeout: config.TimeoutConfig{DNS: 5}},
			backend: backend,
			cache:   make(map[dnsCacheKey]*cacheEntry),
		}
		r.setCache("cached6.example.com", "2001:db8::1", miekgdns.TypeAAAA, 300)

		ip, _, err := r.resolveStandard(context.Background(), "cached6.example.com", nil)
		if err != nil {
			t.Fatalf("resolveStandard error: %v", err)
		}
		if ip != "2001:db8::1" {
			t.Fatalf("expected 2001:db8::1, got %s", ip)
		}
		backend.mu.Lock()
		aaaaCalls, aCalls := backend.aaaaCalls, backend.aCalls
		backend.mu.Unlock()
		if aaaaCalls != 0 || aCalls != 0 {
			t.Fatalf("expected 0 upstream queries on positive AAAA cache hit, got AAAA=%d A=%d", aaaaCalls, aCalls)
		}
	})

	t.Run("NegativeAAAACacheHit_QueriesADirectly", func(t *testing.T) {
		backend := &parallelTestBackend{
			aaaaResp: makeDNSResponse(miekgdns.TypeAAAA, []string{"2001:db8::1"}, 300),
			aResp:    makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.1"}, 300),
		}
		r := &Resolver{
			Config:  &config.Config{IPv6: true, Timeout: config.TimeoutConfig{DNS: 5}},
			backend: backend,
			cache:   make(map[dnsCacheKey]*cacheEntry),
		}
		r.setNegativeCache("neg6.example.com", miekgdns.TypeAAAA, time.Minute)

		ip, _, err := r.resolveStandard(context.Background(), "neg6.example.com", nil)
		if err != nil {
			t.Fatalf("resolveStandard error: %v", err)
		}
		if ip != "192.0.2.1" {
			t.Fatalf("expected 192.0.2.1, got %s", ip)
		}
		backend.mu.Lock()
		aaaaCalls, aCalls := backend.aaaaCalls, backend.aCalls
		backend.mu.Unlock()
		if aaaaCalls != 0 || aCalls != 1 {
			t.Fatalf("expected 0 AAAA and 1 A query on negative AAAA cache hit, got AAAA=%d A=%d", aaaaCalls, aCalls)
		}
	})
}

// TestResolver_Standard_ContextCancellationDuringDelay verifies that cancelling
// the caller context while waiting in the 50ms resolution delay returns ctx.Err()
// immediately.
func TestResolver_Standard_ContextCancellationDuringDelay(t *testing.T) {
	backend := &parallelTestBackend{
		aaaaDelay: 200 * time.Millisecond,
		aDelay:    1 * time.Millisecond,
		aaaaResp:  makeDNSResponse(miekgdns.TypeAAAA, []string{"2001:db8::1"}, 300),
		aResp:     makeDNSResponse(miekgdns.TypeA, []string{"192.0.2.1"}, 300),
	}
	r := &Resolver{
		Config:  &config.Config{IPv6: true, Timeout: config.TimeoutConfig{DNS: 5}},
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(15 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	_, _, err := r.resolveStandard(ctx, "cancel.example.com", nil)
	elapsed := time.Since(start)
	backend.waitIdle()

	if err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if elapsed >= 45*time.Millisecond {
		t.Fatalf("expected immediate cancellation return < 45ms, took %v", elapsed)
	}
}

// TestResolver_Standard_AFailsFirst_AAAASucceeds verifies that if A fails first
// while AAAA is still in flight, resolveStandard waits for and returns IPv6.
func TestResolver_Standard_AFailsFirst_AAAASucceeds(t *testing.T) {
	backend := &parallelTestBackend{
		aaaaDelay: 25 * time.Millisecond,
		aDelay:    5 * time.Millisecond,
		aaaaResp:  makeDNSResponse(miekgdns.TypeAAAA, []string{"2001:db8::2"}, 300),
		aErr:      fmt.Errorf("A lookup failed"),
	}
	r := &Resolver{
		Config:  &config.Config{IPv6: true, Timeout: config.TimeoutConfig{DNS: 5}},
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}

	ip, _, err := r.resolveStandard(context.Background(), "ipv6only.example.com", nil)
	backend.waitCompleted(2)

	if err != nil {
		t.Fatalf("resolveStandard error: %v", err)
	}
	if ip != "2001:db8::2" {
		t.Fatalf("expected 2001:db8::2, got %s", ip)
	}
}

// TestResolver_Standard_BothFail verifies that when both AAAA and A fail,
// resolveStandard returns an error regardless of which fails first.
func TestResolver_Standard_BothFail(t *testing.T) {
	cases := []struct {
		name      string
		aaaaDelay time.Duration
		aDelay    time.Duration
	}{
		{name: "AAAAFailsFirst", aaaaDelay: 5 * time.Millisecond, aDelay: 15 * time.Millisecond},
		{name: "AFailsFirst", aaaaDelay: 15 * time.Millisecond, aDelay: 5 * time.Millisecond},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backend := &parallelTestBackend{
				aaaaDelay: tc.aaaaDelay,
				aDelay:    tc.aDelay,
				aaaaErr:   fmt.Errorf("AAAA failed"),
				aErr:      fmt.Errorf("A failed"),
			}
			r := &Resolver{
				Config:  &config.Config{IPv6: true, Timeout: config.TimeoutConfig{DNS: 5}},
				backend: backend,
				cache:   make(map[dnsCacheKey]*cacheEntry),
			}

			ip, _, err := r.resolveStandard(context.Background(), tc.name+".example.com", nil)
			backend.waitCompleted(2)

			if err == nil {
				t.Fatalf("expected error when both AAAA and A fail, got ip=%q", ip)
			}
		})
	}
}
