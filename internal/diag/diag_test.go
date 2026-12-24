package diag

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/xihale/snirect/internal/config"
	coredns "github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/rules"
)

func startMockUDPDNS(t *testing.T, answerIP string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	srv := &mdns.Server{
		PacketConn: pc,
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
			resp := new(mdns.Msg)
			resp.SetReply(r)
			for _, q := range r.Question {
				if q.Qtype == mdns.TypeA && answerIP != "" {
					resp.Answer = append(resp.Answer, &mdns.A{
						Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
						A:   net.ParseIP(answerIP).To4(),
					})
				}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func startBlackholeUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc.LocalAddr().String()
}

func generateSelfSignedCert(t *testing.T, dnsNames []string, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func TestProbeDNS_SuccessAndTimeout(t *testing.T) {
	goodAddr := startMockUDPDNS(t, "93.184.216.34")
	blackholeAddr := startBlackholeUDP(t)

	cfg := &config.Config{
		DNS: config.DNSConfig{
			Nameserver: []string{"udp://" + goodAddr, "udp://" + blackholeAddr},
		},
	}

	summary := ProbeDNS(context.Background(), cfg, Options{
		ProbeHost:  "www.example.com",
		DNSTimeout: 400 * time.Millisecond,
	})

	if !summary.OK {
		t.Fatalf("expected summary.OK=true when at least one upstream succeeds: %+v", summary)
	}
	if len(summary.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(summary.Results))
	}

	if !summary.Results[0].OK {
		t.Fatalf("expected first upstream OK, got %+v", summary.Results[0])
	}
	if summary.Results[0].Scheme != "udp" || len(summary.Results[0].Addresses) == 0 || summary.Results[0].Addresses[0] != "93.184.216.34" {
		t.Fatalf("unexpected first upstream result: %+v", summary.Results[0])
	}

	if summary.Results[1].OK {
		t.Fatalf("expected blackhole upstream to fail, got %+v", summary.Results[1])
	}
	if summary.Results[1].Category != CategoryDNSTimeout {
		t.Fatalf("expected category %q, got %q (err=%s)", CategoryDNSTimeout, summary.Results[1].Category, summary.Results[1].Error)
	}
	if summary.Results[1].Hint == "" {
		t.Fatalf("expected non-empty fix hint on timeout")
	}
}

func TestTestHost_FullPassAndSNIRewrite(t *testing.T) {
	cert := generateSelfSignedCert(t, []string{"altered.example.test"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	var (
		mu          sync.Mutex
		observedSNI string
	)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			observedSNI = hello.ServerName
			mu.Unlock()
			return nil, nil
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	dnsAddr := startMockUDPDNS(t, "127.0.0.1")

	cfg := &config.Config{
		CheckHostname: "off", // Allow self-signed test cert to pass VerifyCert
		DNS: config.DNSConfig{
			Nameserver: []string{"udp://" + dnsAddr},
		},
	}
	r := &rules.Rules{
		AlterHostname: map[string]string{
			"blocked.example.test": "altered.example.test",
		},
	}

	res := TestHost(context.Background(), "blocked.example.test:"+port, cfg, r, Options{
		DNSTimeout:  2 * time.Second,
		DialTimeout: 2 * time.Second,
		TLSTimeout:  2 * time.Second,
	})

	if !res.OK {
		t.Fatalf("expected TestHost OK, got %+v", res)
	}
	if res.SNIAction != "altered" || res.EffectiveSNI != "altered.example.test" {
		t.Fatalf("unexpected SNI fields: action=%q sni=%q", res.SNIAction, res.EffectiveSNI)
	}
	if res.ResolvedIP != "127.0.0.1" {
		t.Fatalf("expected resolved IP 127.0.0.1, got %q", res.ResolvedIP)
	}
	if len(res.Stages) != 4 {
		t.Fatalf("expected 4 stages, got %d", len(res.Stages))
	}
	for _, st := range res.Stages {
		if !st.OK {
			t.Fatalf("expected stage %s OK, got %+v", st.Name, st)
		}
	}

	mu.Lock()
	gotSNI := observedSNI
	mu.Unlock()
	if gotSNI != "altered.example.test" {
		t.Fatalf("expected TLS server to observe altered SNI %q, got %q", "altered.example.test", gotSNI)
	}
}

func TestTestHost_SinkholeIP(t *testing.T) {
	dnsAddr := startMockUDPDNS(t, "0.0.0.0")
	cfg := &config.Config{
		DNS: config.DNSConfig{Nameserver: []string{"udp://" + dnsAddr}},
	}
	res := TestHost(context.Background(), "sinkholed.example.test", cfg, &rules.Rules{}, Options{
		DNSTimeout: 2 * time.Second,
	})
	if res.OK {
		t.Fatalf("expected failure for sinkhole IP")
	}
	if res.Stages[1].Category != CategorySinkholeIP {
		t.Fatalf("expected stage 2 category %q, got %q", CategorySinkholeIP, res.Stages[1].Category)
	}
	if !res.Stages[2].Skipped || !res.Stages[3].Skipped {
		t.Fatalf("expected TLS and Cert stages to be skipped on sinkhole IP")
	}
}

func TestTestHost_TLSAbortAndCertFailures(t *testing.T) {
	// 1. Immediate TCP close during TLS handshake -> tls_handshake_abort
	abortLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = abortLn.Close() }()
	go func() {
		for {
			c, err := abortLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, abortPort, _ := net.SplitHostPort(abortLn.Addr().String())
	dnsAddr := startMockUDPDNS(t, "127.0.0.1")
	cfg := &config.Config{
		CheckHostname: "strict",
		DNS:           config.DNSConfig{Nameserver: []string{"udp://" + dnsAddr}},
	}

	abortRes := TestHost(context.Background(), "abort.example.test:"+abortPort, cfg, &rules.Rules{}, Options{
		DNSTimeout:  2 * time.Second,
		DialTimeout: 2 * time.Second,
		TLSTimeout:  2 * time.Second,
	})
	if abortRes.OK {
		t.Fatalf("expected abortRes to fail")
	}
	if abortRes.Stages[2].Category != CategoryTLSHandshakeAbort {
		t.Fatalf("expected %q, got %q (err=%s)", CategoryTLSHandshakeAbort, abortRes.Stages[2].Category, abortRes.Stages[2].Error)
	}

	// 2. Expired certificate -> cert_expired
	expiredCert := generateSelfSignedCert(t, []string{"expired.example.test"}, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	expLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{expiredCert}})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer func() { _ = expLn.Close() }()
	go func() {
		for {
			c, err := expLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	_, expPort, _ := net.SplitHostPort(expLn.Addr().String())

	expRes := TestHost(context.Background(), "expired.example.test:"+expPort, cfg, &rules.Rules{}, Options{
		DNSTimeout:  2 * time.Second,
		DialTimeout: 2 * time.Second,
		TLSTimeout:  2 * time.Second,
	})
	if expRes.OK {
		t.Fatalf("expected expired cert test to fail")
	}
	if expRes.Stages[3].Category != CategoryCertExpired {
		t.Fatalf("expected %q, got %q (err=%s)", CategoryCertExpired, expRes.Stages[3].Category, expRes.Stages[3].Error)
	}
}

func TestReportSanitization(t *testing.T) {
	homeDir, _ := os.UserHomeDir()
	rawLogs := []string{
		"2026-01-01 [INFO] CONNECT secret-bank.example.com:443 host=secret-bank.example.com",
		"2026-01-01 [DEBUG] header X-Snirect-Token: deadbeef1234567890",
		"2026-01-01 [WARN] loading key from /home/alice/snirect/ca.key and C:\\Users\\bob\\snirect.log",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA123456\n-----END RSA PRIVATE KEY-----",
		"2026-01-01 [INFO] fetched https://private.example.org/account?token=xyz",
	}
	if homeDir != "" {
		rawLogs = append(rawLogs, "2026-01-01 [INFO] config path "+homeDir+"/.config/snirect/config.toml")
	}

	precomputedDNS := DNSProbeSummary{
		ProbeHost: DefaultProbeHost,
		OK:        true,
		Results: []DNSProbeResult{
			{Upstream: "https://dns.alidns.com/dns-query", Scheme: "doh", OK: true, DurationMs: 42, Addresses: []string{"93.184.216.34"}},
		},
	}

	report := GenerateReport(context.Background(), ReportInput{
		AppVersion: "1.2.3",
		Config: &config.Config{
			CheckHostname: "loose",
			IPv6:          true,
			ECS:           "203.0.113.0/24",
			DNS: config.DNSConfig{
				Nameserver:   []string{"https://dns.alidns.com/dns-query"},
				BootstrapDNS: []string{"tls://223.5.5.5"},
			},
			Server: config.ServerConfig{Address: "127.0.0.1", Port: 7654},
		},
		Trust: TrustSummary{
			CertExists: true,
			Status:     "installed",
		},
		DNSProbes:  &precomputedDNS,
		RecentLogs: rawLogs,
	}, Options{})

	textOut := FormatReportText(report)
	jsonOut, err := FormatReportJSON(report)
	if err != nil {
		t.Fatalf("FormatReportJSON: %v", err)
	}

	// Verify JSON is valid.
	var decoded DiagnosticReport
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("unmarshal report JSON: %v", err)
	}

	forbidden := []string{
		"deadbeef1234567890",
		"MIIEpAIBAAKCAQEA123456",
		"secret-bank.example.com",
		"private.example.org",
		"/home/alice",
		`C:\Users\bob`,
		"203.0.113.0/24",
	}
	if homeDir != "" && homeDir != "/" && homeDir != "/root" {
		forbidden = append(forbidden, homeDir)
	}

	for _, secret := range forbidden {
		if strings.Contains(textOut, secret) {
			t.Errorf("text report leaked forbidden string %q:\n%s", secret, textOut)
		}
		if strings.Contains(jsonOut, secret) {
			t.Errorf("JSON report leaked forbidden string %q:\n%s", secret, jsonOut)
		}
	}

	// Verify expected non-secret metadata is present.
	if !strings.Contains(textOut, "https://dns.alidns.com/dns-query") {
		t.Errorf("expected configured nameserver in report")
	}
	if !strings.Contains(textOut, "[REDACTED PRIVATE KEY]") {
		t.Errorf("expected private key redaction marker in report")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func assertNoAutoECSGoroutines(t *testing.T) {
	t.Helper()
	buf := make([]byte, 1<<16)
	n := runtime.Stack(buf, true)
	stack := string(buf[:n])
	if strings.Contains(stack, "initAutoECS") || strings.Contains(stack, "detectPublicIP") {
		t.Fatalf("unexpected leaked Auto-ECS goroutine in stack dump")
	}
}

func TestTestHost_LiteralAndStaticRuleIPSkipResolverAndAutoECS(t *testing.T) {
	var httpCount atomic.Int32
	origTransport := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		httpCount.Add(1)
		return nil, errors.New("unexpected external HTTP request")
	})
	t.Cleanup(func() { http.DefaultTransport = origTransport })

	var resolverCount atomic.Int32
	origNewResolver := newResolverFn
	newResolverFn = func(cfg *config.Config, r *rules.Rules, opts ...coredns.ResolverOption) *coredns.Resolver {
		resolverCount.Add(1)
		return origNewResolver(cfg, r, opts...)
	}
	t.Cleanup(func() { newResolverFn = origNewResolver })

	cfg := &config.Config{ECS: "auto"}

	// 1. Literal IP target
	litRes := TestHost(context.Background(), "127.0.0.1:1", cfg, &rules.Rules{}, Options{
		DNSTimeout:  time.Second,
		DialTimeout: 200 * time.Millisecond,
		TLSTimeout:  200 * time.Millisecond,
	})
	if litRes.ResolvedIP != "127.0.0.1" || litRes.DNSSource != "literal" {
		t.Fatalf("unexpected literal IP DNS result: ip=%q source=%q", litRes.ResolvedIP, litRes.DNSSource)
	}

	// 2. Static rule IP target
	r := &rules.Rules{
		Hosts: map[string]string{"static.example.test": "127.0.0.1"},
	}
	ruleRes := TestHost(context.Background(), "static.example.test:1", cfg, r, Options{
		DNSTimeout:  time.Second,
		DialTimeout: 200 * time.Millisecond,
		TLSTimeout:  200 * time.Millisecond,
	})
	if ruleRes.ResolvedIP != "127.0.0.1" || ruleRes.DNSSource != "rule" {
		t.Fatalf("unexpected rule IP DNS result: ip=%q source=%q", ruleRes.ResolvedIP, ruleRes.DNSSource)
	}

	time.Sleep(25 * time.Millisecond)

	if got := resolverCount.Load(); got != 0 {
		t.Fatalf("expected 0 resolvers created for literal/static rule IPs, got %d", got)
	}
	if got := httpCount.Load(); got != 0 {
		t.Fatalf("expected 0 Auto-ECS HTTP requests, got %d", got)
	}
	assertNoAutoECSGoroutines(t)
}

func TestTestHost_HostnameDisablesAutoECS(t *testing.T) {
	var httpCount atomic.Int32
	origTransport := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		httpCount.Add(1)
		return nil, errors.New("unexpected external HTTP request")
	})
	t.Cleanup(func() { http.DefaultTransport = origTransport })

	dnsAddr := startMockUDPDNS(t, "127.0.0.1")
	cfg := &config.Config{
		ECS: "auto",
		DNS: config.DNSConfig{
			Nameserver: []string{"udp://" + dnsAddr},
		},
	}

	res := TestHost(context.Background(), "autoecs.example.test:1", cfg, &rules.Rules{}, Options{
		DNSTimeout:  2 * time.Second,
		DialTimeout: 200 * time.Millisecond,
		TLSTimeout:  200 * time.Millisecond,
	})
	if res.ResolvedIP != "127.0.0.1" {
		t.Fatalf("expected resolved IP 127.0.0.1, got %q (stages=%+v)", res.ResolvedIP, res.Stages)
	}

	time.Sleep(25 * time.Millisecond)

	if got := httpCount.Load(); got != 0 {
		t.Fatalf("expected 0 Auto-ECS HTTP requests for hostname TestHost, got %d", got)
	}
	assertNoAutoECSGoroutines(t)
}

func TestTestHost_ReusesSuppliedResolver(t *testing.T) {
	dnsAddr := startMockUDPDNS(t, "127.0.0.1")
	cfg := &config.Config{
		ECS: "auto",
		DNS: config.DNSConfig{
			Nameserver: []string{"udp://" + dnsAddr},
		},
	}

	supplied := coredns.NewResolver(cfg, &rules.Rules{}, coredns.WithDisableAutoECS())
	defer func() { _ = supplied.Close() }()

	var resolverCount atomic.Int32
	origNewResolver := newResolverFn
	newResolverFn = func(cfg *config.Config, r *rules.Rules, opts ...coredns.ResolverOption) *coredns.Resolver {
		resolverCount.Add(1)
		return origNewResolver(cfg, r, opts...)
	}
	t.Cleanup(func() { newResolverFn = origNewResolver })

	res := TestHost(context.Background(), "reused.example.test:1", cfg, &rules.Rules{}, Options{
		Resolver:    supplied,
		DNSTimeout:  2 * time.Second,
		DialTimeout: 200 * time.Millisecond,
		TLSTimeout:  200 * time.Millisecond,
	})
	if res.ResolvedIP != "127.0.0.1" {
		t.Fatalf("expected resolved IP 127.0.0.1, got %q", res.ResolvedIP)
	}
	if got := resolverCount.Load(); got != 0 {
		t.Fatalf("expected TestHost to reuse supplied resolver without creating a new one, got %d", got)
	}
}
