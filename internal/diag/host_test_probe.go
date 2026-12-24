package diag

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/xihale/snirect/internal/config"
	coredns "github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"
)

// ParseHostTarget normalizes a user-supplied host, host:port, or URL into a
// clean hostname and TCP port string.
func ParseHostTarget(raw string, defaultPort string) (string, string, error) {
	if defaultPort == "" {
		defaultPort = "443"
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("empty host")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return "", "", fmt.Errorf("invalid URL or host %q", raw)
		}
		s = u.Host
	} else if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}

	var host string
	port := defaultPort
	if h, p, err := net.SplitHostPort(s); err == nil {
		host = h
		if p != "" {
			pn, perr := strconv.Atoi(p)
			if perr != nil || pn < 1 || pn > 65535 {
				return "", "", fmt.Errorf("invalid port %q", p)
			}
			port = p
		}
	} else {
		host = strings.Trim(s, "[]")
	}

	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return "", "", fmt.Errorf("empty hostname in %q", raw)
	}
	return host, port, nil
}

func formatCertPolicy(pol rules.CertPolicy) string {
	switch {
	case !pol.Enabled:
		return "off"
	case len(pol.Allowed) > 0:
		return "allow(" + strings.Join(pol.Allowed, ", ") + ")"
	case pol.Strict:
		return "strict"
	default:
		return "loose"
	}
}

func formatTLSVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// newResolverFn is overridden in unit tests to observe resolver construction.
var newResolverFn = coredns.NewResolver

func parseIPLiteral(s string) net.IP {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		s = s[1 : len(s)-1]
	}
	return net.ParseIP(s)
}

// TestHost runs a 4-stage connectivity probe for host:
//  1. rules: evaluate active layered Snirect routing, SNI, exclusion, and cert verification rules.
//  2. dns: resolve host via configured internal/dns.Resolver (respecting opts.Dialer).
//  3. tls: dial TCP (directly or through configured upstream proxy) and perform a TLS handshake using the effective SNI.
//  4. cert: verify the peer certificate via internal/proxy.VerifyCert.
func TestHost(ctx context.Context, rawHost string, cfg *config.Config, r *rules.Rules, opts Options) HostTestResult {
	totalStart := time.Now()
	host, port, parseErr := ParseHostTarget(rawHost, "443")

	res := HostTestResult{
		Host:   host,
		Port:   port,
		Stages: make([]StageResult, 0, 4),
	}
	if parseErr != nil {
		res.Host = strings.TrimSpace(rawHost)
		res.Port = "443"
		res.Stages = []StageResult{
			{
				Name:     StageRules,
				OK:       false,
				Category: CategoryInvalidInput,
				Error:    parseErr.Error(),
				Hint:     "Provide a valid hostname such as example.com or example.com:443.",
			},
			{Name: StageDNS, Skipped: true},
			{Name: StageTLS, Skipped: true},
			{Name: StageCert, Skipped: true},
		}
		res.TotalDurationMs = time.Since(totalStart).Milliseconds()
		return res
	}

	if cfg == nil {
		cfgCopy := config.PreparsedDefaultConfig
		cfg = &cfgCopy
	}
	if r == nil {
		loaded, err := rules.LoadRules()
		if err == nil {
			r = loaded
		} else {
			r = &rules.Rules{}
		}
	}

	// --- Stage 1: Rules evaluation ---
	s1Start := time.Now()
	match := r.Inspect(host)

	var (
		ruleHost     string
		hasRuleHost  bool
		effectiveSNI = host
		sniAction    = "unchanged"
		policy       = cfg.CheckHostnamePolicy()
		ignoreExpiry bool
	)

	if match.Excluded {
		res.Excluded = true
		res.ExcludePattern = match.ExcludePattern
		res.RuleLayer = string(rules.LayerExcluded)
	} else {
		if match.IP.Matched {
			ruleHost = match.IP.Value
			hasRuleHost = true
			res.RuleHost = ruleHost
		}
		// Effective SNI matches internal/proxy/proxy.go determineSNI(host, clientSNI).
		if match.SNI.Matched {
			effectiveSNI = match.SNI.Value
			if match.SNI.Value == "" {
				sniAction = "stripped"
			} else if match.SNI.Value != host {
				sniAction = "altered"
			}
		}
		if match.CertVerify.Matched {
			policy = match.CertVerify.Value
		}
		if match.IgnoreExpiry.Matched {
			ignoreExpiry = match.IgnoreExpiry.Value
		}
		if match.WinningLayer != "" {
			res.RuleLayer = string(match.WinningLayer)
		}
	}

	res.EffectiveSNI = effectiveSNI
	res.SNIAction = sniAction
	res.CertPolicy = formatCertPolicy(policy)
	res.IgnoreExpiry = ignoreExpiry

	sniDesc := effectiveSNI
	if sniAction == "stripped" {
		sniDesc = "<stripped>"
	}
	var ruleDetail string
	if res.Excluded {
		ruleDetail = fmt.Sprintf("excluded (pattern=%s), SNI=%s (%s), cert_verify=%s", res.ExcludePattern, sniDesc, sniAction, res.CertPolicy)
	} else {
		ruleDetail = fmt.Sprintf("SNI=%s (%s), cert_verify=%s", sniDesc, sniAction, res.CertPolicy)
		if hasRuleHost && ruleHost != "" {
			ruleDetail = fmt.Sprintf("host_rule=%s, %s", ruleHost, ruleDetail)
		}
		if res.RuleLayer != "" {
			ruleDetail += fmt.Sprintf(", layer=%s", res.RuleLayer)
		}
	}
	res.Stages = append(res.Stages, StageResult{
		Name:       StageRules,
		OK:         true,
		DurationMs: time.Since(s1Start).Milliseconds(),
		Detail:     ruleDetail,
	})

	// --- Stage 2: DNS resolution via configured internal/dns.Resolver ---
	s2Start := time.Now()
	dnsTarget := host
	if hasRuleHost && ruleHost != "" {
		dnsTarget = ruleHost
	}

	var resolvedIP string
	var dnsSource string
	var dnsErr error

	if ip := parseIPLiteral(dnsTarget); ip != nil {
		resolvedIP = ip.String()
		if hasRuleHost {
			dnsSource = "rule"
		} else {
			dnsSource = "literal"
		}
	} else {
		dnsTimeout := opts.dnsTimeout()
		resolver := opts.Resolver
		if resolver == nil {
			dnsCfg := *cfg
			dnsTimeoutSec := int(dnsTimeout / time.Second)
			if dnsTimeoutSec <= 0 {
				dnsTimeoutSec = 1
			}
			dnsCfg.Timeout.DNS = dnsTimeoutSec

			resolverOpts := []coredns.ResolverOption{coredns.WithDisableAutoECS()}
			if opts.Dialer != nil {
				resolverOpts = append(resolverOpts, coredns.WithDialer(opts.Dialer))
			}
			resolver = newResolverFn(&dnsCfg, r, resolverOpts...)
			defer func() { _ = resolver.Close() }()
		}

		dnsCtx, dnsCancel := context.WithTimeout(ctx, dnsTimeout)
		if resolver.Backend() != nil {
			ips, upstream, err := resolver.ResolveUpstreamOnly(dnsCtx, dnsTarget)
			if err != nil {
				dnsErr = err
			} else if len(ips) > 0 {
				resolvedIP = ips[0]
				dnsSource = "upstream:" + upstream
			} else {
				dnsErr = fmt.Errorf("no DNS records returned for %s", dnsTarget)
			}
		} else {
			ip, err := resolver.Resolve(dnsCtx, host, nil)
			if err != nil {
				dnsErr = err
			} else {
				resolvedIP = ip
				dnsSource = "system"
			}
		}
		dnsCancel()
	}

	s2Dur := time.Since(s2Start).Milliseconds()
	if dnsErr != nil {
		cat, hint := classifyDNSError(dnsErr)
		res.Stages = append(res.Stages,
			StageResult{
				Name:       StageDNS,
				OK:         false,
				DurationMs: s2Dur,
				Category:   cat,
				Error:      dnsErr.Error(),
				Hint:       hint,
			},
			StageResult{Name: StageTLS, Skipped: true},
			StageResult{Name: StageCert, Skipped: true},
		)
		res.TotalDurationMs = time.Since(totalStart).Milliseconds()
		return res
	}

	res.ResolvedIP = resolvedIP
	res.DNSSource = dnsSource

	if isSinkholeIP(resolvedIP) {
		res.Stages = append(res.Stages,
			StageResult{
				Name:       StageDNS,
				OK:         false,
				DurationMs: s2Dur,
				Category:   CategorySinkholeIP,
				Detail:     fmt.Sprintf("%s (%s)", resolvedIP, dnsSource),
				Error:      fmt.Sprintf("resolved to sinkhole IP %s", resolvedIP),
				Hint:       "DNS returned an unspecified sinkhole address (0.0.0.0 or ::). Switch to an unfiltered DoH/DoT upstream.",
			},
			StageResult{Name: StageTLS, Skipped: true},
			StageResult{Name: StageCert, Skipped: true},
		)
		res.TotalDurationMs = time.Since(totalStart).Milliseconds()
		return res
	}

	res.Stages = append(res.Stages, StageResult{
		Name:       StageDNS,
		OK:         true,
		DurationMs: s2Dur,
		Detail:     fmt.Sprintf("%s (%s)", resolvedIP, dnsSource),
	})

	// --- Stage 3: TCP dial (direct or via upstream proxy) + TLS handshake with effective SNI ---
	s3Start := time.Now()
	remoteAddr := net.JoinHostPort(resolvedIP, port)
	dialTimeout := opts.dialTimeout()
	baseDialer := opts.Dialer
	if baseDialer == nil {
		baseDialer = &net.Dialer{Timeout: dialTimeout}
	}

	outboundRoute := "direct"
	if cfg.Server.Upstream.Enabled() {
		if redacted := cfg.Server.Upstream.RedactedURL(); redacted != "" {
			outboundRoute = "upstream:" + redacted
		} else {
			outboundRoute = "upstream:<invalid>"
		}
	}
	res.OutboundRoute = outboundRoute

	dialCtx, dialCancel := context.WithTimeout(ctx, dialTimeout)
	netConn, dialErr := proxy.DialOutbound(dialCtx, baseDialer, cfg.Server.Upstream, remoteAddr, dialTimeout)
	dialCancel()
	if dialErr != nil {
		cat, hint := classifyTCPError(dialErr)
		detail := fmt.Sprintf("dial %s", remoteAddr)
		if cfg.Server.Upstream.Enabled() {
			detail = fmt.Sprintf("dial %s via %s", remoteAddr, outboundRoute)
		}
		res.Stages = append(res.Stages,
			StageResult{
				Name:       StageTLS,
				OK:         false,
				DurationMs: time.Since(s3Start).Milliseconds(),
				Category:   cat,
				Detail:     detail,
				Error:      SanitizeText(dialErr.Error()),
				Hint:       hint,
			},
			StageResult{Name: StageCert, Skipped: true},
		)
		res.TotalDurationMs = time.Since(totalStart).Milliseconds()
		return res
	}

	tlsConn := tls.Client(netConn, &tls.Config{
		ServerName:         effectiveSNI,
		InsecureSkipVerify: true, // Verified in Stage 4 via proxy.VerifyCert
		NextProtos:         []string{"h2", "http/1.1"},
	})
	defer func() { _ = tlsConn.Close() }()

	tlsCtx, tlsCancel := context.WithTimeout(ctx, opts.tlsTimeout())
	hsErr := tlsConn.HandshakeContext(tlsCtx)
	tlsCancel()
	s3Dur := time.Since(s3Start).Milliseconds()
	if hsErr != nil {
		cat, hint := classifyTLSError(hsErr)
		detail := fmt.Sprintf("addr=%s sni=%s", remoteAddr, sniDesc)
		if cfg.Server.Upstream.Enabled() {
			detail += " route=" + outboundRoute
		}
		res.Stages = append(res.Stages,
			StageResult{
				Name:       StageTLS,
				OK:         false,
				DurationMs: s3Dur,
				Category:   cat,
				Detail:     detail,
				Error:      SanitizeText(hsErr.Error()),
				Hint:       hint,
			},
			StageResult{Name: StageCert, Skipped: true},
		)
		res.TotalDurationMs = time.Since(totalStart).Milliseconds()
		return res
	}

	state := tlsConn.ConnectionState()
	res.TLSVersion = formatTLSVersion(state.Version)
	res.ALPN = state.NegotiatedProtocol
	tlsDetail := fmt.Sprintf("%s, sni=%s", res.TLSVersion, sniDesc)
	if res.ALPN != "" {
		tlsDetail += ", alpn=" + res.ALPN
	}
	if cfg.Server.Upstream.Enabled() {
		tlsDetail += ", route=" + outboundRoute
	}
	res.Stages = append(res.Stages, StageResult{
		Name:       StageTLS,
		OK:         true,
		DurationMs: s3Dur,
		Detail:     tlsDetail,
	})

	// --- Stage 4: Certificate verification via internal/proxy.VerifyCert ---
	s4Start := time.Now()
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		res.CertSubject = leaf.Subject.CommonName
		if len(leaf.DNSNames) > 0 {
			maxSANs := len(leaf.DNSNames)
			if maxSANs > 8 {
				maxSANs = 8
			}
			res.CertSANs = append([]string(nil), leaf.DNSNames[:maxSANs]...)
		}
	}

	verified := proxy.VerifyCert(tlsConn, host, effectiveSNI, policy, ignoreExpiry)
	s4Dur := time.Since(s4Start).Milliseconds()
	if !verified {
		cat, errMsg, hint := classifyCertFailure(state.PeerCertificates, host, effectiveSNI, ignoreExpiry)
		res.Stages = append(res.Stages, StageResult{
			Name:       StageCert,
			OK:         false,
			DurationMs: s4Dur,
			Category:   cat,
			Detail:     fmt.Sprintf("policy=%s", res.CertPolicy),
			Error:      errMsg,
			Hint:       hint,
		})
		res.TotalDurationMs = time.Since(totalStart).Milliseconds()
		return res
	}

	certDetail := fmt.Sprintf("verified (policy=%s)", res.CertPolicy)
	if res.CertSubject != "" {
		certDetail += fmt.Sprintf(", CN=%s", res.CertSubject)
	}
	res.Stages = append(res.Stages, StageResult{
		Name:       StageCert,
		OK:         true,
		DurationMs: s4Dur,
		Detail:     certDetail,
	})

	res.OK = true
	res.TotalDurationMs = time.Since(totalStart).Milliseconds()
	return res
}
