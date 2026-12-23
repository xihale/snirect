package diag

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/xihale/snirect/internal/config"
	coredns "github.com/xihale/snirect/internal/dns"
)

// upstreamScheme returns a normalized protocol label for a nameserver entry.
func upstreamScheme(addr string) string {
	lower := strings.ToLower(strings.TrimSpace(addr))
	switch {
	case strings.HasPrefix(lower, "https://"):
		return "doh"
	case strings.HasPrefix(lower, "tls://"):
		return "dot"
	case strings.HasPrefix(lower, "tcp://"):
		return "tcp"
	case strings.HasPrefix(lower, "quic://"):
		return "doq"
	default:
		return "udp"
	}
}

// ProbeUpstream tests a single DNS upstream (DoH, DoT, TCP, or UDP) using the
// shared internal/dns resolver stack. It respects opts.Dialer (e.g. Android
// VpnService.protect) and opts.DNSTimeout.
func ProbeUpstream(ctx context.Context, upstream string, bootstrapDNS []string, opts Options) DNSProbeResult {
	upstream = strings.TrimSpace(upstream)
	res := DNSProbeResult{
		Upstream: upstream,
		Scheme:   upstreamScheme(upstream),
	}
	if upstream == "" {
		res.Category = CategoryInvalidInput
		res.Error = "empty upstream address"
		res.Hint = "Provide a valid DoH (https://), DoT (tls://), TCP (tcp://), or UDP DNS address."
		return res
	}

	timeout := opts.dnsTimeout()
	timeoutSec := int(timeout / time.Second)
	if timeoutSec <= 0 {
		timeoutSec = 1
	}

	probeCfg := &config.Config{
		DNS: config.DNSConfig{
			Nameserver:   []string{upstream},
			BootstrapDNS: append([]string(nil), bootstrapDNS...),
		},
		Timeout: config.TimeoutConfig{
			DNS: timeoutSec,
		},
	}

	var resolverOpts []coredns.ResolverOption
	if opts.Dialer != nil {
		resolverOpts = append(resolverOpts, coredns.WithDialer(opts.Dialer))
	}

	resolver := coredns.NewResolver(probeCfg, nil, resolverOpts...)
	defer func() { _ = resolver.Close() }()

	if resolver.Backend() == nil {
		res.Category = CategoryInvalidInput
		res.Error = "failed to parse DNS upstream"
		res.Hint = "Check the upstream URL or host:port syntax."
		return res
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	ips, _, err := resolver.ResolveUpstreamOnly(probeCtx, opts.probeHost())
	res.DurationMs = time.Since(start).Milliseconds()

	if err != nil {
		res.Category, res.Hint = classifyDNSError(err)
		res.Error = err.Error()
		return res
	}

	res.OK = true
	res.Addresses = ips
	return res
}

// ProbeDNS probes every configured nameserver in cfg.DNS.Nameserver concurrently
// while preserving the configured order in the returned summary.
func ProbeDNS(ctx context.Context, cfg *config.Config, opts Options) DNSProbeSummary {
	summary := DNSProbeSummary{
		ProbeHost: opts.probeHost(),
		Results:   []DNSProbeResult{},
	}
	if cfg == nil || len(cfg.DNS.Nameserver) == 0 {
		return summary
	}

	results := make([]DNSProbeResult, len(cfg.DNS.Nameserver))
	var wg sync.WaitGroup
	wg.Add(len(cfg.DNS.Nameserver))
	for i, ns := range cfg.DNS.Nameserver {
		go func(idx int, server string) {
			defer wg.Done()
			results[idx] = ProbeUpstream(ctx, server, cfg.DNS.BootstrapDNS, opts)
		}(i, ns)
	}
	wg.Wait()

	anyOK := false
	for _, r := range results {
		if r.OK {
			anyOK = true
			break
		}
	}
	summary.OK = anyOK
	summary.Results = results
	return summary
}
