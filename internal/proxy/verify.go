package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/xihale/snirect/internal/logger"
	"github.com/xihale/snirect/internal/rules"

	"golang.org/x/net/publicsuffix"
)

// minChainLength is the required number of certificates in the upstream
// chain including the leaf (2 = leaf + issuer; a bare self-signed leaf fails).
const minChainLength = 2

// TLSConnection is the minimal interface needed for certificate verification.
type TLSConnection interface {
	ConnectionState() tls.ConnectionState
}

// MatchHostname verifies that the certificate matches the given hostname.
func MatchHostname(cert *x509.Certificate, hostname string, policy rules.CertPolicy) bool {
	// 1. Strict Check (Standard Library)
	err := cert.VerifyHostname(hostname)
	if err == nil {
		return true
	}

	// If policy is strict, we fail if VerifyHostname failed
	if policy.Strict {
		return false
	}

	return looselyMatch(cert, hostname)
}

func looselyMatch(cert *x509.Certificate, hostname string) bool {
	hostETLD1, err := publicsuffix.EffectiveTLDPlusOne(hostname)
	if err != nil {
		logger.Upstream().Debug("failed to get eTLD+1 for host", "host", hostname, "error", err)
		return false
	}

	// Check SANs
	for _, dnsName := range cert.DNSNames {
		certETLD1, err := publicsuffix.EffectiveTLDPlusOne(dnsName)
		if err != nil {
			continue
		}
		if hostETLD1 == certETLD1 {
			return true
		}
	}

	// Check CommonName
	if len(cert.DNSNames) == 0 && cert.Subject.CommonName != "" {
		certETLD1, err := publicsuffix.EffectiveTLDPlusOne(cert.Subject.CommonName)
		if err == nil && hostETLD1 == certETLD1 {
			return true
		}
	}

	return false
}

// VerifyCert verifies a TLS connection's certificate against the given host
// and policy. This is the shared verification logic used by both proxy and
// upstream client. The checks are fixed, not configurable: chain to a trusted
// root, serverAuth EKU, time validity, then hostname match.
// ignoreExpiry skips certificate time validity checks when true.
func VerifyCert(conn TLSConnection, host, targetSNI string, policy rules.CertPolicy, ignoreExpiry bool) bool {
	return verifyConnCert(conn, host, targetSNI, policy, ignoreExpiry, nil)
}

// verifyConnCert is VerifyCert with an injectable root pool for tests; nil
// means the system root store.
func verifyConnCert(conn TLSConnection, host, targetSNI string, policy rules.CertPolicy, ignoreExpiry bool, roots *x509.CertPool) bool {
	return verifyConnCertWithCache(conn, host, targetSNI, policy, ignoreExpiry, roots, nil)
}

// verifyConnCertWithCache verifies the connection's certificate chain and
// hostname, optionally reusing positive verification results from cache.
func verifyConnCertWithCache(conn TLSConnection, host, targetSNI string, policy rules.CertPolicy, ignoreExpiry bool, roots *x509.CertPool, cache *certVerifyCache) bool {
	return verifyConnCertCached(conn, host, targetSNI, policy, ignoreExpiry, roots, cache, verifyCertificateChain)
}

func verifyConnCertCached(
	conn TLSConnection,
	host, targetSNI string,
	policy rules.CertPolicy,
	ignoreExpiry bool,
	roots *x509.CertPool,
	cache *certVerifyCache,
	chainVerifier func(*x509.Certificate, tls.ConnectionState, *x509.CertPool, bool) error,
) bool {
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		logger.Upstream().Warn("upstream sent no certificates", "host", host)
		return false
	}
	leaf := state.PeerCertificates[0]

	// 1. Policy disabled: skip all verification. This is an expected, configured
	// state (e.g. bypass mode) on every intercepted host, so DEBUG not WARN to
	// avoid per-connection spam.
	if !policy.Enabled {
		logger.Upstream().Debug("certificate verification disabled by policy", "host", host)
		return true
	}

	// 2. Time validity check
	if !ignoreExpiry {
		now := time.Now()
		if now.Before(leaf.NotBefore) {
			logger.Upstream().Warn("certificate not valid yet", "host", host, "not_before", leaf.NotBefore.Format(time.RFC3339))
			return false
		}
		if now.After(leaf.NotAfter) {
			logger.Upstream().Warn("certificate expired", "host", host, "not_after", leaf.NotAfter.Format(time.RFC3339))
			return false
		}
	}

	// 3. EKU check
	if !hasServerAuthEKU(leaf) {
		logger.Upstream().Warn("certificate missing serverAuth EKU", "host", host)
		return false
	}

	// 4. Certificate chain validation (cached by chain digest + ignoreExpiry
	// when using the default root store; hostname and allowlist policies are
	// always evaluated in memory below).
	useCache := cache != nil && roots == nil
	var (
		cacheKey     certVerifyCacheKey
		chainTrusted bool
	)
	if useCache {
		cacheKey = makeCertVerifyCacheKey(state.PeerCertificates, ignoreExpiry)
		chainTrusted = cache.get(cacheKey)
	}
	if !chainTrusted {
		if chainVerifier == nil {
			chainVerifier = verifyCertificateChain
		}
		if err := chainVerifier(leaf, state, roots, ignoreExpiry); err != nil {
			logger.Upstream().Warn("certificate chain validation failed", "host", host, "error", err)
			return false
		}
	}

	// 5-7. Hostname / allowlist validation (always evaluated in memory so rule
	// reloads take effect immediately without flushing chain trust).
	if !matchCertHostname(leaf, host, targetSNI, policy) {
		return false
	}

	if useCache && !chainTrusted {
		cache.put(cacheKey, state.PeerCertificates)
	}
	return true
}

func matchCertHostname(leaf *x509.Certificate, host, targetSNI string, policy rules.CertPolicy) bool {
	// 5. Allowed list (highest priority hostname match)
	// Check if any certificate DNS name matches an allowed pattern.
	if len(policy.Allowed) > 0 {
		for _, allowedPattern := range policy.Allowed {
			for _, dnsName := range leaf.DNSNames {
				if rules.MatchHost(allowedPattern, dnsName) {
					logger.Upstream().Debug("certificate allowed by pattern", "host", host, "pattern", allowedPattern, "dns_name", dnsName)
					return true
				}
			}
		}
		// Also check CommonName if no SANs
		if len(leaf.DNSNames) == 0 && leaf.Subject.CommonName != "" {
			for _, allowedPattern := range policy.Allowed {
				if rules.MatchHost(allowedPattern, leaf.Subject.CommonName) {
					return true
				}
			}
		}
		logger.Upstream().Debug("certificate domains did not match allowed list", "host", host, "domains", leaf.DNSNames, "allowed", policy.Allowed)
		return false
	}

	// 6. Standard hostname verification (original host)
	if MatchHostname(leaf, host, policy) {
		return true
	}

	// 7. If SNI was altered, also check against altered SNI
	if targetSNI != "" && targetSNI != host {
		if MatchHostname(leaf, targetSNI, policy) {
			logger.Upstream().Debug("verified certificate against altered SNI", "host", host, "target_sni", targetSNI)
			return true
		}
	}

	logger.Upstream().Warn("hostname does not match certificate domains", "host", host, "target_sni", targetSNI, "domains", leaf.DNSNames)
	return false
}

// hasServerAuthEKU checks if the certificate has serverAuth extended key usage.
func hasServerAuthEKU(cert *x509.Certificate) bool {
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

// verifyCertificateChain validates the certificate chain up to a trusted root.
// If roots is nil, Go's cached system root store is used directly without cloning.
// When ignoreExpiry is true, verification uses leaf.NotBefore as the reference
// time so expired leaves still undergo CA signature and trust-anchor checks.
func verifyCertificateChain(leaf *x509.Certificate, state tls.ConnectionState, roots *x509.CertPool, ignoreExpiry bool) error {
	// Check chain length before allocating the intermediate pool.
	if len(state.PeerCertificates) < minChainLength {
		return fmt.Errorf("chain too short: %d < %d", len(state.PeerCertificates), minChainLength)
	}

	// Build intermediate pool from peer certificates (excluding leaf).
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}

	verifyTime := time.Now()
	if ignoreExpiry {
		verifyTime = leaf.NotBefore
	}

	// Build verification options (nil Roots uses Go's singleton systemRootsPool).
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CurrentTime:   verifyTime,
	}

	// Verify the chain
	if _, err := leaf.Verify(opts); err != nil {
		return fmt.Errorf("chain verification failed: %w", err)
	}

	return nil
}
