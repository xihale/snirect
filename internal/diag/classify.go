package diag

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"time"
)

// isSinkholeIP reports whether rawIP is an unspecified sinkhole address (0.0.0.0 or ::).
func isSinkholeIP(rawIP string) bool {
	ip := net.ParseIP(strings.TrimSpace(rawIP))
	return ip != nil && ip.IsUnspecified()
}

// isTimeoutErr reports whether err represents a deadline exceeded or network timeout.
func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "i/o timeout") ||
		strings.Contains(msg, "deadline exceeded") ||
		strings.Contains(msg, "timed out")
}

// classifyDNSError classifies a DNS resolution error into a category and fix hint.
func classifyDNSError(err error) (string, string) {
	if err == nil {
		return CategoryNone, ""
	}
	if isTimeoutErr(err) {
		return CategoryDNSTimeout, "DNS upstream timed out. Verify your DoH/DoT server reachability and bootstrap_dns configuration."
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "no dns upstreams") {
		return CategoryDNSError, "Configure at least one DoH (https://) or DoT (tls://) upstream in DNS settings."
	}
	if strings.Contains(msg, "bootstrap") {
		return CategoryDNSError, "Bootstrap DNS failed to resolve the upstream hostname. Set an IP-literal bootstrap_dns (e.g. tls://223.5.5.5 or 1.1.1.1)."
	}
	if strings.Contains(msg, "nxdomain") || strings.Contains(msg, "no such host") {
		return CategoryDNSError, "Domain does not exist or was blocked by DNS. Check the hostname spelling or switch to an encrypted DoH/DoT upstream."
	}
	return CategoryDNSError, "DNS resolution failed. Check network connectivity and try an alternative DoH/DoT upstream."
}

// classifyTCPError classifies a TCP dial error into a category and fix hint.
func classifyTCPError(err error) (string, string) {
	if err == nil {
		return CategoryNone, ""
	}
	if isTimeoutErr(err) {
		return CategoryTCPTimeout, "TCP connection timed out. The resolved IP may be blocked or unreachable; try a different DNS upstream or check IPv6 settings."
	}
	msg := strings.ToLower(err.Error())
	if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(msg, "connection refused") {
		return CategoryTCPRefused, "Target refused the TCP connection. Verify the port and whether the resolved IP serves HTTPS."
	}
	if errors.Is(err, syscall.ECONNRESET) || strings.Contains(msg, "connection reset") {
		return CategoryTCPReset, "TCP connection was reset by peer or a middlebox. Try an alternative DNS upstream or SNI rule."
	}
	return CategoryTCPError, "TCP dial failed. Check network connectivity, firewall rules, and IPv4/IPv6 reachability."
}

// classifyTLSError classifies a TLS handshake error into a category and fix hint.
func classifyTLSError(err error) (string, string) {
	if err == nil {
		return CategoryNone, ""
	}
	if isTimeoutErr(err) {
		return CategoryTLSTimeout, "TLS handshake timed out. Packets may be dropped by SNI filtering; verify the effective SNI rule for this host."
	}
	msg := strings.ToLower(err.Error())
	if errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "eof") ||
		strings.Contains(msg, "remote error: tls:") {
		return CategoryTLSHandshakeAbort, "TLS handshake was aborted by the server or an SNI middlebox. Check if an alter_hostname rule is needed or if the server rejects the effective SNI."
	}
	return CategoryTLSError, "TLS handshake failed. Verify the target supports TLS and check the effective SNI configuration."
}

// classifyCertFailure inspects peer certificates when proxy.VerifyCert returns false
// and produces a specific failure category, human-readable error, and fix hint.
func classifyCertFailure(certs []*x509.Certificate, host, targetSNI string, ignoreExpiry bool) (category, errMsg, hint string) {
	if len(certs) == 0 {
		return CategoryCertMissing,
			"server presented no TLS certificates",
			"The upstream server did not send a certificate chain."
	}
	leaf := certs[0]
	if !ignoreExpiry {
		now := time.Now()
		if now.Before(leaf.NotBefore) {
			return CategoryCertExpired,
				"certificate is not yet valid (notBefore: " + leaf.NotBefore.UTC().Format(time.RFC3339) + ")",
				"Check your device clock or enable ignore_expiry if the upstream certificate is misdated."
		}
		if now.After(leaf.NotAfter) {
			return CategoryCertExpired,
				"certificate expired on " + leaf.NotAfter.UTC().Format(time.RFC3339),
				"The upstream certificate has expired. Check your system clock or whether the server needs renewal."
		}
	}

	hasServerAuth := false
	for _, eku := range leaf.ExtKeyUsage {
		if eku == x509.ExtKeyUsageServerAuth {
			hasServerAuth = true
			break
		}
	}
	if !hasServerAuth {
		return CategoryCertUntrusted,
			"certificate is missing serverAuth extended key usage",
			"The server presented a certificate that is not valid for TLS server authentication."
	}

	if len(certs) < 2 {
		return CategoryCertUntrusted,
			"certificate chain too short (self-signed or missing intermediate CA)",
			"The server returned an incomplete or self-signed certificate chain. This may indicate DNS hijacking or a captive portal."
	}

	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	verifyTime := time.Now()
	if ignoreExpiry {
		verifyTime = leaf.NotBefore
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CurrentTime:   verifyTime,
	}); err != nil {
		return CategoryCertUntrusted,
			"certificate chain is not trusted by system roots: " + err.Error(),
			"The upstream certificate chain could not be verified against system root CAs. Check for MITM interception or captive portals."
	}

	// Chain is trusted and valid in time, so the rejection was hostname matching.
	targetDesc := host
	if targetSNI != "" && targetSNI != host {
		targetDesc = host + " (SNI: " + targetSNI + ")"
	}
	return CategoryCertMismatch,
		"certificate domains do not match " + targetDesc,
		"The upstream certificate SANs do not match the host or effective SNI. Check check_hostname mode (loose vs strict) or rules for this domain."
}
