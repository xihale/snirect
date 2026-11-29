package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// buildMobileConfig constructs an Apple .mobileconfig XML plist embedding the
// PEM-encoded Root CA as a com.apple.security.root payload with deterministic
// UUIDs derived from the certificate's SHA-256 fingerprint.
func buildMobileConfig(caCertPEM []byte) (string, error) {
	block, _ := pem.Decode(caCertPEM)
	if block == nil || len(block.Bytes) == 0 {
		return "", errors.New("invalid CA certificate PEM")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return "", fmt.Errorf("parse CA certificate: %w", err)
	}

	certDER := block.Bytes
	certUUID := deterministicUUID("cert", certDER)
	profileUUID := deterministicUUID("profile", certDER)
	certB64 := wrapBase64(base64.StdEncoding.EncodeToString(certDER), 76)

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n")
	b.WriteString(`<dict>` + "\n")
	b.WriteString(`    <key>PayloadContent</key>` + "\n")
	b.WriteString(`    <array>` + "\n")
	b.WriteString(`        <dict>` + "\n")
	b.WriteString(`            <key>PayloadCertificateFileName</key>` + "\n")
	b.WriteString(`            <string>SnirectRootCA.cer</string>` + "\n")
	b.WriteString(`            <key>PayloadContent</key>` + "\n")
	b.WriteString(`            <data>` + "\n")
	b.WriteString(certB64)
	b.WriteString(`            </data>` + "\n")
	b.WriteString(`            <key>PayloadDescription</key>` + "\n")
	b.WriteString(`            <string>Adds the Snirect Root CA certificate for local HTTPS SNI proxying.</string>` + "\n")
	b.WriteString(`            <key>PayloadDisplayName</key>` + "\n")
	b.WriteString(`            <string>Snirect Root CA</string>` + "\n")
	b.WriteString(`            <key>PayloadIdentifier</key>` + "\n")
	b.WriteString(`            <string>com.xihale.snirect.rootca.cert</string>` + "\n")
	b.WriteString(`            <key>PayloadType</key>` + "\n")
	b.WriteString(`            <string>com.apple.security.root</string>` + "\n")
	b.WriteString(`            <key>PayloadUUID</key>` + "\n")
	fmt.Fprintf(&b, "            <string>%s</string>\n", certUUID)
	b.WriteString(`            <key>PayloadVersion</key>` + "\n")
	b.WriteString(`            <integer>1</integer>` + "\n")
	b.WriteString(`        </dict>` + "\n")
	b.WriteString(`    </array>` + "\n")
	b.WriteString(`    <key>PayloadDescription</key>` + "\n")
	b.WriteString(`    <string>Installs the Snirect Root CA certificate. After installing, enable full trust in Settings &gt; General &gt; About &gt; Certificate Trust Settings.</string>` + "\n")
	b.WriteString(`    <key>PayloadDisplayName</key>` + "\n")
	b.WriteString(`    <string>Snirect Root CA</string>` + "\n")
	b.WriteString(`    <key>PayloadIdentifier</key>` + "\n")
	b.WriteString(`    <string>com.xihale.snirect.rootca</string>` + "\n")
	b.WriteString(`    <key>PayloadOrganization</key>` + "\n")
	b.WriteString(`    <string>Snirect</string>` + "\n")
	b.WriteString(`    <key>PayloadRemovalDisallowed</key>` + "\n")
	b.WriteString(`    <false/>` + "\n")
	b.WriteString(`    <key>PayloadType</key>` + "\n")
	b.WriteString(`    <string>Configuration</string>` + "\n")
	b.WriteString(`    <key>PayloadUUID</key>` + "\n")
	fmt.Fprintf(&b, "    <string>%s</string>\n", profileUUID)
	b.WriteString(`    <key>PayloadVersion</key>` + "\n")
	b.WriteString(`    <integer>1</integer>` + "\n")
	b.WriteString(`</dict>` + "\n")
	b.WriteString(`</plist>` + "\n")
	return b.String(), nil
}

// deterministicUUID generates a stable RFC 4122 v5-shaped uppercase UUID from
// a domain tag and the CA DER bytes.
func deterministicUUID(tag string, der []byte) string {
	h := sha256.New()
	h.Write([]byte("snirect.mobileconfig:"))
	h.Write([]byte(tag))
	h.Write([]byte{0})
	h.Write(der)
	sum := h.Sum(nil)

	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x50 // version 5
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 4122 variant

	return fmt.Sprintf("%08X-%04X-%04X-%04X-%012X",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

func wrapBase64(s string, width int) string {
	if width <= 0 || len(s) <= width {
		return s + "\n"
	}
	var b strings.Builder
	for i := 0; i < len(s); i += width {
		end := i + width
		if end > len(s) {
			end = len(s)
		}
		b.WriteString(s[i:end])
		b.WriteByte('\n')
	}
	return b.String()
}
