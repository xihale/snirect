package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestSelfSignedCert(t *testing.T, path string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Snirect Test CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, certPEM, 0o644); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}
	return certPEM
}

func withTempDataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	appState.mu.Lock()
	prevDir := appState.dataDir
	prevCM := appState.engine.certManager
	appState.dataDir = dir
	appState.engine.certManager = nil
	appState.mu.Unlock()

	t.Cleanup(func() {
		appState.mu.Lock()
		appState.dataDir = prevDir
		appState.engine.certManager = prevCM
		appState.mu.Unlock()
	})
	return dir
}

func TestGetCACertificate_ReadsExistingCertWithoutParsingKey(t *testing.T) {
	dir := withTempDataDir(t)
	caPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	wantPEM := writeTestSelfSignedCert(t, caPath)
	dummyKey := []byte("unparseable-key-sentinel")
	if err := os.WriteFile(keyPath, dummyKey, 0o600); err != nil {
		t.Fatalf("write dummy ca.key: %v", err)
	}

	got := GetCACertificate()
	if !bytes.Equal(got, wantPEM) {
		t.Fatalf("GetCACertificate() returned different PEM bytes than existing ca.crt")
	}

	afterKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read ca.key after GetCACertificate: %v", err)
	}
	if !bytes.Equal(afterKey, dummyKey) {
		t.Fatalf("ca.key was modified; expected GetCACertificate to avoid loading or regenerating ca.key")
	}
}

func TestGetCACertificate_GeneratesWhenMissingOrInvalid(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, caPath, keyPath string)
	}{
		{
			name:  "both files missing",
			setup: func(t *testing.T, caPath, keyPath string) {},
		},
		{
			name: "key missing",
			setup: func(t *testing.T, caPath, keyPath string) {
				writeTestSelfSignedCert(t, caPath)
			},
		},
		{
			name: "key empty",
			setup: func(t *testing.T, caPath, keyPath string) {
				writeTestSelfSignedCert(t, caPath)
				if err := os.WriteFile(keyPath, nil, 0o600); err != nil {
					t.Fatalf("write empty ca.key: %v", err)
				}
			},
		},
		{
			name: "cert truncated",
			setup: func(t *testing.T, caPath, keyPath string) {
				if err := os.WriteFile(caPath, []byte("-----BEGIN CERTIFICATE-----\ntruncated"), 0o644); err != nil {
					t.Fatalf("write truncated ca.crt: %v", err)
				}
				if err := os.WriteFile(keyPath, []byte("unparseable-key-sentinel"), 0o600); err != nil {
					t.Fatalf("write ca.key: %v", err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := withTempDataDir(t)
			caPath := filepath.Join(dir, "ca.crt")
			keyPath := filepath.Join(dir, "ca.key")
			tc.setup(t, caPath, keyPath)

			got := GetCACertificate()
			if len(got) == 0 {
				t.Fatalf("GetCACertificate() returned empty bytes")
			}
			block, _ := pem.Decode(got)
			if block == nil || block.Type != "CERTIFICATE" {
				t.Fatalf("GetCACertificate() did not return a PEM CERTIFICATE block")
			}
			if _, err := x509.ParseCertificate(block.Bytes); err != nil {
				t.Fatalf("returned certificate failed x509.ParseCertificate: %v", err)
			}
			keyInfo, err := os.Stat(keyPath)
			if err != nil || keyInfo.Size() == 0 {
				t.Fatalf("expected regenerated non-empty ca.key, stat err=%v", err)
			}
		})
	}
}
