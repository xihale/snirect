package sysproxy

import (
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

// makeSelfSignedCA writes a fresh self-signed root CA to a temp file and returns
// its path. Used to exercise the cert-status code path without touching the real
// system trust store.
func makeSelfSignedCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Snirect Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	p := filepath.Join(t.TempDir(), "root.crt")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	return p
}

// TestIsCertInstalled_NotInSystemPool asserts the check returns false for a CA
// that is valid but not present in the system trust store. This guards against
// the old bug where the check always failed for an unrelated reason (re-exec of
// a missing subcommand); here we ensure a *correct* false negative.
func TestIsCertInstalled_NotInSystemPool(t *testing.T) {
	caPath := makeSelfSignedCA(t)
	if isCertInstalled(caPath) {
		t.Fatal("freshly generated CA must not be considered installed in system pool")
	}
}

// TestGetCertFingerprint_RoundTrip ensures the fingerprint helper still works
// after the refactor (it is still used by the macOS path).
func TestGetCertFingerprint_RoundTrip(t *testing.T) {
	caPath := makeSelfSignedCA(t)
	fp1, err := GetCertFingerprint(caPath)
	if err != nil {
		t.Fatalf("GetCertFingerprint: %v", err)
	}
	data, _ := os.ReadFile(caPath)
	fp2, err := GetCertFingerprintFromPEM(data)
	if err != nil {
		t.Fatalf("GetCertFingerprintFromPEM: %v", err)
	}
	if fp1 != fp2 {
		t.Fatalf("fingerprint mismatch: %s != %s", fp1, fp2)
	}
}

// TestKDEProxyConfigPath_XDG verifies the KDE config path honors XDG_CONFIG_HOME
// so status detection can be redirected in tests/environments that set it.
func TestKDEProxyConfigPath_XDG(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/tmp/xdgtest")
	if got := kdeProxyConfigPath(); got != "/tmp/xdgtest/kioslaverc" {
		t.Fatalf("kdeProxyConfigPath = %q, want /tmp/xdgtest/kioslaverc", got)
	}
}

func makeTestCA(t *testing.T, commonName string, serial int64) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, pemBytes
}

func verifyInPool(pool *x509.CertPool, cert *x509.Certificate) bool {
	if pool == nil {
		return false
	}
	_, err := cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err == nil
}

func TestLoadLinuxSystemRootsFrom_SkipsDefaultDirsWhenBundleLoads(t *testing.T) {
	dir := t.TempDir()
	bundleCert, bundlePEM := makeTestCA(t, "Bundle Root CA", 10)
	dirCert, dirPEM := makeTestCA(t, "Default Dir Root CA", 11)

	bundlePath := filepath.Join(dir, "ca-certificates.crt")
	if err := os.WriteFile(bundlePath, bundlePEM, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	certsDir := filepath.Join(dir, "certs")
	if err := os.MkdirAll(certsDir, 0o755); err != nil {
		t.Fatalf("mkdir certs: %v", err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "dir-only.pem"), dirPEM, 0o600); err != nil {
		t.Fatalf("write dir cert: %v", err)
	}

	pool := loadLinuxSystemRootsFrom([]string{bundlePath}, []string{certsDir}, false)
	if !verifyInPool(pool, bundleCert) {
		t.Fatal("expected bundle certificate to be trusted")
	}
	if verifyInPool(pool, dirCert) {
		t.Fatal("default cert directory must not be scanned after a valid CA bundle loads")
	}
}

func TestLoadLinuxSystemRootsFrom_FallbackWhenBundleMissingOrEmpty(t *testing.T) {
	t.Run("missing bundle falls back to default directories", func(t *testing.T) {
		dir := t.TempDir()
		dirCert, dirPEM := makeTestCA(t, "Fallback Dir CA", 20)
		certsDir := filepath.Join(dir, "certs")
		if err := os.MkdirAll(certsDir, 0o755); err != nil {
			t.Fatalf("mkdir certs: %v", err)
		}
		if err := os.WriteFile(filepath.Join(certsDir, "fallback.pem"), dirPEM, 0o600); err != nil {
			t.Fatalf("write dir cert: %v", err)
		}

		pool := loadLinuxSystemRootsFrom([]string{filepath.Join(dir, "nonexistent.crt")}, []string{certsDir}, false)
		if !verifyInPool(pool, dirCert) {
			t.Fatal("expected fallback directory certificate to be trusted when no bundle exists")
		}
	})

	t.Run("empty or invalid bundle falls back to default directories", func(t *testing.T) {
		dir := t.TempDir()
		dirCert, dirPEM := makeTestCA(t, "Empty Bundle Fallback CA", 21)

		emptyBundle := filepath.Join(dir, "empty.crt")
		if err := os.WriteFile(emptyBundle, nil, 0o600); err != nil {
			t.Fatalf("write empty bundle: %v", err)
		}
		invalidBundle := filepath.Join(dir, "invalid.crt")
		if err := os.WriteFile(invalidBundle, []byte("not a pem certificate"), 0o600); err != nil {
			t.Fatalf("write invalid bundle: %v", err)
		}
		certsDir := filepath.Join(dir, "certs")
		if err := os.MkdirAll(certsDir, 0o755); err != nil {
			t.Fatalf("mkdir certs: %v", err)
		}
		if err := os.WriteFile(filepath.Join(certsDir, "fallback.pem"), dirPEM, 0o600); err != nil {
			t.Fatalf("write dir cert: %v", err)
		}

		pool := loadLinuxSystemRootsFrom([]string{emptyBundle, invalidBundle}, []string{certsDir}, false)
		if !verifyInPool(pool, dirCert) {
			t.Fatal("expected fallback directory certificate to be trusted when bundles have no valid PEM")
		}
	})

	t.Run("empty first bundle continues to next valid bundle and skips default dirs", func(t *testing.T) {
		dir := t.TempDir()
		secondBundleCert, secondBundlePEM := makeTestCA(t, "Second Bundle CA", 22)
		dirCert, dirPEM := makeTestCA(t, "Skipped Dir CA", 23)

		emptyBundle := filepath.Join(dir, "empty.crt")
		if err := os.WriteFile(emptyBundle, nil, 0o600); err != nil {
			t.Fatalf("write empty bundle: %v", err)
		}
		secondBundle := filepath.Join(dir, "second.crt")
		if err := os.WriteFile(secondBundle, secondBundlePEM, 0o600); err != nil {
			t.Fatalf("write second bundle: %v", err)
		}
		certsDir := filepath.Join(dir, "certs")
		if err := os.MkdirAll(certsDir, 0o755); err != nil {
			t.Fatalf("mkdir certs: %v", err)
		}
		if err := os.WriteFile(filepath.Join(certsDir, "dir.pem"), dirPEM, 0o600); err != nil {
			t.Fatalf("write dir cert: %v", err)
		}

		pool := loadLinuxSystemRootsFrom([]string{emptyBundle, secondBundle}, []string{certsDir}, false)
		if !verifyInPool(pool, secondBundleCert) {
			t.Fatal("expected second valid bundle certificate to be trusted")
		}
		if verifyInPool(pool, dirCert) {
			t.Fatal("default cert directory must not be scanned after a subsequent valid bundle loads")
		}
	})
}

func TestLoadLinuxSystemRoots_ExplicitSSLCertDirAndEmptyEntries(t *testing.T) {
	dir := t.TempDir()
	bundleCert, bundlePEM := makeTestCA(t, "Env Bundle CA", 30)
	dir1Cert, dir1PEM := makeTestCA(t, "Env Dir1 CA", 31)
	dir2Cert, dir2PEM := makeTestCA(t, "Env Dir2 CA", 32)

	bundlePath := filepath.Join(dir, "bundle.crt")
	if err := os.WriteFile(bundlePath, bundlePEM, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	dir1 := filepath.Join(dir, "dir1")
	dir2 := filepath.Join(dir, "dir2")
	if err := os.MkdirAll(dir1, 0o755); err != nil {
		t.Fatalf("mkdir dir1: %v", err)
	}
	if err := os.MkdirAll(dir2, 0o755); err != nil {
		t.Fatalf("mkdir dir2: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir1, "one.pem"), dir1PEM, 0o600); err != nil {
		t.Fatalf("write dir1 cert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir2, "two.pem"), dir2PEM, 0o600); err != nil {
		t.Fatalf("write dir2 cert: %v", err)
	}

	t.Setenv("SSL_CERT_FILE", bundlePath)
	t.Setenv("SSL_CERT_DIR", ":"+dir1+"::"+dir2+":")

	pool := loadLinuxSystemRoots()
	if !verifyInPool(pool, bundleCert) {
		t.Fatal("expected SSL_CERT_FILE certificate to be trusted")
	}
	if !verifyInPool(pool, dir1Cert) {
		t.Fatal("expected first explicit SSL_CERT_DIR certificate to be trusted")
	}
	if !verifyInPool(pool, dir2Cert) {
		t.Fatal("expected second explicit SSL_CERT_DIR certificate to be trusted")
	}
}

func BenchmarkLoadLinuxSystemRoots(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		pool := loadLinuxSystemRoots()
		if pool == nil {
			b.Fatal("loadLinuxSystemRoots returned nil")
		}
	}
}
