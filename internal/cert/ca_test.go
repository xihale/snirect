package cert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewCertificateManager_GeneratesNew(t *testing.T) {
	tmpDir := t.TempDir()
	caCertPath := tmpDir + "/root.crt"
	caKeyPath := tmpDir + "/root.key"

	cm, err := NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cm.Close()

	if cm.RootCert == nil {
		t.Fatal("RootCert is nil")
	}
	if cm.RootKey == nil {
		t.Fatal("RootKey is nil")
	}

	ecKey, ok := cm.RootKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("RootKey type = %T, want *ecdsa.PrivateKey", cm.RootKey)
	}
	if ecKey.Curve != elliptic.P256() {
		t.Fatalf("RootKey curve = %v, want P-256", ecKey.Curve)
	}
	if cm.RootCert.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("RootCert.PublicKeyAlgorithm = %v, want ECDSA", cm.RootCert.PublicKeyAlgorithm)
	}

	// Check files exist and saved key is EC PRIVATE KEY
	if _, err := os.Stat(caCertPath); errors.Is(err, os.ErrNotExist) {
		t.Error("CA cert file not created")
	}
	keyPEM, err := os.ReadFile(caKeyPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", caKeyPath, err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "EC PRIVATE KEY" {
		t.Fatalf("saved CA key PEM block = %v, want EC PRIVATE KEY", block)
	}
}

func TestLoadCA_LegacyRSARootSignsLeafCert(t *testing.T) {
	tmpDir := t.TempDir()
	caCertPath := tmpDir + "/root.crt"
	caKeyPath := tmpDir + "/root.key"

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	wantSerial := big.NewInt(424242)
	template := x509.Certificate{
		SerialNumber: wantSerial,
		Subject: pkix.Name{
			CommonName:   "Legacy Snirect RSA Root CA",
			Organization: []string{"Snirect"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	if err := os.WriteFile(caCertPath, certPEM, 0o644); err != nil {
		t.Fatalf("WriteFile(%s): %v", caCertPath, err)
	}
	if err := os.WriteFile(caKeyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", caKeyPath, err)
	}

	cm, err := NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("NewCertificateManager (legacy RSA): %v", err)
	}
	defer cm.Close()

	if _, ok := cm.RootKey.(*rsa.PrivateKey); !ok {
		t.Fatalf("RootKey type = %T, want *rsa.PrivateKey", cm.RootKey)
	}
	if cm.RootCert.PublicKeyAlgorithm != x509.RSA {
		t.Fatalf("RootCert.PublicKeyAlgorithm = %v, want RSA", cm.RootCert.PublicKeyAlgorithm)
	}
	if cm.RootCert.SerialNumber.Cmp(wantSerial) != 0 {
		t.Fatalf("RootCert serial = %v, want %v (CA was unexpectedly regenerated)", cm.RootCert.SerialNumber, wantSerial)
	}

	tlsCert, err := cm.GetCertificate(&tls.ClientHelloInfo{ServerName: "legacy-rsa.example"})
	if err != nil {
		t.Fatalf("GetCertificate with legacy RSA CA: %v", err)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cm.RootCert)
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName: "legacy-rsa.example",
		Roots:   roots,
	}); err != nil {
		t.Fatalf("leaf cert signed by legacy RSA CA failed verification: %v", err)
	}
}

func TestSignLeafCert_Basic(t *testing.T) {
	tmpDir := t.TempDir()
	caCertPath := tmpDir + "/root.crt"
	caKeyPath := tmpDir + "/root.key"

	cm, err := NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cm.Close()

	hosts := []string{"example.com"}
	certDER, keyPEM, err := cm.SignLeafCert(hosts)
	if err != nil {
		t.Fatalf("SignLeafCert failed: %v", err)
	}
	if len(certDER) == 0 {
		t.Error("cert DER empty")
	}
	if keyPEM == nil {
		t.Error("key PEM nil")
	}

	// Parse cert from DER
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if len(cert.DNSNames) == 0 {
		t.Error("cert has no DNSNames")
	}
	if cert.DNSNames[0] != hosts[0] {
		t.Fatalf("cert DNSName %s, want %s", cert.DNSNames[0], hosts[0])
	}
}

// TestSignLeafCert_MultipleHosts tests signing a certificate with multiple SANs.
func TestSignLeafCert_MultipleHosts(t *testing.T) {
	tmpDir := t.TempDir()
	caCertPath := tmpDir + "/root.crt"
	caKeyPath := tmpDir + "/root.key"

	cm, err := NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cm.Close()

	hosts := []string{"example.com", "example.org"}
	certDER, _, err := cm.SignLeafCert(hosts)
	if err != nil {
		t.Fatalf("SignLeafCert failed: %v", err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if len(cert.DNSNames) != 2 {
		t.Fatalf("cert DNSNames count: got %d, want 2", len(cert.DNSNames))
	}
	// Verify both hosts are present (order not guaranteed)
	hasA, hasB := false, false
	for _, name := range cert.DNSNames {
		if name == hosts[0] {
			hasA = true
		}
		if name == hosts[1] {
			hasB = true
		}
	}
	if !hasA || !hasB {
		t.Fatalf("cert DNSNames missing expected entries: %v", cert.DNSNames)
	}
}

// TestLoadCA_ECDSASuccess tests loading a CA with an EC private key.
func TestLoadCA_ECDSASuccess(t *testing.T) {
	// Generate EC key
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("EC key generation failed: %v", err)
	}

	// Create self-signed CA certificate using EC key
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "EC Test CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate failed: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})

	// Marshal EC private key to PEM
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey failed: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	// Load into CertificateManager
	cm := &CertificateManager{}
	if err := cm.LoadCA(certPEM, keyPEM); err != nil {
		t.Fatalf("LoadCA failed: %v", err)
	}
	if cm.RootCert == nil || cm.RootKey == nil {
		t.Error("RootCert or RootKey not set")
	}
}

// TestLoadCA_UnknownKeyType tests that LoadCA returns an error for an unsupported key type.
func TestLoadCA_UnknownKeyType(t *testing.T) {
	// Obtain a valid certificate (RSA) from a generated CA
	tmpDir := t.TempDir()
	caCertPath := tmpDir + "/root.crt"
	caKeyPath := tmpDir + "/root.key"
	cmGen, err := NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cmGen.Close()
	certPEM := cmGen.GetRootCACertPEM()

	// Create a fake PEM block with unknown key type
	unknownBlock := &pem.Block{Type: "UNKNOWN_KEY", Bytes: []byte("fake key data")}
	keyPEM := pem.EncodeToMemory(unknownBlock)

	cm := &CertificateManager{}
	err = cm.LoadCA(certPEM, keyPEM)
	if err == nil {
		t.Error("LoadCA succeeded with unknown key type, expected error")
	}
}

// TestGetCertificate tests that GetCertificate returns a signed leaf certificate for the given SNI.
func TestGetCertificate(t *testing.T) {
	tmpDir := t.TempDir()
	caCertPath := tmpDir + "/root.crt"
	caKeyPath := tmpDir + "/root.key"
	cm, err := NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cm.Close()

	hi := &tls.ClientHelloInfo{ServerName: "example.com"}
	cert, err := cm.GetCertificate(hi)
	if err != nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}
	if cert == nil {
		t.Fatal("cert is nil")
	}
	if len(cert.Certificate) == 0 {
		t.Error("certificate has no bytes")
	}

	// Second call should hit cache
	cert2, _ := cm.GetCertificate(hi)
	if cert2 != cert {
		t.Error("cached certificate not the same pointer")
	}
}

// TestGetCertificate_ExpiredCacheEntry tests that a cached leaf past its
// NotAfter is re-minted instead of served to the client. The hourly cleanup
// ticker cannot be relied upon: it is monotonic-clock driven and does not
// advance while the system sleeps or the process is suspended.
func TestGetCertificate_ExpiredCacheEntry(t *testing.T) {
	tmpDir := t.TempDir()
	caCertPath := tmpDir + "/root.crt"
	caKeyPath := tmpDir + "/root.key"
	cm, err := NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cm.Close()

	// Hand-craft an expired leaf (signed by the same CA) and poison the cache.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Organization: []string{"Snirect Proxy"}},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"github.com"},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, cm.RootCert, &priv.PublicKey, cm.RootKey)
	if err != nil {
		t.Fatalf("CreateCertificate failed: %v", err)
	}
	cm.certCache.Store("github.com", &cachedCert{
		host: "github.com",
		cert: &tls.Certificate{
			Certificate: [][]byte{derBytes},
			PrivateKey:  priv,
		},
	})

	cert, err := cm.GetCertificate(&tls.ClientHelloInfo{ServerName: "github.com"})
	if err != nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate failed: %v", err)
	}
	if time.Now().After(leaf.NotAfter) {
		t.Errorf("served expired cached leaf (not_after=%v), expected re-mint", leaf.NotAfter)
	}
	if _, ok := cm.certCache.Load("github.com"); !ok {
		t.Error("expired entry was not replaced in cache")
	}
}

// TestCertificateManager_Close tests that NewCertificateManager starts no background
// cleanup goroutine (on both generate and load paths) and Close is safe to call repeatedly.
func TestCertificateManager_Close(t *testing.T) {
	tmpDir := t.TempDir()
	caCertPath := tmpDir + "/root.crt"
	caKeyPath := tmpDir + "/root.key"

	// Generate new CA path
	cm1, err := NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("NewCertificateManager (generate) failed: %v", err)
	}
	// Load existing CA path
	cm2, err := NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("NewCertificateManager (load) failed: %v", err)
	}

	buf := make([]byte, 1<<16)
	n := runtime.Stack(buf, true)
	if strings.Contains(string(buf[:n]), "cleanupRoutine") {
		t.Fatalf("unexpected cleanupRoutine goroutine found in stack dump")
	}

	// Repeated Close calls should return nil without panicking.
	for i := 0; i < 2; i++ {
		if err := cm1.Close(); err != nil {
			t.Errorf("cm1.Close call %d returned error: %v", i+1, err)
		}
		if err := cm2.Close(); err != nil {
			t.Errorf("cm2.Close call %d returned error: %v", i+1, err)
		}
	}
}

func TestLoadCA_Success(t *testing.T) {
	tmpDir := t.TempDir()
	caCertPath := tmpDir + "/root.crt"
	caKeyPath := tmpDir + "/root.key"

	// Generate a CA first
	cm1, err := NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cm1.Close()

	certPEM := cm1.GetRootCACertPEM()
	keyPEM := encodePrivateKeyPEM(cm1.RootKey)

	// Load into a new CertificateManager
	cm2 := &CertificateManager{}
	if err := cm2.LoadCA(certPEM, keyPEM); err != nil {
		t.Fatalf("LoadCA failed: %v", err)
	}
	if cm2.RootCert == nil {
		t.Error("RootCert not loaded")
	}
	if cm2.RootKey == nil {
		t.Error("RootKey not loaded")
	}
}

func TestLoadCA_InvalidPEM(t *testing.T) {
	cm := &CertificateManager{}
	err := cm.LoadCA([]byte("invalid"), []byte("also invalid"))
	if err == nil {
		t.Error("LoadCA succeeded with invalid PEM, expected error")
	}
}

func encodePrivateKeyPEM(key any) []byte {
	var der []byte
	var typ string
	switch k := key.(type) {
	case *rsa.PrivateKey:
		typ = "RSA PRIVATE KEY"
		der = x509.MarshalPKCS1PrivateKey(k)
	case *ecdsa.PrivateKey:
		typ = "EC PRIVATE KEY"
		var err error
		der, err = x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil
		}
	default:
		return nil
	}
	block := &pem.Block{Type: typ, Bytes: der}
	return pem.EncodeToMemory(block)
}

// TestLoadCA_KeyCertMismatch tests LoadCA when the key does not match the certificate.
func TestLoadCA_KeyCertMismatch(t *testing.T) {
	// Create two independent CAs in separate directories.
	tmpDir1 := t.TempDir()
	caCertPath1 := tmpDir1 + "/root.crt"
	caKeyPath1 := tmpDir1 + "/root.key"

	cm1, err := NewCertificateManager(caCertPath1, caKeyPath1)
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cm1.Close()
	certPEM := cm1.GetRootCACertPEM()

	tmpDir2 := t.TempDir()
	caCertPath2 := tmpDir2 + "/root.crt"
	caKeyPath2 := tmpDir2 + "/root.key"

	cm2, err := NewCertificateManager(caCertPath2, caKeyPath2)
	if err != nil {
		t.Fatalf("NewCertificateManager second failed: %v", err)
	}
	defer cm2.Close()
	keyPEM := encodePrivateKeyPEM(cm2.RootKey)

	// Try to load cert from first CA with key from second CA (should fail)
	cm := &CertificateManager{}
	err = cm.LoadCA(certPEM, keyPEM)
	if err == nil {
		t.Error("LoadCA succeeded with mismatched key/cert, expected error")
	}
}

// TestSignLeafCert_Concurrent tests that SignLeafCert is safe for concurrent use.
func TestSignLeafCert_Concurrent(t *testing.T) {
	tmpDir := t.TempDir()
	caCertPath := tmpDir + "/root.crt"
	caKeyPath := tmpDir + "/root.key"

	cm, err := NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cm.Close()

	// Launch multiple concurrent signing operations
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			hosts := []string{fmt.Sprintf("test%d.example.com", idx)}
			certDER, keyPEM, err := cm.SignLeafCert(hosts)
			if err != nil {
				t.Errorf("SignLeafCert failed: %v", err)
				return
			}
			if len(certDER) == 0 {
				t.Error("cert DER empty")
			}
			if keyPEM == nil {
				t.Error("key PEM nil")
			}
			// Parse to ensure validity
			_, err = x509.ParseCertificate(certDER)
			if err != nil {
				t.Errorf("ParseCertificate: %v", err)
			}
		}(i)
	}
	wg.Wait()
}

func TestCertManager_Singleflight(t *testing.T) {
	tmpDir := t.TempDir()
	cm, err := NewCertificateManager(tmpDir+"/root.crt", tmpDir+"/root.key")
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cm.Close()

	const workers = 16
	certs := make([]*tls.Certificate, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			<-start
			name := "sf.example.com"
			if idx%2 == 1 {
				name = "SF.EXAMPLE.COM."
			}
			c, err := cm.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
			if err != nil {
				t.Errorf("GetCertificate: %v", err)
				return
			}
			certs[idx] = c
		}(i)
	}
	close(start)
	wg.Wait()

	for i := 1; i < workers; i++ {
		if certs[i] == nil || certs[i] != certs[0] {
			t.Fatalf("worker %d got distinct cert pointer (%p != %p); expected singleflight coalescing", i, certs[i], certs[0])
		}
	}
}

func TestCertManager_CacheCapAndPrune(t *testing.T) {
	tmpDir := t.TempDir()
	cm, err := NewCertificateManager(tmpDir+"/root.crt", tmpDir+"/root.key")
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cm.Close()
	cm.maxCacheSize = 4

	hosts := []string{"a.example", "b.example", "c.example", "d.example", "e.example", "f.example"}
	for _, h := range hosts {
		if _, err := cm.GetCertificate(&tls.ClientHelloInfo{ServerName: h}); err != nil {
			t.Fatalf("GetCertificate(%s): %v", h, err)
		}
	}

	if _, ok := cm.certCache.Load("a.example"); ok {
		t.Error("oldest entry a.example should have been evicted")
	}
	if _, ok := cm.certCache.Load("b.example"); ok {
		t.Error("second oldest entry b.example should have been evicted")
	}
	for _, h := range hosts[2:] {
		if _, ok := cm.certCache.Load(h); !ok {
			t.Errorf("expected %s to remain cached", h)
		}
	}
}

func TestCertManager_ClockEvictionPreservesHotHost(t *testing.T) {
	tmpDir := t.TempDir()
	cm, err := NewCertificateManager(tmpDir+"/root.crt", tmpDir+"/root.key")
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cm.Close()
	cm.SetMaxCacheSize(4)

	hotHI := &tls.ClientHelloInfo{ServerName: "hot.example"}
	hotCert, err := cm.GetCertificate(hotHI)
	if err != nil {
		t.Fatalf("GetCertificate(hot.example): %v", err)
	}

	// Repeatedly hit hot.example while churning through cold hosts well beyond the cache limit.
	for i := 0; i < 12; i++ {
		got, err := cm.GetCertificate(hotHI)
		if err != nil {
			t.Fatalf("hot hit %d: %v", i, err)
		}
		if got != hotCert {
			t.Fatalf("iteration %d: hot.example was evicted and re-minted (%p != %p)", i, got, hotCert)
		}
		coldHI := &tls.ClientHelloInfo{ServerName: fmt.Sprintf("cold-%d.example", i)}
		if _, err := cm.GetCertificate(coldHI); err != nil {
			t.Fatalf("GetCertificate(%s): %v", coldHI.ServerName, err)
		}
	}

	got, err := cm.GetCertificate(hotHI)
	if err != nil {
		t.Fatalf("final hot hit: %v", err)
	}
	if got != hotCert {
		t.Fatalf("hot.example should remain cached without re-minting (%p != %p)", got, hotCert)
	}
	if _, ok := cm.certCache.Load("cold-0.example"); ok {
		t.Error("cold-0.example should have been evicted")
	}
}

func TestCertManager_ClockEvictionAllHotAndShrink(t *testing.T) {
	tmpDir := t.TempDir()
	cm, err := NewCertificateManager(tmpDir+"/root.crt", tmpDir+"/root.key")
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cm.Close()
	cm.SetMaxCacheSize(4)

	hosts := []string{"h1.example", "h2.example", "h3.example", "h4.example"}
	for _, h := range hosts {
		hi := &tls.ClientHelloInfo{ServerName: h}
		if _, err := cm.GetCertificate(hi); err != nil {
			t.Fatalf("initial GetCertificate(%s): %v", h, err)
		}
		// Second call marks used == true on every entry.
		if _, err := cm.GetCertificate(hi); err != nil {
			t.Fatalf("warm GetCertificate(%s): %v", h, err)
		}
	}

	// Inserting a 5th host when all 4 entries have used == true must terminate
	// and evict the oldest entry (h1.example).
	if _, err := cm.GetCertificate(&tls.ClientHelloInfo{ServerName: "h5.example"}); err != nil {
		t.Fatalf("GetCertificate(h5.example): %v", err)
	}
	if _, ok := cm.certCache.Load("h1.example"); ok {
		t.Error("h1.example should have been evicted after full CLOCK pass")
	}
	for _, h := range []string{"h2.example", "h3.example", "h4.example", "h5.example"} {
		if _, ok := cm.certCache.Load(h); !ok {
			t.Errorf("expected %s to remain cached", h)
		}
	}

	// Mark h2.example and h3.example hot, then shrink limit to 2: cold entries
	// (h4.example, h5.example) should be evicted first.
	for _, h := range []string{"h2.example", "h3.example"} {
		if _, err := cm.GetCertificate(&tls.ClientHelloInfo{ServerName: h}); err != nil {
			t.Fatalf("warm GetCertificate(%s): %v", h, err)
		}
	}
	cm.SetMaxCacheSize(2)
	for _, h := range []string{"h2.example", "h3.example"} {
		if _, ok := cm.certCache.Load(h); !ok {
			t.Errorf("hot entry %s should survive SetMaxCacheSize(2)", h)
		}
	}
	for _, h := range []string{"h4.example", "h5.example"} {
		if _, ok := cm.certCache.Load(h); ok {
			t.Errorf("cold entry %s should have been evicted by SetMaxCacheSize(2)", h)
		}
	}
}

func TestCertManager_ClockConcurrentAccessAndEviction(t *testing.T) {
	tmpDir := t.TempDir()
	cm, err := NewCertificateManager(tmpDir+"/root.crt", tmpDir+"/root.key")
	if err != nil {
		t.Fatalf("NewCertificateManager failed: %v", err)
	}
	defer cm.Close()
	cm.SetMaxCacheSize(4)

	var wg sync.WaitGroup
	// Concurrent hot readers.
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			hi := &tls.ClientHelloInfo{ServerName: fmt.Sprintf("hot-%d.example", id%2)}
			for i := 0; i < 200; i++ {
				if _, err := cm.GetCertificate(hi); err != nil {
					t.Errorf("hot reader %d: %v", id, err)
					return
				}
			}
		}(r)
	}
	// Concurrent cold inserters driving evictions.
	for w := 0; w < 2; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 16; i++ {
				hi := &tls.ClientHelloInfo{ServerName: fmt.Sprintf("cold-%d-%d.example", id, i)}
				if _, err := cm.GetCertificate(hi); err != nil {
					t.Errorf("cold writer %d: %v", id, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}

func TestLoadCACertPEM(t *testing.T) {
	t.Run("reads valid cert without opening or parsing key", func(t *testing.T) {
		tmpDir := t.TempDir()
		caCertPath := tmpDir + "/root.crt"
		caKeyPath := tmpDir + "/root.key"

		cm, err := NewCertificateManager(caCertPath, caKeyPath)
		if err != nil {
			t.Fatalf("NewCertificateManager failed: %v", err)
		}
		defer cm.Close()

		wantPEM, err := os.ReadFile(caCertPath)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", caCertPath, err)
		}

		// Replace key contents with non-PEM sentinel bytes to prove LoadCACertPEM
		// never reads or parses the private key.
		sentinelKey := []byte("unparseable-key-sentinel")
		if err := os.WriteFile(caKeyPath, sentinelKey, 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", caKeyPath, err)
		}

		gotPEM, err := LoadCACertPEM(caCertPath, caKeyPath)
		if err != nil {
			t.Fatalf("LoadCACertPEM failed: %v", err)
		}
		if !bytes.Equal(gotPEM, wantPEM) {
			t.Fatalf("LoadCACertPEM returned different bytes than on-disk PEM")
		}
	})

	t.Run("missing key returns error", func(t *testing.T) {
		tmpDir := t.TempDir()
		caCertPath := tmpDir + "/root.crt"
		caKeyPath := tmpDir + "/root.key"

		cm, err := NewCertificateManager(caCertPath, caKeyPath)
		if err != nil {
			t.Fatalf("NewCertificateManager failed: %v", err)
		}
		defer cm.Close()

		if err := os.Remove(caKeyPath); err != nil {
			t.Fatalf("Remove(%s): %v", caKeyPath, err)
		}
		if _, err := LoadCACertPEM(caCertPath, caKeyPath); err == nil {
			t.Fatal("expected error when caKeyPath is missing")
		}
	})

	t.Run("empty key returns error", func(t *testing.T) {
		tmpDir := t.TempDir()
		caCertPath := tmpDir + "/root.crt"
		caKeyPath := tmpDir + "/root.key"

		cm, err := NewCertificateManager(caCertPath, caKeyPath)
		if err != nil {
			t.Fatalf("NewCertificateManager failed: %v", err)
		}
		defer cm.Close()

		if err := os.WriteFile(caKeyPath, nil, 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", caKeyPath, err)
		}
		if _, err := LoadCACertPEM(caCertPath, caKeyPath); err == nil {
			t.Fatal("expected error when caKeyPath is empty")
		}
	})

	t.Run("corrupt cert PEM returns error", func(t *testing.T) {
		tmpDir := t.TempDir()
		caCertPath := tmpDir + "/root.crt"
		caKeyPath := tmpDir + "/root.key"

		if err := os.WriteFile(caCertPath, []byte("not-a-pem"), 0o644); err != nil {
			t.Fatalf("WriteFile(%s): %v", caCertPath, err)
		}
		if err := os.WriteFile(caKeyPath, []byte("non-empty"), 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", caKeyPath, err)
		}
		if _, err := LoadCACertPEM(caCertPath, caKeyPath); err == nil {
			t.Fatal("expected error for corrupt certificate PEM")
		}
	})

	t.Run("non-certificate PEM block returns error", func(t *testing.T) {
		tmpDir := t.TempDir()
		caCertPath := tmpDir + "/root.crt"
		caKeyPath := tmpDir + "/root.key"

		badBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("dummy")})
		if err := os.WriteFile(caCertPath, badBlock, 0o644); err != nil {
			t.Fatalf("WriteFile(%s): %v", caCertPath, err)
		}
		if err := os.WriteFile(caKeyPath, []byte("non-empty"), 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", caKeyPath, err)
		}
		if _, err := LoadCACertPEM(caCertPath, caKeyPath); err == nil {
			t.Fatal("expected error for non-CERTIFICATE PEM block")
		}
	})
}

func BenchmarkLoadCACertPEM(b *testing.B) {
	tmpDir := b.TempDir()
	caCertPath := tmpDir + "/root.crt"
	caKeyPath := tmpDir + "/root.key"

	cm, err := NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		b.Fatalf("NewCertificateManager: %v", err)
	}
	defer cm.Close()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := LoadCACertPEM(caCertPath, caKeyPath); err != nil {
			b.Fatalf("LoadCACertPEM: %v", err)
		}
	}
}

func BenchmarkNewCertificateManager_LoadExisting(b *testing.B) {
	tmpDir := b.TempDir()
	caCertPath := tmpDir + "/root.crt"
	caKeyPath := tmpDir + "/root.key"

	cm, err := NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		b.Fatalf("NewCertificateManager: %v", err)
	}
	defer cm.Close()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		loaded, err := NewCertificateManager(caCertPath, caKeyPath)
		if err != nil {
			b.Fatalf("NewCertificateManager: %v", err)
		}
		_ = loaded.Close()
	}
}
