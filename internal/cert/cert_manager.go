package cert

import (
	"container/list"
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
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"
)

const maxCertCacheSize = 2048

type cachedCert struct {
	host string
	cert *tls.Certificate
	used atomic.Bool
}

// CertificateManager manages the Root CA and signs leaf certificates for proxying.
type CertificateManager struct {
	RootCert     *x509.Certificate
	RootKey      any
	certCache    sync.Map // map[string]*cachedCert
	sf           singleflight.Group
	cacheMu      sync.Mutex
	cacheOrder   *list.List
	cacheIndex   map[string]*list.Element
	maxCacheSize int // 0 uses maxCertCacheSize
}

// LoadCACertPEM reads and validates an existing root CA certificate PEM file
// without reading or parsing the CA private key. It verifies that caKeyPath
// exists and is a non-empty regular file via os.Stat, reads caCertPath, checks
// for a CERTIFICATE PEM block that parses with x509.ParseCertificate, and
// returns the original PEM bytes without re-encoding.
func LoadCACertPEM(caCertPath, caKeyPath string) ([]byte, error) {
	keyInfo, err := os.Stat(caKeyPath)
	if err != nil {
		return nil, fmt.Errorf("stat CA key %s: %w", caKeyPath, err)
	}
	if keyInfo.IsDir() || keyInfo.Size() == 0 {
		return nil, fmt.Errorf("invalid CA key file %s", caKeyPath)
	}

	certPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate %s: %w", caCertPath, err)
	}

	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("failed to parse certificate PEM")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return nil, err
	}

	return certPEM, nil
}

// NewCertificateManager creates a new CertificateManager, loading existing CA files or generating new ones.
func NewCertificateManager(caCertPath, caKeyPath string) (*CertificateManager, error) {
	cm := &CertificateManager{}

	// Try loading existing CA
	certPEM, err := os.ReadFile(caCertPath)
	if err == nil {
		keyPEM, err := os.ReadFile(caKeyPath)
		if err == nil {
			if err := cm.LoadCA(certPEM, keyPEM); err == nil {
				return cm, nil
			}
		}
	}

	// Generate new CA if loading failed or not found
	if err := cm.generateCA(); err != nil {
		return nil, err
	}

	// Save to disk
	if err := cm.saveCA(caCertPath, caKeyPath); err != nil {
		return nil, err
	}

	return cm, nil
}

// Close is a safe no-op implementing io.Closer for interface compatibility.
func (cm *CertificateManager) Close() error {
	return nil
}

// LoadCA loads a CA from PEM data.
func (cm *CertificateManager) LoadCA(certPEM, keyPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return errors.New("failed to parse certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}

	block, _ = pem.Decode(keyPEM)
	if block == nil {
		return errors.New("failed to parse key PEM")
	}

	var key any
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return fmt.Errorf("unknown key type: %s", block.Type)
	}

	if err != nil {
		return err
	}

	if err := verifyKey(cert, key); err != nil {
		return err
	}

	cm.RootCert = cert
	cm.RootKey = key
	return nil
}

func verifyKey(cert *x509.Certificate, key any) error {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if cert.PublicKeyAlgorithm != x509.RSA {
			return errors.New("algorithm mismatch: expected RSA")
		}
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok || pub.N.Cmp(k.N) != 0 || pub.E != k.E {
			return errors.New("private key does not match certificate")
		}
	case *ecdsa.PrivateKey:
		if cert.PublicKeyAlgorithm != x509.ECDSA {
			return errors.New("algorithm mismatch: expected ECDSA")
		}
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok || !pub.Equal(&k.PublicKey) {
			return errors.New("private key does not match certificate")
		}
	default:
		return errors.New("unsupported key type")
	}
	return nil
}

func (cm *CertificateManager) generateCA() error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return err
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "Snirect Root CA",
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
		return err
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return err
	}

	cm.RootCert = cert
	cm.RootKey = priv
	return nil
}

func (cm *CertificateManager) saveCA(certPath, keyPath string) error {
	certOut, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer certOut.Close()
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: cm.RootCert.Raw}); err != nil {
		return err
	}

	keyOut, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer keyOut.Close()

	var privBytes []byte
	var privType string
	switch k := cm.RootKey.(type) {
	case *rsa.PrivateKey:
		privBytes = x509.MarshalPKCS1PrivateKey(k)
		privType = "RSA PRIVATE KEY"
	case *ecdsa.PrivateKey:
		privBytes, err = x509.MarshalECPrivateKey(k)
		if err != nil {
			return err
		}
		privType = "EC PRIVATE KEY"
	default:
		return errors.New("unsupported key type for saving")
	}

	if err := pem.Encode(keyOut, &pem.Block{Type: privType, Bytes: privBytes}); err != nil {
		return err
	}
	return nil
}

// SignLeafCert signs a new leaf certificate for the given hosts.
func (cm *CertificateManager) SignLeafCert(hosts []string) ([]byte, any, error) {
	// Generate leaf key (ECDSA is faster)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, nil, err
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Snirect Proxy"},
		},
		NotBefore:   time.Now().Add(-1 * time.Hour),
		NotAfter:    time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    hosts,
	}

	// An IP entry belongs in IPAddresses, not DNSNames — x509 rejects IP
	// strings as dNSName SANs. Reached when an SNI-less client hits a
	// transparent (address-only) flow.
	var dnsNames []string
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			dnsNames = append(dnsNames, h)
		}
	}
	template.DNSNames = dnsNames

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, cm.RootCert, &priv.PublicKey, cm.RootKey)
	if err != nil {
		return nil, nil, err
	}

	return derBytes, priv, nil
}

// SetMaxCacheSize configures the maximum number of cached leaf certificates.
// A non-positive value restores the default (2048). If more entries are
// currently cached than the new limit, entries are evicted using CLOCK eviction.
func (cm *CertificateManager) SetMaxCacheSize(n int) {
	cm.cacheMu.Lock()
	defer cm.cacheMu.Unlock()
	cm.maxCacheSize = max(n, 0)
	limit := cm.cacheLimit()
	if cm.cacheOrder != nil {
		for cm.cacheOrder.Len() > limit {
			if !cm.evictOneLocked() {
				break
			}
		}
	}
}

func (cm *CertificateManager) cacheLimit() int {
	if cm.maxCacheSize > 0 {
		return cm.maxCacheSize
	}
	return maxCertCacheSize
}

// evictOneLocked evicts a single entry from cacheOrder using second-chance
// CLOCK eviction. Caller must hold cm.cacheMu.
func (cm *CertificateManager) evictOneLocked() bool {
	if cm.cacheOrder == nil {
		return false
	}
	n := cm.cacheOrder.Len()
	if n == 0 {
		return false
	}
	for range n {
		front := cm.cacheOrder.Front()
		entry := front.Value.(*cachedCert)
		if entry.used.Swap(false) {
			cm.cacheOrder.MoveToBack(front)
			continue
		}
		cm.cacheOrder.Remove(front)
		delete(cm.cacheIndex, entry.host)
		cm.certCache.Delete(entry.host)
		return true
	}
	front := cm.cacheOrder.Front()
	entry := front.Value.(*cachedCert)
	cm.cacheOrder.Remove(front)
	delete(cm.cacheIndex, entry.host)
	cm.certCache.Delete(entry.host)
	return true
}

func (cm *CertificateManager) storeCert(host string, cert *tls.Certificate) {
	cm.cacheMu.Lock()
	defer cm.cacheMu.Unlock()

	if cm.cacheIndex == nil {
		cm.cacheIndex = make(map[string]*list.Element)
		cm.cacheOrder = list.New()
	}
	entry := &cachedCert{
		host: host,
		cert: cert,
	}
	if elem, ok := cm.cacheIndex[host]; ok {
		elem.Value = entry
		cm.cacheOrder.MoveToBack(elem)
	} else {
		limit := cm.cacheLimit()
		for cm.cacheOrder.Len() >= limit {
			if !cm.evictOneLocked() {
				break
			}
		}
		cm.cacheIndex[host] = cm.cacheOrder.PushBack(entry)
	}
	cm.certCache.Store(host, entry)
}

func (cm *CertificateManager) deleteCert(host string) {
	cm.cacheMu.Lock()
	cm.certCache.Delete(host)
	if elem, ok := cm.cacheIndex[host]; ok {
		cm.cacheOrder.Remove(elem)
		delete(cm.cacheIndex, host)
	}
	cm.cacheMu.Unlock()
}
