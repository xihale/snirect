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
	"time"

	"golang.org/x/sync/singleflight"
)

const maxCertCacheSize = 2048

// CertificateManager manages the Root CA and signs leaf certificates for proxying.
type CertificateManager struct {
	RootCert     *x509.Certificate
	RootKey      interface{}
	certCache    sync.Map // map[string]*tls.Certificate
	sf           singleflight.Group
	cacheMu      sync.Mutex
	cacheOrder   *list.List
	cacheIndex   map[string]*list.Element
	maxCacheSize int // 0 uses maxCertCacheSize
	stopChan     chan struct{}
}

// NewCertificateManager creates a new CertificateManager, loading existing CA files or generating new ones.
func NewCertificateManager(caCertPath, caKeyPath string) (*CertificateManager, error) {
	cm := &CertificateManager{
		stopChan: make(chan struct{}),
	}

	// Try loading existing CA
	certPEM, err := os.ReadFile(caCertPath)
	if err == nil {
		keyPEM, err := os.ReadFile(caKeyPath)
		if err == nil {
			if err := cm.LoadCA(certPEM, keyPEM); err == nil {
				go cm.cleanupRoutine()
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

	go cm.cleanupRoutine()
	return cm, nil
}

// Close stops the background cleanup routine.
func (cm *CertificateManager) Close() error {
	close(cm.stopChan)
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

	var key interface{}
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

func verifyKey(cert *x509.Certificate, key interface{}) error {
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
		if !ok || pub.X.Cmp(k.X) != 0 || pub.Y.Cmp(k.Y) != 0 {
			return errors.New("private key does not match certificate")
		}
	default:
		return errors.New("unsupported key type")
	}
	return nil
}

func (cm *CertificateManager) generateCA() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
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
func (cm *CertificateManager) SignLeafCert(hosts []string) ([]byte, interface{}, error) {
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
// currently cached than the new limit, the oldest entries are evicted.
func (cm *CertificateManager) SetMaxCacheSize(n int) {
	cm.cacheMu.Lock()
	defer cm.cacheMu.Unlock()
	if n <= 0 {
		cm.maxCacheSize = 0
	} else {
		cm.maxCacheSize = n
	}
	limit := cm.cacheLimit()
	if cm.cacheOrder != nil {
		for cm.cacheOrder.Len() > limit {
			front := cm.cacheOrder.Front()
			if front == nil {
				break
			}
			oldest := front.Value.(string)
			cm.cacheOrder.Remove(front)
			delete(cm.cacheIndex, oldest)
			cm.certCache.Delete(oldest)
		}
	}
}

func (cm *CertificateManager) cacheLimit() int {
	if cm.maxCacheSize > 0 {
		return cm.maxCacheSize
	}
	return maxCertCacheSize
}

func (cm *CertificateManager) storeCert(host string, cert *tls.Certificate) {
	cm.cacheMu.Lock()
	defer cm.cacheMu.Unlock()

	if cm.cacheIndex == nil {
		cm.cacheIndex = make(map[string]*list.Element)
		cm.cacheOrder = list.New()
	}
	if elem, ok := cm.cacheIndex[host]; ok {
		cm.cacheOrder.MoveToBack(elem)
	} else {
		limit := cm.cacheLimit()
		for cm.cacheOrder.Len() >= limit {
			front := cm.cacheOrder.Front()
			if front == nil {
				break
			}
			oldest := front.Value.(string)
			cm.cacheOrder.Remove(front)
			delete(cm.cacheIndex, oldest)
			cm.certCache.Delete(oldest)
		}
		cm.cacheIndex[host] = cm.cacheOrder.PushBack(host)
	}
	cm.certCache.Store(host, cert)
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

func (cm *CertificateManager) cleanupRoutine() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-cm.stopChan:
			return
		case <-ticker.C:
			cm.pruneExpired(time.Now())
		}
	}
}

func (cm *CertificateManager) pruneExpired(now time.Time) {
	var expired []interface{}
	cm.certCache.Range(func(key, value interface{}) bool {
		cert := value.(*tls.Certificate)
		if cert.Leaf != nil {
			if now.After(cert.Leaf.NotAfter) {
				expired = append(expired, key)
			}
			return true
		}
		if len(cert.Certificate) > 0 {
			if x509Cert, err := x509.ParseCertificate(cert.Certificate[0]); err == nil && now.After(x509Cert.NotAfter) {
				expired = append(expired, key)
			}
		}
		return true
	})
	for _, key := range expired {
		if host, ok := key.(string); ok {
			cm.deleteCert(host)
		} else {
			cm.certCache.Delete(key)
		}
	}
}
