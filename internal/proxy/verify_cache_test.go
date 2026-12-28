package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/rules"
)

func buildThreeCertChain(t *testing.T, leafNotBefore, leafNotAfter, interNotAfter time.Time, dnsNames []string) (leaf, inter, root *x509.Certificate, pool *x509.CertPool) {
	t.Helper()
	now := time.Now()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("root cert: %v", err)
	}
	root, err = x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root: %v", err)
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("inter key: %v", err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              interNotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, root, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("inter cert: %v", err)
	}
	inter, err = x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatalf("parse inter: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	cn := "cache.example.com"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    leafNotBefore,
		NotAfter:     leafNotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, inter, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatalf("leaf cert: %v", err)
	}
	leaf, err = x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}

	pool = x509.NewCertPool()
	pool.AddCert(root)
	return leaf, inter, root, pool
}

func TestCertVerifyCache_KeyIsolation(t *testing.T) {
	now := time.Now()
	leaf, inter, root, _ := buildThreeCertChain(t, now.Add(-time.Hour), now.Add(24*time.Hour), now.Add(48*time.Hour), []string{"cache.example.com"})
	baseChain := []*x509.Certificate{leaf, inter, root}

	cache := newCertVerifyCache(16, 10*time.Minute)
	baseKey := makeCertVerifyCacheKey(baseChain, false)
	cache.put(baseKey, baseChain)

	if !cache.get(baseKey) {
		t.Fatal("expected exact key to hit cache")
	}

	// Mutate a single byte in the leaf DER.
	mutatedLeaf := *leaf
	mutatedLeaf.Raw = append([]byte(nil), leaf.Raw...)
	mutatedLeaf.Raw[len(mutatedLeaf.Raw)-1] ^= 0x01
	if cache.get(makeCertVerifyCacheKey([]*x509.Certificate{&mutatedLeaf, inter, root}, false)) {
		t.Error("changing a leaf certificate byte must cause a cache miss")
	}

	// Mutate a single byte in the intermediate DER.
	mutatedInter := *inter
	mutatedInter.Raw = append([]byte(nil), inter.Raw...)
	mutatedInter.Raw[len(mutatedInter.Raw)-1] ^= 0x01
	if cache.get(makeCertVerifyCacheKey([]*x509.Certificate{leaf, &mutatedInter, root}, false)) {
		t.Error("changing an intermediate certificate byte must cause a cache miss")
	}

	// Change chain order.
	if cache.get(makeCertVerifyCacheKey([]*x509.Certificate{leaf, root, inter}, false)) {
		t.Error("changing certificate chain order must cause a cache miss")
	}

	// Change ignoreExpiry.
	if cache.get(makeCertVerifyCacheKey(baseChain, true)) {
		t.Error("changing ignoreExpiry must cause a cache miss")
	}
}

func TestCertVerifyCache_ExpiryAndNotBefore(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("ExpiresAtTTL", func(t *testing.T) {
		cur := baseNow
		cache := newCertVerifyCache(16, 10*time.Minute)
		cache.now = func() time.Time { return cur }

		leaf := &x509.Certificate{Raw: []byte("leaf-ttl"), NotBefore: baseNow.Add(-time.Hour), NotAfter: baseNow.Add(24 * time.Hour)}
		inter := &x509.Certificate{Raw: []byte("inter-ttl"), NotBefore: baseNow.Add(-time.Hour), NotAfter: baseNow.Add(48 * time.Hour)}
		chain := []*x509.Certificate{leaf, inter}
		key := makeCertVerifyCacheKey(chain, false)

		cache.put(key, chain)
		cur = baseNow.Add(10*time.Minute - time.Nanosecond)
		if !cache.get(key) {
			t.Fatal("expected hit just before TTL expiry")
		}

		cur = baseNow.Add(10 * time.Minute)
		if cache.get(key) {
			t.Fatal("expected miss once now reaches TTL expiry")
		}
		if cache.len() != 0 {
			t.Fatalf("expected stale entry to be evicted, got len=%d", cache.len())
		}
	})

	t.Run("ExpiresAtLeafNotAfterBeforeTTL", func(t *testing.T) {
		cur := baseNow
		cache := newCertVerifyCache(16, 10*time.Minute)
		cache.now = func() time.Time { return cur }

		leaf := &x509.Certificate{Raw: []byte("leaf-short"), NotBefore: baseNow.Add(-time.Hour), NotAfter: baseNow.Add(2 * time.Minute)}
		inter := &x509.Certificate{Raw: []byte("inter-long"), NotBefore: baseNow.Add(-time.Hour), NotAfter: baseNow.Add(24 * time.Hour)}
		chain := []*x509.Certificate{leaf, inter}
		key := makeCertVerifyCacheKey(chain, false)

		cache.put(key, chain)
		cur = baseNow.Add(2*time.Minute - time.Second)
		if !cache.get(key) {
			t.Fatal("expected hit before leaf NotAfter")
		}

		cur = baseNow.Add(2 * time.Minute)
		if cache.get(key) {
			t.Fatal("expected miss once now reaches leaf NotAfter")
		}
		if cache.len() != 0 {
			t.Fatalf("expected stale entry to be evicted, got len=%d", cache.len())
		}
	})

	t.Run("ExpiresAtIntermediateNotAfterBeforeLeafAndTTL", func(t *testing.T) {
		cur := baseNow
		cache := newCertVerifyCache(16, 10*time.Minute)
		cache.now = func() time.Time { return cur }

		leaf := &x509.Certificate{Raw: []byte("leaf-long"), NotBefore: baseNow.Add(-time.Hour), NotAfter: baseNow.Add(24 * time.Hour)}
		inter := &x509.Certificate{Raw: []byte("inter-short"), NotBefore: baseNow.Add(-time.Hour), NotAfter: baseNow.Add(3 * time.Minute)}
		chain := []*x509.Certificate{leaf, inter}
		key := makeCertVerifyCacheKey(chain, false)

		cache.put(key, chain)
		cur = baseNow.Add(3*time.Minute - time.Second)
		if !cache.get(key) {
			t.Fatal("expected hit before intermediate NotAfter")
		}

		cur = baseNow.Add(3 * time.Minute)
		if cache.get(key) {
			t.Fatal("expected miss once now reaches intermediate NotAfter")
		}
		if cache.len() != 0 {
			t.Fatalf("expected stale entry to be evicted, got len=%d", cache.len())
		}
	})

	t.Run("NotBeforeEnforcedUnlessIgnoreExpiry", func(t *testing.T) {
		cur := baseNow
		cache := newCertVerifyCache(16, 10*time.Minute)
		cache.now = func() time.Time { return cur }

		leaf := &x509.Certificate{Raw: []byte("leaf-nb"), NotBefore: baseNow.Add(1 * time.Minute), NotAfter: baseNow.Add(24 * time.Hour)}
		chain := []*x509.Certificate{leaf}

		keyStrictExpiry := makeCertVerifyCacheKey(chain, false)
		cache.put(keyStrictExpiry, chain)
		if cache.get(keyStrictExpiry) {
			t.Fatal("expected miss when now is before leaf.NotBefore and ignoreExpiry is false")
		}
		if cache.len() != 0 {
			t.Fatalf("expected not-yet-valid entry to be evicted, got len=%d", cache.len())
		}

		keyIgnoreExpiry := makeCertVerifyCacheKey(chain, true)
		cache.put(keyIgnoreExpiry, chain)
		if !cache.get(keyIgnoreExpiry) {
			t.Fatal("expected hit when ignoreExpiry is true even if now is before leaf.NotBefore")
		}
	})
}

func TestVerifyConnCertCached_RegressionSkipsRepeatChainValidation(t *testing.T) {
	now := time.Now()
	leaf, inter, root, pool := buildThreeCertChain(t, now.Add(-time.Hour), now.Add(24*time.Hour), now.Add(48*time.Hour), []string{"cache.example.com"})
	conn := &mockConn{state: buildConnState(leaf, inter, root)}
	cache := newCertVerifyCache(16, 10*time.Minute)

	var chainCalls atomic.Int32
	verifier := func(l *x509.Certificate, st tls.ConnectionState, _ *x509.CertPool, ignoreExpiry bool) error {
		chainCalls.Add(1)
		return verifyCertificateChain(l, st, pool, ignoreExpiry)
	}

	policy := rules.CertPolicy{Enabled: true, Strict: true}
	for i := 0; i < 5; i++ {
		if !verifyConnCertCached(conn, "cache.example.com", "", policy, false, nil, cache, verifier) {
			t.Fatalf("call %d failed unexpectedly", i)
		}
	}
	if got := chainCalls.Load(); got != 1 {
		t.Fatalf("expected full chain validation to run once, ran %d times", got)
	}
	if cache.len() != 1 {
		t.Fatalf("expected 1 cached entry, got %d", cache.len())
	}

	// Altered SNI match on the same chain reuses the single cached chain entry.
	for i := 0; i < 3; i++ {
		if !verifyConnCertCached(conn, "other.example.net", "cache.example.com", policy, false, nil, cache, verifier) {
			t.Fatalf("altered SNI call %d failed unexpectedly", i)
		}
	}
	if got := chainCalls.Load(); got != 1 {
		t.Fatalf("expected chain validation count to stay 1 after altered SNI on same chain, got %d", got)
	}
	if cache.len() != 1 {
		t.Fatalf("expected 1 shared cached entry, got %d", cache.len())
	}
}

func TestVerifyConnCertCached_AllowlistAndSharedChainReuse(t *testing.T) {
	now := time.Now()
	leaf, inter, root, pool := buildThreeCertChain(t, now.Add(-time.Hour), now.Add(24*time.Hour), now.Add(48*time.Hour), []string{"*.google.cn", "g.cn"})
	conn := &mockConn{state: buildConnState(leaf, inter, root)}
	cache := newCertVerifyCache(16, 10*time.Minute)

	var chainCalls atomic.Int32
	verifier := func(l *x509.Certificate, st tls.ConnectionState, _ *x509.CertPool, ignoreExpiry bool) error {
		chainCalls.Add(1)
		return verifyCertificateChain(l, st, pool, ignoreExpiry)
	}

	ytPolicy := rules.CertPolicy{Enabled: true, Allowed: []string{"*.google.cn", "g.cn"}}
	const totalCalls = 100
	for i := 0; i < totalCalls; i++ {
		if !verifyConnCertCached(conn, "www.youtube.com", "g.cn", ytPolicy, false, nil, cache, verifier) {
			t.Fatalf("allowlist call %d failed unexpectedly", i)
		}
	}
	if got := chainCalls.Load(); got != 1 {
		t.Fatalf("expected chainVerifier to run once across %d allowlisted calls, ran %d times", totalCalls, got)
	}
	if cache.len() != 1 {
		t.Fatalf("expected 1 cached chain entry, got %d", cache.len())
	}

	// Multiple subdomains sharing the same fronted certificate chain reuse the
	// single cached entry without triggering chainVerifier again.
	imgPolicy := rules.CertPolicy{Enabled: true, Allowed: []string{"*.google.cn"}}
	for _, host := range []string{"i.ytimg.com", "www.google.com"} {
		if !verifyConnCertCached(conn, host, "g.cn", imgPolicy, false, nil, cache, verifier) {
			t.Fatalf("shared-chain allowlist call for %s failed unexpectedly", host)
		}
	}
	if got := chainCalls.Load(); got != 1 {
		t.Fatalf("expected chainVerifier count to remain 1 across shared-chain hosts, got %d", got)
	}
	if cache.len() != 1 {
		t.Fatalf("expected shared-chain hosts to share 1 cache entry, got %d", cache.len())
	}
}

func TestVerifyConnCertCached_PolicyChangeImmediateEnforcement(t *testing.T) {
	now := time.Now()
	leaf, inter, root, pool := buildThreeCertChain(t, now.Add(-time.Hour), now.Add(24*time.Hour), now.Add(48*time.Hour), []string{"cache.example.com"})
	conn := &mockConn{state: buildConnState(leaf, inter, root)}
	cache := newCertVerifyCache(16, 10*time.Minute)

	var chainCalls atomic.Int32
	verifier := func(l *x509.Certificate, st tls.ConnectionState, _ *x509.CertPool, ignoreExpiry bool) error {
		chainCalls.Add(1)
		return verifyCertificateChain(l, st, pool, ignoreExpiry)
	}

	// 1. Warm cache via loose policy on subdomain, then switch to strict.
	loosePolicy := rules.CertPolicy{Enabled: true, Strict: false}
	if !verifyConnCertCached(conn, "sub.cache.example.com", "", loosePolicy, false, nil, cache, verifier) {
		t.Fatal("loose policy should accept subdomain of cert eTLD+1")
	}
	if got := chainCalls.Load(); got != 1 {
		t.Fatalf("expected 1 chain verification, got %d", got)
	}

	strictPolicy := rules.CertPolicy{Enabled: true, Strict: true}
	if verifyConnCertCached(conn, "sub.cache.example.com", "", strictPolicy, false, nil, cache, verifier) {
		t.Fatal("strict policy must immediately reject non-matching subdomain even with cached chain")
	}
	if got := chainCalls.Load(); got != 1 {
		t.Fatalf("expected cached chain hit without re-running chainVerifier, got %d", got)
	}

	// 2. Allowlist matching accepts, then tightening allowlist immediately rejects.
	allowMatch := rules.CertPolicy{Enabled: true, Allowed: []string{"*.example.com"}}
	if !verifyConnCertCached(conn, "other.example.net", "", allowMatch, false, nil, cache, verifier) {
		t.Fatal("matching allowlist should pass using cached chain")
	}
	allowReject := rules.CertPolicy{Enabled: true, Allowed: []string{"*.other.org"}}
	if verifyConnCertCached(conn, "other.example.net", "", allowReject, false, nil, cache, verifier) {
		t.Fatal("tightened allowlist must immediately reject without cache flush")
	}
	if got := chainCalls.Load(); got != 1 {
		t.Fatalf("expected chainVerifier count to remain 1 across policy changes, got %d", got)
	}
	if cache.len() != 1 {
		t.Fatalf("expected 1 cached entry, got %d", cache.len())
	}
}

func TestVerifyConnCertCached_PreChecksRejectEvenWhenCached(t *testing.T) {
	now := time.Now()
	cache := newCertVerifyCache(16, 10*time.Minute)
	policy := rules.CertPolicy{Enabled: true, Strict: true}

	// 1. Expired leaf must fail when ignoreExpiry=false even if present in cache.
	expiredLeaf, expiredCA, _, err := generateChain(now.Add(-time.Hour), true, "expired.example.com")
	if err != nil {
		t.Fatalf("generateChain expired: %v", err)
	}
	expiredChain := []*x509.Certificate{expiredLeaf, expiredCA}
	cache.put(makeCertVerifyCacheKey(expiredChain, false), expiredChain)
	if verifyConnCertCached(&mockConn{state: buildConnState(expiredLeaf, expiredCA)}, "expired.example.com", "", policy, false, nil, cache, nil) {
		t.Fatal("expired leaf must be rejected when ignoreExpiry=false")
	}

	// 2. Leaf without serverAuth EKU must fail even if chain digest was inserted into cache.
	noEKULeaf, noEKUCA, _, err := generateChain(now.Add(24*time.Hour), false, "noeku.example.com")
	if err != nil {
		t.Fatalf("generateChain noEKU: %v", err)
	}
	noEKUChain := []*x509.Certificate{noEKULeaf, noEKUCA}
	cache.put(makeCertVerifyCacheKey(noEKUChain, false), noEKUChain)
	if verifyConnCertCached(&mockConn{state: buildConnState(noEKULeaf, noEKUCA)}, "noeku.example.com", "", policy, false, nil, cache, nil) {
		t.Fatal("leaf without serverAuth EKU must be rejected even if cached")
	}
}

func TestVerifyConnCertCached_BypassAndNoNegativeCaching(t *testing.T) {
	now := time.Now()
	leaf, inter, root, pool := buildThreeCertChain(t, now.Add(-time.Hour), now.Add(24*time.Hour), now.Add(48*time.Hour), []string{"cache.example.com"})
	conn := &mockConn{state: buildConnState(leaf, inter, root)}
	cache := newCertVerifyCache(16, 10*time.Minute)

	var chainCalls atomic.Int32
	verifier := func(l *x509.Certificate, st tls.ConnectionState, r *x509.CertPool, ignoreExpiry bool) error {
		chainCalls.Add(1)
		if r == nil {
			r = pool
		}
		return verifyCertificateChain(l, st, r, ignoreExpiry)
	}

	// 1. policy.Enabled == false bypasses cache.
	if !verifyConnCertCached(conn, "wrong.example.com", "", rules.CertPolicy{Enabled: false}, false, nil, cache, verifier) {
		t.Fatal("disabled policy should pass")
	}
	if cache.len() != 0 {
		t.Fatalf("disabled policy must not populate cache, got len=%d", cache.len())
	}

	// 2. Non-nil custom roots bypasses cache.
	chainCalls.Store(0)
	strictPolicy := rules.CertPolicy{Enabled: true, Strict: true}
	if !verifyConnCertCached(conn, "cache.example.com", "", strictPolicy, false, pool, cache, verifier) {
		t.Fatal("custom roots verification should pass")
	}
	if !verifyConnCertCached(conn, "cache.example.com", "", strictPolicy, false, pool, cache, verifier) {
		t.Fatal("second custom roots verification should pass")
	}
	if cache.len() != 0 {
		t.Fatalf("custom roots must not populate cache, got len=%d", cache.len())
	}
	if got := chainCalls.Load(); got != 2 {
		t.Fatalf("expected custom roots calls to bypass cache and run verifier twice, got %d", got)
	}

	// 3. Negative verification results (hostname mismatch or chain failure) are never cached.
	chainCalls.Store(0)
	if verifyConnCertCached(conn, "mismatch.example.net", "", strictPolicy, false, nil, cache, verifier) {
		t.Fatal("mismatched hostname must fail")
	}
	if verifyConnCertCached(conn, "mismatch.example.net", "", strictPolicy, false, nil, cache, verifier) {
		t.Fatal("second mismatched hostname must fail")
	}
	if cache.len() != 0 {
		t.Fatalf("failed verification must not populate cache, got len=%d", cache.len())
	}
	if got := chainCalls.Load(); got != 2 {
		t.Fatalf("expected failed verifications to run full validation each time, got %d", got)
	}

	// Failed chain validation must also remain uncached.
	chainCalls.Store(0)
	failingVerifier := func(_ *x509.Certificate, _ tls.ConnectionState, _ *x509.CertPool, _ bool) error {
		chainCalls.Add(1)
		return fmt.Errorf("untrusted root")
	}
	if verifyConnCertCached(conn, "cache.example.com", "", strictPolicy, false, nil, cache, failingVerifier) {
		t.Fatal("failing chain verification must return false")
	}
	if verifyConnCertCached(conn, "cache.example.com", "", strictPolicy, false, nil, cache, failingVerifier) {
		t.Fatal("second failing chain verification must return false")
	}
	if cache.len() != 0 {
		t.Fatalf("failed chain verification must not populate cache, got len=%d", cache.len())
	}
	if got := chainCalls.Load(); got != 2 {
		t.Fatalf("expected failing chain verifications to run each time, got %d", got)
	}
}

func TestCertVerifyCache_BoundedLRUAndConcurrency(t *testing.T) {
	now := time.Now()
	const maxSize = 32
	cache := newCertVerifyCache(maxSize, 10*time.Minute)

	// Deterministic LRU eviction check with capacity 2.
	small := newCertVerifyCache(2, 10*time.Minute)
	c1 := []*x509.Certificate{{Raw: []byte("c1"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}}
	c2 := []*x509.Certificate{{Raw: []byte("c2"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}}
	c3 := []*x509.Certificate{{Raw: []byte("c3"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}}
	k1 := makeCertVerifyCacheKey(c1, false)
	k2 := makeCertVerifyCacheKey(c2, false)
	k3 := makeCertVerifyCacheKey(c3, false)

	small.put(k1, c1)
	small.put(k2, c2)
	if !small.get(k1) { // promote k1 to MRU; k2 becomes LRU
		t.Fatal("expected k1 hit")
	}
	small.put(k3, c3) // should evict k2
	if small.get(k2) {
		t.Fatal("expected LRU entry k2 to be evicted")
	}
	if !small.get(k1) || !small.get(k3) {
		t.Fatal("expected k1 and k3 to remain in cache")
	}

	// Concurrent stress test under -race: size must never exceed maxSize.
	const goroutines = 16
	const opsPerGoroutine = 200
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < opsPerGoroutine; i++ {
				cert := &x509.Certificate{
					Raw:       []byte(fmt.Sprintf("cert-%d-%d", id, i%64)),
					NotBefore: now.Add(-time.Hour),
					NotAfter:  now.Add(time.Hour),
				}
				chain := []*x509.Certificate{cert}
				key := makeCertVerifyCacheKey(chain, i%2 == 0)
				cache.put(key, chain)
				_ = cache.get(key)
				if n := cache.len(); n > maxSize {
					t.Errorf("cache size %d exceeded bound %d", n, maxSize)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	if n := cache.len(); n > maxSize {
		t.Fatalf("final cache size %d exceeded bound %d", n, maxSize)
	}
}

func TestProxyServer_CertVerifyCacheConfigAndReuse(t *testing.T) {
	ps := NewProxyServer(&config.Config{CheckHostname: "strict"}, &rules.Rules{}, nil, nil)
	ps.SetCertVerifyCacheSize(8)

	cache := ps.certVerifyCache()
	if cache.maxSize != 8 {
		t.Fatalf("expected cache maxSize=8, got %d", cache.maxSize)
	}

	// Non-positive value falls back to defaultCertVerifyCacheSize.
	psDefault := NewProxyServer(&config.Config{CheckHostname: "strict"}, &rules.Rules{}, nil, nil)
	psDefault.SetCertVerifyCacheSize(0)
	if got := psDefault.certVerifyCache().maxSize; got != defaultCertVerifyCacheSize {
		t.Fatalf("expected default cache maxSize=%d, got %d", defaultCertVerifyCacheSize, got)
	}

	// Pre-populate ProxyServer's cache and verify verifyServerCert reuses it.
	now := time.Now()
	leaf, inter, root, _ := buildThreeCertChain(t, now.Add(-time.Hour), now.Add(24*time.Hour), now.Add(48*time.Hour), []string{"proxy-cache.example.com"})
	chain := []*x509.Certificate{leaf, inter, root}
	conn := &mockConn{state: buildConnState(leaf, inter, root)}

	// Uncached call fails because test root is not in system roots.
	if ps.verifyServerCert(conn, "proxy-cache.example.com", "") {
		t.Fatal("expected uncached self-signed chain to fail system root verification")
	}

	// Once cached on ProxyServer, verifyServerCert returns true via cache hit.
	key := makeCertVerifyCacheKey(chain, false)
	cache.put(key, chain)
	if !ps.verifyServerCert(conn, "proxy-cache.example.com", "") {
		t.Fatal("expected verifyServerCert to reuse ProxyServer's cert verify cache")
	}

	// SwapRules tightening allowlist takes effect immediately without flushing certCache.
	rAllow := rules.NewRules()
	rAllow.CertVerify["*youtube.com"] = []string{"proxy-cache.example.com"}
	rAllow.Init()
	ps.SwapRules(rAllow)
	if !ps.verifyServerCert(conn, "www.youtube.com", "") {
		t.Fatal("expected allowlisted host to pass via cached chain after SwapRules")
	}

	rTight := rules.NewRules()
	rTight.CertVerify["*youtube.com"] = []string{"other.example.org"}
	rTight.Init()
	ps.SwapRules(rTight)
	if ps.verifyServerCert(conn, "www.youtube.com", "") {
		t.Fatal("expected tightened allowlist after SwapRules to reject immediately with zero stale accepts")
	}
}
