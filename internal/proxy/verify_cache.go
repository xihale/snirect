package proxy

import (
	"container/list"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"hash"
	"sync"
	"time"
)

const (
	defaultCertVerifyCacheSize = 1024
	defaultCertVerifyCacheTTL  = 10 * time.Minute
)

type certVerifyCacheKey struct {
	chainHash    [sha256.Size]byte
	host         string
	targetSNI    string
	strict       bool
	ignoreExpiry bool
}

type certVerifyCacheEntry struct {
	key       certVerifyCacheKey
	notBefore time.Time
	expiresAt time.Time
}

type certChainHasher struct {
	h      hash.Hash
	lenBuf [8]byte
	sumBuf [sha256.Size]byte
}

var certChainHasherPool = sync.Pool{
	New: func() any {
		return &certChainHasher{h: sha256.New()}
	},
}

// hashCertChain computes a SHA-256 digest over the length-prefixed raw DER
// bytes of every certificate in the chain in order.
func hashCertChain(certs []*x509.Certificate) [sha256.Size]byte {
	hasher := certChainHasherPool.Get().(*certChainHasher)
	hasher.h.Reset()
	for _, cert := range certs {
		if cert == nil {
			binary.BigEndian.PutUint64(hasher.lenBuf[:], 0)
			_, _ = hasher.h.Write(hasher.lenBuf[:])
			continue
		}
		binary.BigEndian.PutUint64(hasher.lenBuf[:], uint64(len(cert.Raw)))
		_, _ = hasher.h.Write(hasher.lenBuf[:])
		_, _ = hasher.h.Write(cert.Raw)
	}
	var sum [sha256.Size]byte
	copy(sum[:], hasher.h.Sum(hasher.sumBuf[:0]))
	certChainHasherPool.Put(hasher)
	return sum
}

func makeCertVerifyCacheKey(certs []*x509.Certificate, host, targetSNI string, strict, ignoreExpiry bool) certVerifyCacheKey {
	return certVerifyCacheKey{
		chainHash:    hashCertChain(certs),
		host:         host,
		targetSNI:    targetSNI,
		strict:       strict,
		ignoreExpiry: ignoreExpiry,
	}
}

// certVerifyCache is a bounded, concurrency-safe LRU cache with TTL for
// positive upstream certificate verification results. It stores only digests
// and validity timestamps, never retaining *x509.Certificate pointers.
type certVerifyCache struct {
	mu      sync.Mutex
	maxSize int
	ttl     time.Duration
	now     func() time.Time
	entries map[certVerifyCacheKey]*list.Element
	lru     *list.List
}

func newCertVerifyCache(maxSize int, ttl time.Duration) *certVerifyCache {
	if maxSize <= 0 {
		maxSize = defaultCertVerifyCacheSize
	}
	if ttl <= 0 {
		ttl = defaultCertVerifyCacheTTL
	}
	return &certVerifyCache{
		maxSize: maxSize,
		ttl:     ttl,
		now:     time.Now,
		entries: make(map[certVerifyCacheKey]*list.Element),
		lru:     list.New(),
	}
}

func (c *certVerifyCache) currentTime() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *certVerifyCache) get(key certVerifyCacheKey) bool {
	if c == nil || c.maxSize <= 0 {
		return false
	}
	now := c.currentTime()

	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.entries[key]
	if !ok {
		return false
	}
	entry := elem.Value.(*certVerifyCacheEntry)
	if !now.Before(entry.expiresAt) || (!key.ignoreExpiry && now.Before(entry.notBefore)) {
		c.removeElementLocked(elem)
		return false
	}
	c.lru.MoveToFront(elem)
	return true
}

func (c *certVerifyCache) put(key certVerifyCacheKey, certs []*x509.Certificate) {
	if c == nil || c.maxSize <= 0 || len(certs) == 0 || certs[0] == nil {
		return
	}
	now := c.currentTime()
	expiresAt := now.Add(c.ttl)
	for _, cert := range certs {
		if cert != nil && cert.NotAfter.Before(expiresAt) {
			expiresAt = cert.NotAfter
		}
	}
	if !now.Before(expiresAt) {
		return
	}
	notBefore := certs[0].NotBefore

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.entries[key]; ok {
		entry := elem.Value.(*certVerifyCacheEntry)
		entry.notBefore = notBefore
		entry.expiresAt = expiresAt
		c.lru.MoveToFront(elem)
		return
	}

	if c.lru.Len() >= c.maxSize {
		if oldest := c.lru.Back(); oldest != nil {
			c.removeElementLocked(oldest)
		}
	}

	entry := &certVerifyCacheEntry{
		key:       key,
		notBefore: notBefore,
		expiresAt: expiresAt,
	}
	elem := c.lru.PushFront(entry)
	c.entries[key] = elem
}

func (c *certVerifyCache) removeElementLocked(elem *list.Element) {
	entry := elem.Value.(*certVerifyCacheEntry)
	delete(c.entries, entry.key)
	c.lru.Remove(elem)
}

func (c *certVerifyCache) len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}
