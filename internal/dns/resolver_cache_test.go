package dns

import (
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	miekgdns "github.com/miekg/dns"
	"github.com/xihale/snirect/internal/config"
)

func (r *Resolver) cacheLen() int {
	total := 0
	for i := range r.cacheShards {
		shard := &r.cacheShards[i]
		shard.mu.RLock()
		total += len(shard.cache)
		shard.mu.RUnlock()
	}
	return total
}

func (r *Resolver) msgCacheLen() int {
	total := 0
	for i := range r.cacheShards {
		shard := &r.cacheShards[i]
		shard.mu.RLock()
		total += len(shard.msgCache)
		shard.mu.RUnlock()
	}
	return total
}

func (r *Resolver) hasMsgCacheEntry(key dnsCacheKey) bool {
	shard := r.cacheShard(key.host)
	shard.mu.RLock()
	_, ok := shard.msgCache[key]
	shard.mu.RUnlock()
	return ok
}

func (r *Resolver) withMsgCacheEntry(key dnsCacheKey, fn func(entry *msgCacheEntry)) bool {
	shard := r.cacheShard(key.host)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	entry := shard.msgCache[key]
	if entry == nil {
		return false
	}
	fn(entry)
	return true
}

func TestTouchLastAccessed_ThrottlesWithinInterval(t *testing.T) {
	var ts atomic.Int64
	base := int64(1_000_000_000)
	ts.Store(base)

	// Within the 1ms interval, Store must be skipped.
	touchLastAccessed(&ts, base+dnsCacheTouchInterval-1)
	if got := ts.Load(); got != base {
		t.Fatalf("expected lastAccessed to remain %d within throttle interval, got %d", base, got)
	}

	// At or beyond the 1ms interval, Store must update lastAccessed.
	updated := base + dnsCacheTouchInterval
	touchLastAccessed(&ts, updated)
	if got := ts.Load(); got != updated {
		t.Fatalf("expected lastAccessed to update to %d at throttle boundary, got %d", updated, got)
	}
}

func TestResolver_ShardedCacheCapacityAndDistribution(t *testing.T) {
	t.Run("BelowShardCountUsesShardZero", func(t *testing.T) {
		const cacheCap = 8
		r := &Resolver{
			Config: &config.Config{
				Limit: config.LimitConfig{DNSCacheSize: cacheCap},
			},
		}
		for i := 0; i < 64; i++ {
			r.setCache("small-"+strconv.Itoa(i)+".example.com", "192.0.2.1", miekgdns.TypeA, 300)
		}
		if got := r.cacheLen(); got != cacheCap {
			t.Fatalf("cacheLen() = %d, want %d", got, cacheCap)
		}
		for i := 1; i < dnsCacheShardCount; i++ {
			r.cacheShards[i].mu.RLock()
			n := len(r.cacheShards[i].cache)
			r.cacheShards[i].mu.RUnlock()
			if n != 0 {
				t.Fatalf("expected shard %d to be empty when DNSCacheSize < %d, got %d", i, dnsCacheShardCount, n)
			}
		}
	})

	t.Run("AtOrAboveShardCountSplitsExactLimit", func(t *testing.T) {
		for _, cacheCap := range []int{32, 35, 100} {
			r := &Resolver{
				Config: &config.Config{
					Limit: config.LimitConfig{DNSCacheSize: cacheCap},
				},
			}
			for i := 0; i < cacheCap*8; i++ {
				r.setCache(fmt.Sprintf("sharded-%d-%d.example.com", cacheCap, i), "192.0.2.1", miekgdns.TypeA, 300)
			}
			if got := r.cacheLen(); got > cacheCap {
				t.Fatalf("cap=%d: cacheLen() = %d exceeded limit", cacheCap, got)
			}

			nonEmptyShards := 0
			base := cacheCap / dnsCacheShardCount
			rem := cacheCap % dnsCacheShardCount
			for i := 0; i < dnsCacheShardCount; i++ {
				expectedShardLimit := base
				if i < rem {
					expectedShardLimit++
				}
				r.cacheShards[i].mu.RLock()
				n := len(r.cacheShards[i].cache)
				r.cacheShards[i].mu.RUnlock()
				if n > expectedShardLimit {
					t.Fatalf("cap=%d shard %d len = %d exceeded shard limit %d", cacheCap, i, n, expectedShardLimit)
				}
				if n > 0 {
					nonEmptyShards++
				}
			}
			if nonEmptyShards < 2 {
				t.Fatalf("cap=%d: expected keys distributed across multiple shards, got %d non-empty shard(s)", cacheCap, nonEmptyShards)
			}
		}
	})
}

func TestResolver_GetMsgCache_ConcurrentHits(t *testing.T) {
	r := NewResolver(&config.Config{
		Limit: config.LimitConfig{DNSCacheSize: 10000},
	}, nil)
	defer r.Close()

	const numHosts = 128
	hosts := make([]string, numHosts)
	now := time.Now()
	for i := 0; i < numHosts; i++ {
		host := "msg-" + strconv.Itoa(i) + ".example.com"
		hosts[i] = host
		resp := new(miekgdns.Msg)
		resp.SetQuestion(miekgdns.Fqdn(host), miekgdns.TypeTXT)
		resp.Response = true
		resp.Answer = []miekgdns.RR{
			&miekgdns.TXT{
				Hdr: miekgdns.RR_Header{
					Name:   miekgdns.Fqdn(host),
					Rrtype: miekgdns.TypeTXT,
					Class:  miekgdns.ClassINET,
					Ttl:    300,
				},
				Txt: []string{"ok"},
			},
		}
		r.putMsgCacheEntry(dnsCacheKey{host: host, qType: miekgdns.TypeTXT}, resp, now, 5*time.Minute)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			req := new(miekgdns.Msg)
			for i := 0; i < 500; i++ {
				host := hosts[(worker*17+i)%numHosts]
				req.SetQuestion(miekgdns.Fqdn(host), miekgdns.TypeTXT)
				req.Id = uint16(worker*1000 + i)
				got, ok := r.getMsgCache(host, miekgdns.TypeTXT, req)
				if !ok || got == nil || got.Id != req.Id || len(got.Answer) != 1 {
					errs <- fmt.Errorf("worker %d host %s: unexpected getMsgCache result ok=%v got=%v", worker, host, ok, got)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	r.FlushCache()
	if got := r.msgCacheLen(); got != 0 {
		t.Fatalf("expected msgCacheLen() == 0 after FlushCache, got %d", got)
	}
}
