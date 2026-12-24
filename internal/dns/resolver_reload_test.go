package dns

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	miekgdns "github.com/miekg/dns"
	"github.com/xihale/snirect/internal/config"
	ruleslib "github.com/xihale/snirect/internal/rules"
)

type countingDNSBackend struct {
	calls atomic.Int32
	ip    string
}

func (b *countingDNSBackend) Exchange(m *miekgdns.Msg) (*miekgdns.Msg, string, error) {
	b.calls.Add(1)
	return makeDNSResponse(miekgdns.TypeA, []string{b.ip}, 300), "mock-upstream", nil
}

func TestResolver_SwapRules_UpdatesHostOverridesAndFlushesCache(t *testing.T) {
	backend := &countingDNSBackend{ip: "198.51.100.10"}
	r := &Resolver{
		Config:  &config.Config{},
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}
	r.rules.Store(ruleslib.NewRules())

	// 1. First lookup hits backend and populates cache.
	ip, err := r.Resolve(context.Background(), "api.example.test", nil)
	if err != nil || ip != "198.51.100.10" {
		t.Fatalf("first Resolve = (%q, %v), want (198.51.100.10, nil)", ip, err)
	}
	if backend.calls.Load() != 1 {
		t.Fatalf("backend calls = %d, want 1", backend.calls.Load())
	}

	// 2. Second lookup is served from cache (backend still 1).
	ip, err = r.Resolve(context.Background(), "api.example.test", nil)
	if err != nil || ip != "198.51.100.10" {
		t.Fatalf("cached Resolve = (%q, %v), want (198.51.100.10, nil)", ip, err)
	}
	if backend.calls.Load() != 1 {
		t.Fatalf("backend calls after cache hit = %d, want 1", backend.calls.Load())
	}

	// 3. SwapRules installs a host IP override and flushes cache.
	r2 := ruleslib.NewRules()
	r2.Hosts["api.example.test"] = "203.0.113.42"
	r2.Init()
	r.SwapRules(r2)

	ip, err = r.Resolve(context.Background(), "api.example.test", nil)
	if err != nil || ip != "203.0.113.42" {
		t.Fatalf("overridden Resolve = (%q, %v), want (203.0.113.42, nil)", ip, err)
	}

	// 4. SwapRules back to empty rules flushes cache so backend is queried again.
	backend.ip = "198.51.100.20"
	r.SwapRules(ruleslib.NewRules())

	ip, err = r.Resolve(context.Background(), "api.example.test", nil)
	if err != nil || ip != "198.51.100.20" {
		t.Fatalf("post-flush Resolve = (%q, %v), want (198.51.100.20, nil)", ip, err)
	}
	if backend.calls.Load() != 2 {
		t.Fatalf("backend calls after flush = %d, want 2", backend.calls.Load())
	}
}

func TestResolver_SwapRules_ConcurrentRace(t *testing.T) {
	backend := &countingDNSBackend{ip: "198.51.100.1"}
	rA := ruleslib.NewRules()
	rA.Hosts["host.example.test"] = "203.0.113.1"
	rA.Init()

	rB := ruleslib.NewRules()
	rB.Hosts["host.example.test"] = "203.0.113.2"
	rB.Init()

	r := &Resolver{
		Config:  &config.Config{},
		backend: backend,
		cache:   make(map[dnsCacheKey]*cacheEntry),
	}
	r.rules.Store(rA)

	stop := make(chan struct{})
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				if i%2 == 0 {
					r.SwapRules(rB)
				} else {
					r.SwapRules(rA)
				}
			}
		}
	}()

	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					ip, err := r.Resolve(context.Background(), "host.example.test", nil)
					if err != nil {
						t.Errorf("Resolve error: %v", err)
						return
					}
					if ip != "203.0.113.1" && ip != "203.0.113.2" {
						t.Errorf("unexpected IP %q", ip)
						return
					}
				}
			}
		}()
	}

	time.Sleep(100 * time.Millisecond)
	close(stop)
	wg.Wait()
}
