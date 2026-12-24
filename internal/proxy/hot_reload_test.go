package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/rules"
)

func TestProxyServer_SwapRules_UpdatesPACAndKeepsActiveTunnelOpen(t *testing.T) {
	// Start a local TCP echo server to serve as the CONNECT tunnel upstream.
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upstreamLn.Close()
	go func() {
		for {
			c, err := upstreamLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	_, upstreamPort, err := net.SplitHostPort(upstreamLn.Addr().String())
	if err != nil {
		t.Fatalf("split upstream addr: %v", err)
	}

	r1 := rules.NewRules()
	r1.AlterHostname["alpha.example"] = "front.alpha"
	r1.Hosts["tunnel.example"] = "127.0.0.1"
	r1.Init()

	cfg := &config.Config{
		Server: config.ServerConfig{
			Address: "127.0.0.1",
			Port:    0,
			PACHost: "127.0.0.1",
		},
		Timeout: config.TimeoutConfig{Dial: 5},
	}
	resolver := dns.NewResolver(cfg, r1)
	defer resolver.Close()

	ps := NewProxyServer(cfg, r1, &mockCertificateManager{}, resolver)
	if err := ps.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() { _ = ps.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ps.Shutdown(ctx)
	}()

	proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.Server.Port)

	// 1. Verify initial /pac/ contains alpha.example and not beta.example.
	pac1 := fetchPAC(t, proxyAddr)
	if !strings.Contains(pac1, `"alpha.example": 1`) {
		t.Fatalf("initial PAC missing alpha.example:\n%s", pac1)
	}
	if strings.Contains(pac1, `"beta.example": 1`) {
		t.Fatalf("initial PAC unexpectedly contains beta.example:\n%s", pac1)
	}

	// 2. Establish an active CONNECT tunnel (non-443 direct tunnel to our echo server).
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	reqLine := fmt.Sprintf("CONNECT tunnel.example:%s HTTP/1.1\r\nHost: tunnel.example:%s\r\n\r\n", upstreamPort, upstreamPort)
	if _, err := io.WriteString(conn, reqLine); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}

	// Send payload before rule swap.
	if _, err := io.WriteString(conn, "before-swap\n"); err != nil {
		t.Fatalf("write before-swap: %v", err)
	}
	line, err := br.ReadString('\n')
	if err != nil || line != "before-swap\n" {
		t.Fatalf("read before-swap = (%q, %v), want (%q, nil)", line, err, "before-swap\n")
	}

	// 3. Swap rules atomically while the tunnel is active.
	r2 := rules.NewRules()
	r2.AlterHostname["beta.example"] = "front.beta"
	r2.Hosts["beta.example"] = "203.0.113.77"
	r2.Init()
	ps.SwapRules(r2)

	// 4. Existing tunnel must remain open with zero dropped bytes.
	if _, err := io.WriteString(conn, "after-swap\n"); err != nil {
		t.Fatalf("write after-swap: %v", err)
	}
	line, err = br.ReadString('\n')
	if err != nil || line != "after-swap\n" {
		t.Fatalf("active tunnel broke across SwapRules: got (%q, %v), want (%q, nil)", line, err, "after-swap\n")
	}

	// 5. /pac/ must immediately reflect the swapped ruleset.
	pac2 := fetchPAC(t, proxyAddr)
	if !strings.Contains(pac2, `"beta.example": 1`) {
		t.Fatalf("updated PAC missing beta.example:\n%s", pac2)
	}
	if strings.Contains(pac2, `"alpha.example": 1`) {
		t.Fatalf("updated PAC still contains stale alpha.example:\n%s", pac2)
	}

	// 6. Resolver must also reflect the swapped host override immediately.
	ip, err := resolver.Resolve(context.Background(), "beta.example", nil)
	if err != nil || ip != "203.0.113.77" {
		t.Fatalf("resolver.Resolve(beta.example) = (%q, %v), want (203.0.113.77, nil)", ip, err)
	}
}

func fetchPAC(t *testing.T, proxyAddr string) string {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + proxyAddr + "/pac/")
	if err != nil {
		t.Fatalf("GET /pac/: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /pac/ body: %v", err)
	}
	return string(body)
}

func TestProxyServer_SwapRules_ConcurrentRace(t *testing.T) {
	rA := rules.NewRules()
	rA.AlterHostname["a.example"] = "sni-a.example"
	rA.Hosts["a.example"] = "198.51.100.1"
	rA.Init()

	rB := rules.NewRules()
	rB.AlterHostname["b.example"] = "sni-b.example"
	rB.Hosts["b.example"] = "198.51.100.2"
	rB.Init()

	cfg := &config.Config{
		Server: config.ServerConfig{PACHost: "127.0.0.1", Port: 7654},
	}
	resolver := dns.NewResolver(cfg, rA)
	defer resolver.Close()
	ps := NewProxyServer(cfg, rA, &mockCertificateManager{}, resolver)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Concurrent rule swappers
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				if i%2 == 0 {
					ps.SwapRules(rB)
				} else {
					ps.SwapRules(rA)
				}
			}
		}
	}()

	// Concurrent PAC readers
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					rr := httptest.NewRecorder()
					ps.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/pac/", nil))
					if rr.Code != http.StatusOK {
						t.Errorf("PAC status = %d", rr.Code)
						return
					}
				}
			}
		}()
	}

	// Concurrent CONNECT routing & SNI evaluation
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = ps.shouldIntercept("a.example", "443")
					_ = ps.shouldIntercept("b.example", "443")
					_ = ps.determineSNI("a.example", "a.example")
					_ = ps.determineSNI("b.example", "b.example")
				}
			}
		}()
	}

	// Concurrent DNS resolution
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = resolver.Resolve(context.Background(), "a.example", nil)
					_, _ = resolver.Resolve(context.Background(), "b.example", nil)
				}
			}
		}()
	}

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()
}
