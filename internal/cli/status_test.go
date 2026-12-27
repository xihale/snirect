package cli

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/sysproxy"
)

func resetStatusSeams(t testing.TB) {
	t.Helper()
	resetCLISeams(t)
	origFetch := fetchProxyStatsFn
	origProbe := probeProxyPortFn
	origTimeout := statusHTTPTimeout
	origSysProxyStatus := systemProxyStatusFn
	origSvcStatus := serviceStatusFn
	origAppDir := getAppDataDirFn
	origLoadCfg := loadConfigFn

	t.Cleanup(func() {
		fetchProxyStatsFn = origFetch
		probeProxyPortFn = origProbe
		statusHTTPTimeout = origTimeout
		systemProxyStatusFn = origSysProxyStatus
		serviceStatusFn = origSvcStatus
		getAppDataDirFn = origAppDir
		loadConfigFn = origLoadCfg
	})
}

func TestFetchProxyStats_LiveServerAndBypassesEnvProxy(t *testing.T) {
	resetStatusSeams(t)

	// Configure an unreachable HTTP_PROXY to confirm fetchProxyStats bypasses
	// system proxy environment variables when querying 127.0.0.1.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")

	cfg := &config.Config{
		Server:  config.ServerConfig{Address: "127.0.0.1", Port: 0},
		Timeout: config.TimeoutConfig{Dial: 5},
	}
	srv := proxy.NewProxyServer(cfg, rules.NewRules(), nil, nil)
	if err := srv.Listen(); err != nil {
		t.Fatalf("srv.Listen: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve()
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-serveErr
	})

	stats, err := fetchProxyStats(cfg.Server.Port)
	if err != nil {
		t.Fatalf("fetchProxyStats error: %v", err)
	}
	if stats == nil {
		t.Fatal("expected non-nil stats")
	}
	if stats.ActiveConns != 0 || stats.MITMHits != 0 || stats.PassthroughHits != 0 {
		t.Fatalf("unexpected initial stats: %+v", *stats)
	}
}

func TestFetchProxyStats_Non200AndInvalidPort(t *testing.T) {
	resetStatusSeams(t)

	if _, err := fetchProxyStats(0); err == nil {
		t.Fatal("expected error for port 0")
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer ts.Close()

	port := ts.Listener.Addr().(*net.TCPAddr).Port
	if _, err := fetchProxyStats(port); err == nil {
		t.Fatal("expected error for non-200 status endpoint")
	}
}

func TestGatherStatus_LiveStatsAndPortProbeFallback(t *testing.T) {
	t.Run("uses live stats when HTTP probe succeeds", func(t *testing.T) {
		resetStatusSeams(t)
		config.SetAppDataDirForTest(t, t.TempDir())
		inspectTrustFn = func(string) sysproxy.TrustReport { return sysproxy.TrustReport{} }

		probeCalled := false
		probeProxyPortFn = func(port int) portProbe {
			probeCalled = true
			return portProbe{}
		}
		fetchProxyStatsFn = func(port int) (*proxy.Stats, error) {
			return &proxy.Stats{
				UptimeSeconds:   125,
				ActiveConns:     4,
				MITMHits:        12,
				PassthroughHits: 5,
				BytesSent:       2048,
				BytesReceived:   4096,
			}, nil
		}

		v := gatherStatus()
		if probeCalled {
			t.Fatal("expected probeProxyPortFn to be skipped when live stats succeed")
		}
		if v.stats == nil {
			t.Fatal("expected v.stats to be populated")
		}
		if !v.portOccupied || v.portOwner != "snirect" {
			t.Fatalf("got portOccupied=%v portOwner=%q, want true, snirect", v.portOccupied, v.portOwner)
		}
		if v.stats.MITMHits != 12 || v.stats.PassthroughHits != 5 {
			t.Fatalf("unexpected stats: %+v", *v.stats)
		}
	})

	t.Run("falls back to probeProxyPort when HTTP probe fails", func(t *testing.T) {
		resetStatusSeams(t)
		config.SetAppDataDirForTest(t, t.TempDir())
		inspectTrustFn = func(string) sysproxy.TrustReport { return sysproxy.TrustReport{} }

		fetchProxyStatsFn = func(port int) (*proxy.Stats, error) {
			return nil, errors.New("connection refused")
		}
		probeCalled := false
		probeProxyPortFn = func(port int) portProbe {
			probeCalled = true
			return portProbe{occupied: true, owner: "nginx"}
		}

		v := gatherStatus()
		if !probeCalled {
			t.Fatal("expected fallback to probeProxyPortFn")
		}
		if v.stats != nil {
			t.Fatalf("expected nil stats on fallback, got %+v", *v.stats)
		}
		if !v.portOccupied || v.portOwner != "nginx" {
			t.Fatalf("got portOccupied=%v portOwner=%q, want true, nginx", v.portOccupied, v.portOwner)
		}
	})
}

func TestRenderStatusTo_WithAndWithoutStats(t *testing.T) {
	t.Run("renders live runtime metrics when daemon stats are present", func(t *testing.T) {
		var out bytes.Buffer
		renderStatusTo(&out, statusView{
			appDir:       "/tmp/snirect",
			configPort:   8080,
			portOccupied: true,
			portOwner:    "snirect",
			stats: &proxy.Stats{
				UptimeSeconds:   3665,
				ActiveConns:     3,
				MITMHits:        42,
				PassthroughHits: 11,
				BytesSent:       1536,
				BytesReceived:   2 * 1024 * 1024,
			},
		})
		got := out.String()
		for _, want := range []string{
			"8080 in use by snirect",
			"Uptime:    1h 1m 5s",
			"Conns:     3 active",
			"Hits:      42 MITM, 11 passthrough",
			"Traffic:   1.5 KiB sent, 2.0 MiB received",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("status output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("renders fallback port probe output without runtime metrics when daemon is down", func(t *testing.T) {
		var out bytes.Buffer
		renderStatusTo(&out, statusView{
			appDir:       "/tmp/snirect",
			configPort:   8080,
			portOccupied: false,
		})
		got := out.String()
		if !strings.Contains(got, "8080 not listening") {
			t.Fatalf("expected not listening message:\n%s", got)
		}
		for _, unwanted := range []string{"Uptime:", "Conns:", "Hits:", "Traffic:"} {
			if strings.Contains(got, unwanted) {
				t.Fatalf("unexpected metric line %q when stats are nil:\n%s", unwanted, got)
			}
		}
	})
}

func TestGatherStatus_RunsProbesConcurrently(t *testing.T) {
	resetStatusSeams(t)

	appDir := t.TempDir()
	var loadCalls atomic.Int32
	getAppDataDirFn = func() (string, error) { return appDir, nil }
	loadConfigFn = func(path string) (*config.Config, error) {
		loadCalls.Add(1)
		return &config.Config{
			Server: config.ServerConfig{Port: 7654},
			Log:    config.LogConfig{File: "snirect.log"},
		}, nil
	}
	fetchProxyStatsFn = func(port int) (*proxy.Stats, error) {
		return nil, errors.New("connection refused")
	}

	started := make(chan string, 4)
	release := make(chan struct{})
	waitBarrier := func(name string) {
		started <- name
		select {
		case <-release:
		case <-time.After(2 * time.Second):
		}
	}

	inspectTrustFn = func(cp string) sysproxy.TrustReport {
		waitBarrier("trust")
		return sysproxy.TrustReport{
			CertPath:   cp,
			CertExists: true,
			System:     sysproxy.StoreTrust{Name: "System", Present: true, State: sysproxy.TrustInstalled},
		}
	}
	systemProxyStatusFn = func() sysproxy.ProxyStatus {
		waitBarrier("sysproxy")
		return sysproxy.ProxyStatus{Enabled: true, Mode: sysproxy.ProxyModeGlobal}
	}
	serviceStatusFn = func() (bool, bool, string) {
		waitBarrier("service")
		return true, true, "active"
	}
	probeProxyPortFn = func(port int) portProbe {
		waitBarrier("port")
		return portProbe{occupied: true, owner: "snirect"}
	}

	done := make(chan statusView, 1)
	go func() {
		done <- gatherStatus()
	}()

	seen := make(map[string]bool, 4)
	timeout := time.After(1 * time.Second)
	for len(seen) < 4 {
		select {
		case name := <-started:
			seen[name] = true
		case <-timeout:
			close(release)
			t.Fatalf("expected all 4 status probes to overlap concurrently, only saw %v", seen)
		}
	}
	close(release)

	v := <-done

	if got := loadCalls.Load(); got != 1 {
		t.Fatalf("loadConfigFn calls = %d, want 1", got)
	}
	if v.appDir != appDir {
		t.Fatalf("appDir = %q, want %q", v.appDir, appDir)
	}
	if v.configPort != 7654 || v.logFile != "snirect.log" || v.configErr != "" {
		t.Fatalf("unexpected config fields: port=%d logFile=%q err=%q", v.configPort, v.logFile, v.configErr)
	}
	if !v.trustReport.CertExists || v.trustReport.System.State != sysproxy.TrustInstalled {
		t.Fatalf("unexpected trustReport: %+v", v.trustReport)
	}
	if !v.systemProxy {
		t.Fatal("expected systemProxy=true")
	}
	if !v.svcInstalled || !v.svcRunning || v.svcDetail != "active" {
		t.Fatalf("unexpected service status: installed=%v running=%v detail=%q", v.svcInstalled, v.svcRunning, v.svcDetail)
	}
	if !v.portOccupied || v.portOwner != "snirect" || v.portErr != "" {
		t.Fatalf("unexpected port probe: occupied=%v owner=%q err=%q", v.portOccupied, v.portOwner, v.portErr)
	}
}

func BenchmarkGatherStatus(b *testing.B) {
	resetStatusSeams(b)

	appDir := b.TempDir()
	const probeDelay = 20 * time.Millisecond

	getAppDataDirFn = func() (string, error) { return appDir, nil }
	loadConfigFn = func(path string) (*config.Config, error) {
		return &config.Config{
			Server: config.ServerConfig{Port: 7654},
			Log:    config.LogConfig{File: "snirect.log"},
		}, nil
	}
	fetchProxyStatsFn = func(port int) (*proxy.Stats, error) {
		return nil, errors.New("connection refused")
	}
	inspectTrustFn = func(cp string) sysproxy.TrustReport {
		time.Sleep(probeDelay)
		return sysproxy.TrustReport{CertPath: cp, CertExists: true}
	}
	systemProxyStatusFn = func() sysproxy.ProxyStatus {
		time.Sleep(probeDelay)
		return sysproxy.ProxyStatus{Enabled: true, Mode: sysproxy.ProxyModeGlobal}
	}
	serviceStatusFn = func() (bool, bool, string) {
		time.Sleep(probeDelay)
		return true, true, "active"
	}
	probeProxyPortFn = func(port int) portProbe {
		time.Sleep(probeDelay)
		return portProbe{occupied: true, owner: "snirect"}
	}

	b.ResetTimer()
	for b.Loop() {
		_ = gatherStatus()
	}
}
