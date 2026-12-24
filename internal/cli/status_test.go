package cli

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/sysproxy"
)

func resetStatusSeams(t testing.TB) {
	t.Helper()
	origInspect := inspectTrustFn
	origSysProxy := isSystemProxySetFn
	origSvcStatus := serviceStatusFn
	origPortProbe := probeProxyPortFn
	origAppDir := getAppDataDirFn
	origLoadCfg := loadConfigFn

	t.Cleanup(func() {
		inspectTrustFn = origInspect
		isSystemProxySetFn = origSysProxy
		serviceStatusFn = origSvcStatus
		probeProxyPortFn = origPortProbe
		getAppDataDirFn = origAppDir
		loadConfigFn = origLoadCfg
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
	isSystemProxySetFn = func() bool {
		waitBarrier("sysproxy")
		return true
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
	inspectTrustFn = func(cp string) sysproxy.TrustReport {
		time.Sleep(probeDelay)
		return sysproxy.TrustReport{CertPath: cp, CertExists: true}
	}
	isSystemProxySetFn = func() bool {
		time.Sleep(probeDelay)
		return true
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
	for i := 0; i < b.N; i++ {
		_ = gatherStatus()
	}
}
