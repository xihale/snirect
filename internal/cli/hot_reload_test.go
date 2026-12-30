package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
	"github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/logger"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/service"
	"github.com/xihale/snirect/internal/update"
)

func TestRuleFileWatcher_Debounce(t *testing.T) {
	dir := t.TempDir()
	upstreamPath := filepath.Join(dir, "rules_upstream.json")
	customPath := filepath.Join(dir, "custom.toml")
	unrelatedPath := filepath.Join(dir, "unrelated.txt")

	synctest.Test(t, func(t *testing.T) {
		fsEvents := make(chan fsnotify.Event)
		fsErrors := make(chan error)
		var closed atomic.Bool

		w := newRuleFileWatcherWithChannels(
			[]string{upstreamPath, customPath},
			80*time.Millisecond,
			fsEvents,
			fsErrors,
			func() error {
				closed.Store(true)
				return nil
			},
		)
		defer func() {
			if err := w.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
			if !closed.Load() {
				t.Error("expected close callback to be invoked")
			}
		}()

		expectNoEvent := func(msg string) {
			t.Helper()
			select {
			case <-w.Events():
				t.Fatal(msg)
			default:
			}
		}

		expectEvent := func(msg string) {
			t.Helper()
			select {
			case <-w.Events():
			default:
				t.Fatal(msg)
			}
		}

		// 1. Unrelated file writes and non-reload ops must not trigger reload.
		fsEvents <- fsnotify.Event{Name: unrelatedPath, Op: fsnotify.Write}
		fsEvents <- fsnotify.Event{Name: customPath, Op: fsnotify.Chmod}
		synctest.Wait()
		time.Sleep(200 * time.Millisecond)
		synctest.Wait()
		expectNoEvent("unrelated file or chmod event triggered watcher")

		// 2. Five-event burst spaced 15ms apart coalesces into a single debounced signal.
		for i := 0; i < 5; i++ {
			fsEvents <- fsnotify.Event{Name: customPath, Op: fsnotify.Write}
			synctest.Wait()
			if i < 4 {
				time.Sleep(15 * time.Millisecond)
				synctest.Wait()
			}
		}
		// Must not fire before the full 80ms debounce window elapses after the last event.
		time.Sleep(79 * time.Millisecond)
		synctest.Wait()
		expectNoEvent("debounced event fired before debounce window elapsed")

		// Fires right at 80ms after the last event in the burst.
		time.Sleep(1 * time.Millisecond)
		synctest.Wait()
		expectEvent("expected debounced event after five-event burst")

		// 3. No duplicate trailing signal fires after another full window.
		time.Sleep(200 * time.Millisecond)
		synctest.Wait()
		expectNoEvent("unexpected duplicate debounced event")

		// 4. Events in separate debounce windows produce separate reload signals.
		fsEvents <- fsnotify.Event{Name: upstreamPath, Op: fsnotify.Rename}
		synctest.Wait()
		time.Sleep(80 * time.Millisecond)
		synctest.Wait()
		expectEvent("expected first signal for upstream rename window")

		fsEvents <- fsnotify.Event{Name: customPath, Op: fsnotify.Write}
		synctest.Wait()
		time.Sleep(80 * time.Millisecond)
		synctest.Wait()
		expectEvent("expected second signal for subsequent custom write window")

		time.Sleep(200 * time.Millisecond)
		synctest.Wait()
		expectNoEvent("unexpected trailing event after separate windows")
	})
}

func TestRuleFileWatcher_AtomicRenameAndDebounce(t *testing.T) {
	dir := t.TempDir()
	upstreamPath := filepath.Join(dir, "rules_upstream.json")
	customPath := filepath.Join(dir, "custom.toml")
	unrelatedPath := filepath.Join(dir, "unrelated.txt")

	w, err := newRuleFileWatcher([]string{upstreamPath, customPath}, 80*time.Millisecond)
	if err != nil {
		t.Fatalf("newRuleFileWatcher: %v", err)
	}
	defer func() { _ = w.Close() }()

	// 1. Unrelated file writes must not trigger reload.
	if err := os.WriteFile(unrelatedPath, []byte("ignore me"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.Events():
		t.Fatal("unrelated file triggered watcher event")
	case <-time.After(180 * time.Millisecond):
	}

	// 2. Single-file update to custom.toml triggers reload within 1s.
	body := "[hosts]\n\"single.example\" = \"1.2.3.4\"\n"
	if err := os.WriteFile(customPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.Events():
	case <-time.After(time.Second):
		t.Fatal("expected watcher event after custom.toml update")
	}

	// 3. Atomic write-temp + rename to rules_upstream.json triggers reload within 1s.
	tmpPath := upstreamPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(`[[["atomic.example"], "front.atomic", "9.9.9.9"]]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpPath, upstreamPath); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.Events():
	case <-time.After(time.Second):
		t.Fatal("expected event after atomic rename of rules_upstream.json")
	}
}

func TestLiveHotReload_FileWatcherSIGHUPAndInvalidFiles(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	upstreamPath := filepath.Join(dir, "rules_upstream.json")
	customPath := filepath.Join(dir, "custom.toml")

	// Start a local TCP echo server to verify active CONNECT tunnels stay open.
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

	initialCfg := fmt.Sprintf("[rules]\ncustom_file = %q\n", "custom.toml")
	if err := os.WriteFile(cfgPath, []byte(initialCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upstreamPath, []byte(`[[["initial-upstream.example"], "front.init", "198.51.100.1"]]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customPath, []byte("[hosts]\n\"tunnel.live\" = \"127.0.0.1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cfg.Server.Address = "127.0.0.1"
	cfg.Server.Port = 0
	cfg.Server.PACHost = "127.0.0.1"

	r, err := loadActiveRules(cfg, dir)
	if err != nil {
		t.Fatalf("loadActiveRules: %v", err)
	}

	resolver := dns.NewResolver(cfg, r)
	defer resolver.Close()
	srv := proxy.NewProxyServer(cfg, r, nil, resolver)
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	proxyErr := make(chan error, 1)
	go func() { proxyErr <- srv.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	env := &ProxyEnv{
		Cfg:        cfg,
		AppDir:     dir,
		ConfigPath: cfgPath,
		resolver:   resolver,
		Server:     srv,
	}

	watcher, err := newRuleFileWatcher(env.watchedRulePaths(cfg), 80*time.Millisecond)
	if err != nil {
		t.Fatalf("newRuleFileWatcher: %v", err)
	}
	defer func() { _ = watcher.Close() }()

	stopSig := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)
	loopDone := make(chan error, 1)
	onReload := func() {
		if updatedPaths, err := env.ReloadRules(); err == nil {
			watcher.UpdatePaths(updatedPaths)
		}
	}
	go func() {
		loopDone <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, watcher.Events(), onReload, nil, 0, 0)
	}()
	defer func() {
		stopSig <- syscall.SIGTERM
		<-loopDone
	}()

	proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.Server.Port)
	fetchPACBody := func() string {
		client := &http.Client{Timeout: 2 * time.Second}
		resp, err := client.Get("http://" + proxyAddr + "/pac/")
		if err != nil {
			t.Fatalf("GET /pac/: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	waitPACContains := func(want string, expectPresent bool) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			body := fetchPACBody()
			if strings.Contains(body, want) == expectPresent {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for PAC contains(%q)==%v", want, expectPresent)
	}

	// 1. Open an active CONNECT tunnel before any file edits.
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "CONNECT tunnel.live:%s HTTP/1.1\r\nHost: tunnel.live:%s\r\n\r\n", upstreamPort, upstreamPort); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: resp=%v err=%v", resp, err)
	}

	// 2. Atomically replace rules_upstream.json -> live reload within 1s, tunnel stays open.
	tmp := upstreamPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(`[[["live-upstream.example"], "front.live", "198.51.100.2"]]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, upstreamPath); err != nil {
		t.Fatal(err)
	}
	waitPACContains(`"live-upstream.example": 1`, true)

	// Verify active tunnel is still alive after upstream reload.
	if _, err := io.WriteString(conn, "ping-1\n"); err != nil {
		t.Fatalf("write ping-1: %v", err)
	}
	if line, err := br.ReadString('\n'); err != nil || line != "ping-1\n" {
		t.Fatalf("tunnel broken after upstream reload: got (%q, %v)", line, err)
	}

	// 3. Edit custom.toml -> live reload within 1s.
	customV2 := "[hosts]\n\"tunnel.live\" = \"127.0.0.1\"\n\"live-custom.example\" = \"203.0.113.55\"\n[alter_hostname]\n\"live-custom.example\" = \"sni.custom\"\n"
	if err := os.WriteFile(customPath, []byte(customV2), 0o600); err != nil {
		t.Fatal(err)
	}
	waitPACContains(`"live-custom.example": 1`, true)

	// 4. Write malformed JSON to rules_upstream.json -> previous active rules stay intact!
	if err := os.WriteFile(upstreamPath, []byte(`{not valid json`), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	pacAfterBadJSON := fetchPACBody()
	if !strings.Contains(pacAfterBadJSON, `"live-upstream.example": 1`) || !strings.Contains(pacAfterBadJSON, `"live-custom.example": 1`) {
		t.Fatalf("invalid upstream JSON wiped active rules:\n%s", pacAfterBadJSON)
	}

	// Restore valid upstream JSON, then test invalid TOML in custom.toml.
	if err := os.WriteFile(upstreamPath, []byte(`[[["live-upstream.example"], "front.live", "198.51.100.2"]]`), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if err := os.WriteFile(customPath, []byte(`[hosts\nbroken =`), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	pacAfterBadTOML := fetchPACBody()
	if !strings.Contains(pacAfterBadTOML, `"live-custom.example": 1`) {
		t.Fatalf("invalid custom TOML wiped active rules:\n%s", pacAfterBadTOML)
	}

	// Restore valid custom.toml, then update config.toml with exclude and trigger SIGHUP.
	if err := os.WriteFile(customPath, []byte(customV2), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgWithExclude := "[rules]\ncustom_file = \"custom.toml\"\nexclude = [\"live-upstream.example\"]\n"
	if err := os.WriteFile(cfgPath, []byte(cfgWithExclude), 0o600); err != nil {
		t.Fatal(err)
	}
	reloadSig <- syscall.SIGHUP
	waitPACContains(`"live-upstream.example": 1`, false)

	// Active tunnel must STILL be open after SIGHUP!
	if _, err := io.WriteString(conn, "ping-after-sighup\n"); err != nil {
		t.Fatalf("write ping-after-sighup: %v", err)
	}
	if line, err := br.ReadString('\n'); err != nil || line != "ping-after-sighup\n" {
		t.Fatalf("tunnel broken after SIGHUP: got (%q, %v)", line, err)
	}
}

func TestServiceReloadCmd_SuccessAndWindowsUnsupported(t *testing.T) {
	origReload := serviceReloadFn
	origStatus := serviceStatusFn
	t.Cleanup(func() {
		serviceReloadFn = origReload
		serviceStatusFn = origStatus
	})

	t.Run("success", func(t *testing.T) {
		var called atomic.Int32
		serviceReloadFn = func() error {
			called.Add(1)
			return nil
		}
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := serviceReloadCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("service reload error: %v", err)
		}
		if called.Load() != 1 || !strings.Contains(out.String(), "Service reloaded") {
			t.Fatalf("unexpected result: calls=%d out=%q", called.Load(), out.String())
		}
	})

	t.Run("windows unsupported while running", func(t *testing.T) {
		serviceReloadFn = func() error { return service.ErrReloadUnsupported }
		serviceStatusFn = func() (bool, bool, string) { return true, true, "running" }
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := serviceReloadCmd.RunE(cmd, nil); err != nil {
			t.Fatalf("expected nil error on Windows fallback, got: %v", err)
		}
		if !strings.Contains(out.String(), "file watcher") {
			t.Fatalf("expected file watcher guidance in output, got: %q", out.String())
		}
	})
}

func TestRulesUpdateCmd_SignalsRunningService(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "rules_upstream.json")
	cfgPath := filepath.Join(dir, "config.toml")
	cfgBody := "[rules]\ncache_file = " + `"` + filepath.ToSlash(cachePath) + `"` + "\n" +
		`upstream_urls = ["https://primary.test/rules.json"]` + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	origConfigFile := configFile
	origSyncFn := newRuleSyncClientFn
	origCheck := rulesUpdateCheck
	origReset := rulesUpdateReset
	origReload := serviceReloadFn
	origStatus := serviceStatusFn
	t.Cleanup(func() {
		configFile = origConfigFile
		newRuleSyncClientFn = origSyncFn
		rulesUpdateCheck = origCheck
		rulesUpdateReset = origReset
		serviceReloadFn = origReload
		serviceStatusFn = origStatus
	})

	configFile = cfgPath
	rulesUpdateCheck = false
	rulesUpdateReset = false
	newRuleSyncClientFn = func(r *rules.Rules) *update.RuleSyncClient {
		c := update.NewRuleSyncClient(r, nil)
		c.Do = func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`[[["reloaded.example"], "", "7.7.7.7"]]`)),
			}, nil
		}
		return c
	}

	var reloadCalls atomic.Int32
	serviceStatusFn = func() (bool, bool, string) { return true, true, "running" }
	serviceReloadFn = func() error {
		reloadCalls.Add(1)
		return nil
	}

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runRulesUpdate(cmd, nil); err != nil {
		t.Fatalf("runRulesUpdate error: %v", err)
	}
	if reloadCalls.Load() != 1 {
		t.Fatalf("expected 1 explicit service reload signal, got %d", reloadCalls.Load())
	}
	if !strings.Contains(out.String(), "Signaled running service") {
		t.Fatalf("expected reload signal message in output, got:\n%s", out.String())
	}
}

func TestRunTestCmd_UsesLayeredRulesConsistentlyWithRulesMatch(t *testing.T) {
	dir := t.TempDir()
	upstreamPath := filepath.Join(dir, "rules_upstream.json")
	customPath := filepath.Join(dir, "custom.toml")

	if err := os.WriteFile(upstreamPath, []byte(`[[["upstream-only.test"], "front.upstream.test", "127.0.0.1"]]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customPath, []byte(`
[hosts]
"custom-only.test" = "127.0.0.1"
[alter_hostname]
"custom-only.test" = "front.custom.test"
`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Rules: config.RulesConfig{
			CacheFile:  "rules_upstream.json",
			CustomFile: "custom.toml",
			Exclude:    []string{"github.com"},
		},
	}

	origLoadCfg := loadAppConfigFn
	origJSON := testJSONFlag
	origTimeout := testTimeoutSec
	origPort := testPortFlag
	t.Cleanup(func() {
		loadAppConfigFn = origLoadCfg
		testJSONFlag = origJSON
		testTimeoutSec = origTimeout
		testPortFlag = origPort
	})

	loadAppConfigFn = func() (*config.Config, string, error) {
		return cfg, dir, nil
	}
	testJSONFlag = true
	testTimeoutSec = 1
	testPortFlag = 1 // unused loopback port so stage 3 fails fast without external network

	runStage1Detail := func(host string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetContext(context.Background())
		_ = runTestCmd(cmd, []string{host}) // stage 3 TCP dial is expected to fail on port 1

		var res diag.HostTestResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal test JSON for %s: %v\nraw:\n%s", host, err, out.String())
		}
		if len(res.Stages) == 0 {
			t.Fatalf("no stages returned for %s", host)
		}
		return res.Stages[0].Detail
	}

	if got := runStage1Detail("upstream-only.test"); !strings.Contains(got, "front.upstream.test") {
		t.Errorf("snirect test(upstream-only.test) stage 1 = %q, want front.upstream.test", got)
	}
	if got := runStage1Detail("custom-only.test"); !strings.Contains(got, "front.custom.test") {
		t.Errorf("snirect test(custom-only.test) stage 1 = %q, want front.custom.test", got)
	}
	if got := runStage1Detail("github.com"); !strings.Contains(got, "unchanged") {
		t.Errorf("snirect test(github.com) excluded host stage 1 = %q, want unchanged SNI", got)
	}
}

func TestLiveHotReload_CustomPACFileWatcher(t *testing.T) {
	dir := t.TempDir()
	config.SetAppDataDirForTest(t, dir)

	cfgPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[rules]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cfg.Server.Address = "127.0.0.1"
	cfg.Server.Port = 0
	cfg.Server.PACHost = "127.0.0.1"

	r, err := loadActiveRules(cfg, dir)
	if err != nil {
		t.Fatalf("loadActiveRules: %v", err)
	}

	resolver := dns.NewResolver(cfg, r)
	defer resolver.Close()
	srv := proxy.NewProxyServer(cfg, r, nil, resolver)
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	proxyErr := make(chan error, 1)
	go func() { proxyErr <- srv.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	env := &ProxyEnv{
		Cfg:        cfg,
		AppDir:     dir,
		ConfigPath: cfgPath,
		resolver:   resolver,
		Server:     srv,
	}

	watched := env.watchedRulePaths(cfg)
	customPACPath := config.CustomPACPath(dir)
	legacyPACPath := filepath.Join(dir, config.LegacyPACFileName)
	var hasCustomPAC, hasLegacyPAC bool
	for _, p := range watched {
		if p == customPACPath {
			hasCustomPAC = true
		}
		if p == legacyPACPath {
			hasLegacyPAC = true
		}
	}
	if !hasCustomPAC || !hasLegacyPAC {
		t.Fatalf("watchedRulePaths(%q) = %v, want both %q and %q", dir, watched, customPACPath, legacyPACPath)
	}

	watcher, err := newRuleFileWatcher(watched, 80*time.Millisecond)
	if err != nil {
		t.Fatalf("newRuleFileWatcher: %v", err)
	}
	defer func() { _ = watcher.Close() }()

	stopSig := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)
	loopDone := make(chan error, 1)
	onReload := func() {
		if updatedPaths, err := env.ReloadRules(); err == nil {
			watcher.UpdatePaths(updatedPaths)
		}
	}
	go func() {
		loopDone <- runProxyLoop(srv, proxyErr, stopSig, reloadSig, watcher.Events(), onReload, nil, 0, 0)
	}()
	defer func() {
		stopSig <- syscall.SIGTERM
		<-loopDone
	}()

	proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.Server.Port)
	fetchPACBody := func() string {
		client := &http.Client{Timeout: 2 * time.Second}
		resp, err := client.Get("http://" + proxyAddr + "/pac/")
		if err != nil {
			t.Fatalf("GET /pac/: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	waitPACContains := func(want string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(fetchPACBody(), want) {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for PAC to contain %q, last body:\n%s", want, fetchPACBody())
	}

	// 1. Initially serves dynamic PAC (warming the PAC cache).
	initialBody := fetchPACBody()
	if !strings.Contains(initialBody, "FindProxyForURL") {
		t.Fatalf("unexpected initial PAC body:\n%s", initialBody)
	}

	// 2. Creating pac.custom triggers watcher reload and updates /pac/.
	v1 := `function FindProxyForURL(url, host) { return "PROXY {{host}}:{{port}}"; /* custom-v1 */ }`
	if err := os.WriteFile(customPACPath, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	waitPACContains(fmt.Sprintf(`PROXY 127.0.0.1:%d"; /* custom-v1 */`, cfg.Server.Port))

	// 3. Editing pac.custom triggers watcher reload and updates /pac/.
	v2 := `function FindProxyForURL(url, host) { return "PROXY {{host}}:{{port}}"; /* custom-v2 */ }`
	if err := os.WriteFile(customPACPath, []byte(v2), 0o600); err != nil {
		t.Fatal(err)
	}
	waitPACContains(`/* custom-v2 */`)

	// 4. Removing pac.custom triggers watcher reload and falls back to dynamic PAC.
	if err := os.Remove(customPACPath); err != nil {
		t.Fatal(err)
	}
	waitPACContains(`"bsky.app": 1`)
}

func TestProxyEnvReloadRules_NonRuleWarningAndLogDistinction(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	customPath := filepath.Join(dir, "custom.toml")
	logPath := filepath.Join(dir, "reload.log")

	logger.SetConsoleEnabled(false)
	t.Cleanup(func() {
		_ = logger.Close()
		logger.SetConsoleEnabled(true)
	})
	if err := logger.SetOutput(logPath); err != nil {
		t.Fatalf("logger.SetOutput() error = %v", err)
	}

	readNewLogs := func(offset *int64) string {
		t.Helper()
		if err := logger.Flush(); err != nil {
			t.Fatalf("logger.Flush() error = %v", err)
		}
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("ReadFile(%s) error = %v", logPath, err)
		}
		chunk := string(data[*offset:])
		*offset = int64(len(data))
		return chunk
	}

	initialCfg := "[server]\nport = 7654\n[rules]\ncustom_file = \"custom.toml\"\n"
	if err := os.WriteFile(cfgPath, []byte(initialCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customPath, []byte("[hosts]\n\"init.example\" = \"198.51.100.10\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	initialRules, err := loadActiveRules(cfg, dir)
	if err != nil {
		t.Fatalf("loadActiveRules: %v", err)
	}

	srv := &fakeLifecycleProxy{}
	srv.SwapRules(initialRules)
	baseline := cfg.Clone()
	env := &ProxyEnv{
		Cfg:         cfg,
		baselineCfg: &baseline,
		activeRules: initialRules,
		AppDir:      dir,
		ConfigPath:  cfgPath,
		Server:      srv,
	}

	var logOffset int64
	_ = readNewLogs(&logOffset)

	// 1. Editing non-rule fields warns with field names, advises restart,
	// does not leak secret values, and reports no rule changes.
	secretMarker := strings.Repeat("k", 14)
	nonRuleCfg := fmt.Sprintf(`[server]
port = 8888
[server.upstream]
url = "http://127.0.0.1:8080"
username = "user-%s"
password = "pass-%s"
[DNS]
nameserver = ["tls://1.1.1.1"]
[log]
loglevel = "DEBUG"
[rules]
custom_file = "custom.toml"
`, secretMarker, secretMarker)
	if err := os.WriteFile(cfgPath, []byte(nonRuleCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := env.ReloadRules(); err != nil {
		t.Fatalf("ReloadRules(non-rule edit) error = %v", err)
	}
	logs := readNewLogs(&logOffset)
	for _, want := range []string{
		"level=WARN",
		"require a restart to take effect",
		"server.port",
		"DNS.nameserver",
		"log.loglevel",
		"server.upstream.password",
		"no rule changes detected; active rules unchanged",
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("non-rule edit logs missing %q:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, "reloaded active rules") {
		t.Errorf("non-rule edit should not log 'reloaded active rules':\n%s", logs)
	}
	if strings.Contains(logs, secretMarker) {
		t.Errorf("non-rule edit logs leaked upstream credential value:\n%s", logs)
	}

	// 2. Editing only [rules] (with non-rule fields reverted to startup values)
	// reloads rules cleanly without emitting a restart warning.
	rulesOnlyCfg := "[server]\nport = 7654\n[rules]\ncustom_file = \"custom.toml\"\nexclude = [\"init.example\"]\n"
	if err := os.WriteFile(cfgPath, []byte(rulesOnlyCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := env.ReloadRules(); err != nil {
		t.Fatalf("ReloadRules(rules-only edit) error = %v", err)
	}
	logs = readNewLogs(&logOffset)
	if !strings.Contains(logs, "reloaded active rules") {
		t.Errorf("rules-only edit expected 'reloaded active rules':\n%s", logs)
	}
	if strings.Contains(logs, "require a restart") {
		t.Errorf("rules-only edit must not emit restart warning:\n%s", logs)
	}

	// 3. Editing an external rule file reloads rules without a restart warning.
	if err := os.WriteFile(customPath, []byte("[hosts]\n\"init.example\" = \"198.51.100.10\"\n\"added.example\" = \"198.51.100.11\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := env.ReloadRules(); err != nil {
		t.Fatalf("ReloadRules(custom rule file edit) error = %v", err)
	}
	logs = readNewLogs(&logOffset)
	if !strings.Contains(logs, "reloaded active rules") {
		t.Errorf("custom rule file edit expected 'reloaded active rules':\n%s", logs)
	}
	if strings.Contains(logs, "require a restart") {
		t.Errorf("custom rule file edit must not emit restart warning:\n%s", logs)
	}

	// 4. Invalid config.toml preserves previous active ruleset and logs a warning.
	prevRules := srv.lastRules.Load()
	if err := os.WriteFile(cfgPath, []byte("[server\nbroken ="), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := env.ReloadRules(); err == nil {
		t.Fatal("expected error on invalid config.toml")
	}
	if srv.lastRules.Load() != prevRules {
		t.Fatal("invalid config.toml replaced active ruleset")
	}
	logs = readNewLogs(&logOffset)
	if !strings.Contains(logs, "failed to reload config; keeping previous active ruleset") {
		t.Errorf("invalid config.toml missing warning log:\n%s", logs)
	}
}
