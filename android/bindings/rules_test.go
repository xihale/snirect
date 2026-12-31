package core

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xihale/snirect/internal/mobilebridge"
	ruleslib "github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/update"
)

func TestAndroidLayeredRules_ReloadSyncAndPreserveOnError(t *testing.T) {
	dir := t.TempDir()

	appState.mu.Lock()
	origDir := appState.dataDir
	origEngine := appState.engine
	origCustomPath := appState.customRulesPath
	origCustomJSON := appState.customRulesJSON
	origExcludes := appState.excludeDomains
	origURLs := appState.ruleUpdateURLs
	appState.mu.Unlock()
	origSyncFactory := newAndroidRuleSyncClient

	t.Cleanup(func() {
		appState.mu.Lock()
		appState.dataDir = origDir
		appState.engine = origEngine
		appState.customRulesPath = origCustomPath
		appState.customRulesJSON = origCustomJSON
		appState.excludeDomains = origExcludes
		appState.ruleUpdateURLs = origURLs
		appState.mu.Unlock()
		newAndroidRuleSyncClient = origSyncFactory
	})

	SetDataDir(dir)

	cfg := &Config{
		NameServers:     []string{"1.1.1.1"},
		CustomRulesJSON: `{"hosts":{"custom.android.test":"10.1.2.3"},"alter_hostname":{"custom.android.test":"sni.android"}}`,
		ExcludeDomains:  []string{"excluded.github.com"},
	}

	r, err := loadAndroidRules(cfg)
	if err != nil {
		t.Fatalf("loadAndroidRules() error = %v", err)
	}
	if ip, ok := r.GetHost("custom.android.test"); !ok || ip != "10.1.2.3" {
		t.Fatalf("initial custom host = (%q, %v), want (10.1.2.3, true)", ip, ok)
	}
	if _, ok := r.GetHost("excluded.github.com"); ok {
		t.Fatal("excluded.github.com should return no match")
	}

	// Publish active rules into appState to simulate a running engine.
	appState.mu.Lock()
	appState.engine.rules = r
	appState.customRulesJSON = cfg.CustomRulesJSON
	appState.excludeDomains = cfg.ExcludeDomains
	appState.mu.Unlock()

	// Malformed reload must fail and keep existing rules intact.
	if err := ReloadRules(`{"custom_rules_json": "{not valid json"}`); err == nil {
		t.Fatal("expected error for malformed custom_rules_json")
	}
	if ip, ok := r.GetHost("custom.android.test"); !ok || ip != "10.1.2.3" {
		t.Fatalf("active rules altered after failed reload: got (%q, %v)", ip, ok)
	}

	// Valid hot-reload updates rules in-place.
	if err := ReloadRules(`{"custom_rules_json": "{\"hosts\":{\"custom.android.test\":\"10.9.9.9\"}}", "exclude_domains": ["other.github.com"]}`); err != nil {
		t.Fatalf("ReloadRules() error = %v", err)
	}
	if ip, ok := r.GetHost("custom.android.test"); !ok || ip != "10.9.9.9" {
		t.Fatalf("hot-reloaded host = (%q, %v), want (10.9.9.9, true)", ip, ok)
	}
	if _, ok := r.GetHost("other.github.com"); ok {
		t.Fatal("other.github.com should now be excluded")
	}

	// SyncUpstreamRules with mirror fallback writes cache and reloads active ruleset in-place.
	newAndroidRuleSyncClient = func(rl *ruleslib.Rules, dialer *net.Dialer) *update.RuleSyncClient {
		c := update.NewRuleSyncClient(rl, dialer)
		c.Do = func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == "https://primary.android.test/rules.json" {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Body:       io.NopCloser(strings.NewReader("down")),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`[[["synced.android.test"], "front.sync", "11.22.33.44"]]`)),
			}, nil
		}
		return c
	}

	info, err := SyncUpstreamRules(`["https://primary.android.test/rules.json", "https://mirror.android.test/rules.json"]`)
	if err != nil {
		t.Fatalf("SyncUpstreamRules() error = %v", err)
	}
	if info.SourceURL != "https://mirror.android.test/rules.json" || !info.Changed {
		t.Fatalf("unexpected RuleSyncInfo: %+v", info)
	}
	if ip, ok := r.GetHost("synced.android.test"); !ok || ip != "11.22.33.44" {
		t.Fatalf("synced host = (%q, %v), want (11.22.33.44, true)", ip, ok)
	}
	if _, err := os.Stat(filepath.Join(dir, mobilebridge.UpstreamCacheFilename)); err != nil {
		t.Fatalf("expected upstream cache file: %v", err)
	}

	// ResetUpstreamRules removes cache and reloads active ruleset.
	if err := ResetUpstreamRules(); err != nil {
		t.Fatalf("ResetUpstreamRules() error = %v", err)
	}
	if _, ok := r.GetHost("synced.android.test"); ok {
		t.Fatal("synced.android.test should be gone after ResetUpstreamRules")
	}
}

func setupRuleSyncTestState(tb testing.TB) string {
	tb.Helper()
	dir := tb.TempDir()

	appState.mu.Lock()
	origDir := appState.dataDir
	origEngine := appState.engine
	origCustomPath := appState.customRulesPath
	origCustomJSON := appState.customRulesJSON
	origExcludes := appState.excludeDomains
	origURLs := appState.ruleUpdateURLs
	appState.dataDir = dir
	appState.engine = engineParts{}
	appState.customRulesPath = ""
	appState.customRulesJSON = ""
	appState.excludeDomains = nil
	appState.ruleUpdateURLs = nil
	appState.mu.Unlock()

	origSyncFactory := newAndroidRuleSyncClient
	origReloadFn := reloadAndroidRules

	tb.Cleanup(func() {
		appState.mu.Lock()
		appState.dataDir = origDir
		appState.engine = origEngine
		appState.customRulesPath = origCustomPath
		appState.customRulesJSON = origCustomJSON
		appState.excludeDomains = origExcludes
		appState.ruleUpdateURLs = origURLs
		appState.mu.Unlock()
		newAndroidRuleSyncClient = origSyncFactory
		reloadAndroidRules = origReloadFn
	})

	return dir
}

func setMockSyncPayload(payload string) {
	newAndroidRuleSyncClient = func(rl *ruleslib.Rules, dialer *net.Dialer) *update.RuleSyncClient {
		c := update.NewRuleSyncClient(rl, dialer)
		c.Do = func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(payload)),
			}, nil
		}
		return c
	}
}

func TestSyncUpstreamRules_SkipsReloadWhenUnchanged(t *testing.T) {
	dir := setupRuleSyncTestState(t)

	const payload = `[[["unchanged.android.test"], "front.unchanged", "10.20.30.40"]]`
	if err := os.WriteFile(filepath.Join(dir, mobilebridge.UpstreamCacheFilename), []byte(payload), 0o600); err != nil {
		t.Fatalf("write cache file: %v", err)
	}

	r, err := loadAndroidRules(nil)
	if err != nil {
		t.Fatalf("loadAndroidRules() error = %v", err)
	}
	appState.mu.Lock()
	appState.engine.rules = r
	appState.mu.Unlock()

	setMockSyncPayload(payload)

	reloadCalls := 0
	reloadAndroidRules = func(configJSON string) error {
		reloadCalls++
		return ReloadRules(configJSON)
	}

	info, err := SyncUpstreamRules(`["https://mirror.android.test/rules.json"]`)
	if err != nil {
		t.Fatalf("SyncUpstreamRules() error = %v", err)
	}
	if info.Changed {
		t.Fatalf("info.Changed = true, want false (%+v)", info)
	}
	if info.SourceURL != "https://mirror.android.test/rules.json" || info.HostsCount != 1 || info.AlterCount != 1 {
		t.Fatalf("unexpected RuleSyncInfo: %+v", info)
	}
	if reloadCalls != 0 {
		t.Fatalf("reloadCalls = %d, want 0 when upstream payload is unchanged", reloadCalls)
	}
}

func TestSyncUpstreamRules_SkipsReloadWhenEngineStopped(t *testing.T) {
	dir := setupRuleSyncTestState(t)

	const payload = `[[["stopped.android.test"], "front.stopped", "10.20.30.41"]]`
	setMockSyncPayload(payload)

	reloadCalls := 0
	reloadAndroidRules = func(configJSON string) error {
		reloadCalls++
		return ReloadRules(configJSON)
	}

	info, err := SyncUpstreamRules(`["https://mirror.android.test/rules.json"]`)
	if err != nil {
		t.Fatalf("SyncUpstreamRules() error = %v", err)
	}
	if !info.Changed {
		t.Fatalf("info.Changed = false, want true (%+v)", info)
	}
	if reloadCalls != 0 {
		t.Fatalf("reloadCalls = %d, want 0 when engine is stopped", reloadCalls)
	}
	if _, err := os.Stat(filepath.Join(dir, mobilebridge.UpstreamCacheFilename)); err != nil {
		t.Fatalf("expected upstream cache file to be written: %v", err)
	}
}

func TestSyncUpstreamRules_ReloadsWhenChangedAndEngineRunning(t *testing.T) {
	_ = setupRuleSyncTestState(t)

	r, err := loadAndroidRules(nil)
	if err != nil {
		t.Fatalf("loadAndroidRules() error = %v", err)
	}
	appState.mu.Lock()
	appState.engine.rules = r
	appState.mu.Unlock()

	const payload = `[[["running.android.test"], "front.running", "10.20.30.42"]]`
	setMockSyncPayload(payload)

	reloadCalls := 0
	reloadAndroidRules = func(configJSON string) error {
		reloadCalls++
		return ReloadRules(configJSON)
	}

	info, err := SyncUpstreamRules(`["https://mirror.android.test/rules.json"]`)
	if err != nil {
		t.Fatalf("SyncUpstreamRules() error = %v", err)
	}
	if !info.Changed {
		t.Fatalf("info.Changed = false, want true (%+v)", info)
	}
	if reloadCalls != 1 {
		t.Fatalf("reloadCalls = %d, want 1 when payload changed and engine is running", reloadCalls)
	}
	if ip, ok := r.GetHost("running.android.test"); !ok || ip != "10.20.30.42" {
		t.Fatalf("active host = (%q, %v), want (10.20.30.42, true)", ip, ok)
	}
}

func TestSyncUpstreamRules_ReloadsIfEngineStartsDuringFetch(t *testing.T) {
	_ = setupRuleSyncTestState(t)

	r, err := loadAndroidRules(nil)
	if err != nil {
		t.Fatalf("loadAndroidRules() error = %v", err)
	}

	const payload = `[[["midfetch.android.test"], "front.midfetch", "10.20.30.43"]]`
	newAndroidRuleSyncClient = func(rl *ruleslib.Rules, dialer *net.Dialer) *update.RuleSyncClient {
		c := update.NewRuleSyncClient(rl, dialer)
		c.Do = func(req *http.Request) (*http.Response, error) {
			// Simulate the engine starting while the upstream fetch is in flight.
			appState.mu.Lock()
			appState.engine.rules = r
			appState.mu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(payload)),
			}, nil
		}
		return c
	}

	reloadCalls := 0
	reloadAndroidRules = func(configJSON string) error {
		reloadCalls++
		return ReloadRules(configJSON)
	}

	info, err := SyncUpstreamRules(`["https://mirror.android.test/rules.json"]`)
	if err != nil {
		t.Fatalf("SyncUpstreamRules() error = %v", err)
	}
	if !info.Changed {
		t.Fatalf("info.Changed = false, want true (%+v)", info)
	}
	if reloadCalls != 1 {
		t.Fatalf("reloadCalls = %d, want 1 when engine starts during fetch", reloadCalls)
	}
	if ip, ok := r.GetHost("midfetch.android.test"); !ok || ip != "10.20.30.43" {
		t.Fatalf("active host = (%q, %v), want (10.20.30.43, true)", ip, ok)
	}
}

func BenchmarkSyncUpstreamRules(b *testing.B) {
	const (
		payloadA = `[[["bench-a.android.test"], "front.bench", "10.30.40.1"]]`
		payloadB = `[[["bench-b.android.test"], "front.bench", "10.30.40.2"]]`
		urlsJSON = `["https://mirror.android.test/rules.json"]`
	)

	b.Run("UnchangedRunningEngine", func(b *testing.B) {
		dir := setupRuleSyncTestState(b)
		if err := os.WriteFile(filepath.Join(dir, mobilebridge.UpstreamCacheFilename), []byte(payloadA), 0o600); err != nil {
			b.Fatalf("write cache file: %v", err)
		}
		r, err := loadAndroidRules(nil)
		if err != nil {
			b.Fatalf("loadAndroidRules() error = %v", err)
		}
		appState.mu.Lock()
		appState.engine.rules = r
		appState.mu.Unlock()
		setMockSyncPayload(payloadA)

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			info, err := SyncUpstreamRules(urlsJSON)
			if err != nil {
				b.Fatalf("SyncUpstreamRules() error = %v", err)
			}
			if info.Changed {
				b.Fatal("expected unchanged sync")
			}
		}
	})

	b.Run("ChangedStoppedEngine", func(b *testing.B) {
		_ = setupRuleSyncTestState(b)
		var iter int
		newAndroidRuleSyncClient = func(rl *ruleslib.Rules, dialer *net.Dialer) *update.RuleSyncClient {
			c := update.NewRuleSyncClient(rl, dialer)
			c.Do = func(req *http.Request) (*http.Response, error) {
				payload := payloadA
				if iter%2 == 1 {
					payload = payloadB
				}
				iter++
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(payload)),
				}, nil
			}
			return c
		}

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			info, err := SyncUpstreamRules(urlsJSON)
			if err != nil {
				b.Fatalf("SyncUpstreamRules() error = %v", err)
			}
			if !info.Changed {
				b.Fatal("expected changed sync")
			}
		}
	})

	b.Run("ChangedRunningEngine", func(b *testing.B) {
		_ = setupRuleSyncTestState(b)
		r, err := loadAndroidRules(nil)
		if err != nil {
			b.Fatalf("loadAndroidRules() error = %v", err)
		}
		appState.mu.Lock()
		appState.engine.rules = r
		appState.mu.Unlock()

		var iter int
		newAndroidRuleSyncClient = func(rl *ruleslib.Rules, dialer *net.Dialer) *update.RuleSyncClient {
			c := update.NewRuleSyncClient(rl, dialer)
			c.Do = func(req *http.Request) (*http.Response, error) {
				payload := payloadA
				if iter%2 == 1 {
					payload = payloadB
				}
				iter++
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(payload)),
				}, nil
			}
			return c
		}

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			info, err := SyncUpstreamRules(urlsJSON)
			if err != nil {
				b.Fatalf("SyncUpstreamRules() error = %v", err)
			}
			if !info.Changed {
				b.Fatal("expected changed sync")
			}
		}
	})
}
