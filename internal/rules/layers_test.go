package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

func TestParseCealingHostJSON_Adaptations(t *testing.T) {
	payload := `[
		[["$github.com", "*.github.com", "#browser-only.example", "^disabled.example"], "", "20.205.243.166"],
		[["*t.me", "*telegram.me"], "", "149.154.166.110"],
		[["*.google.com"], "g.cn", "64.233.168.107"],
		[["ipv6only.example"], "alt.example", "2001:db8::1"],
		[["loopback.example"], "", "127.0.0.1"],
		[["emptyip.example"], null, null]
	]`

	ov, err := ParseCealingHostJSON([]byte(payload))
	if err != nil {
		t.Fatalf("ParseCealingHostJSON() error = %v", err)
	}

	// Browser-only (#) and disabled (^) skipped.
	if _, ok := ov.AlterHostname["#browser-only.example"]; ok {
		t.Error("expected #browser-only.example to be skipped")
	}
	if _, ok := ov.AlterHostname["browser-only.example"]; ok {
		t.Error("expected browser-only.example to be skipped")
	}
	if _, ok := ov.AlterHostname["^disabled.example"]; ok {
		t.Error("expected ^disabled.example to be skipped")
	}
	if _, ok := ov.AlterHostname["disabled.example"]; ok {
		t.Error("expected disabled.example to be skipped")
	}

	// $ prefix stripped.
	if got, ok := ov.Hosts["github.com"]; !ok || got != "20.205.243.166" {
		t.Errorf("Hosts[github.com] = (%q, %v), want (20.205.243.166, true)", got, ok)
	}
	if got, ok := ov.AlterHostname["github.com"]; !ok || got != "" {
		t.Errorf("AlterHostname[github.com] = (%q, %v), want (\"\", true)", got, ok)
	}

	// *t.me split into *.t.me and t.me (must NOT keep *t.me).
	if _, ok := ov.Hosts["*t.me"]; ok {
		t.Error("expected *t.me to be split, not kept verbatim")
	}
	if got := ov.Hosts["*.t.me"]; got != "149.154.166.110" {
		t.Errorf("Hosts[*.t.me] = %q, want 149.154.166.110", got)
	}
	if got := ov.Hosts["t.me"]; got != "149.154.166.110" {
		t.Errorf("Hosts[t.me] = %q, want 149.154.166.110", got)
	}
	if got := ov.Hosts["*.telegram.me"]; got != "149.154.166.110" {
		t.Errorf("Hosts[*.telegram.me] = %q, want 149.154.166.110", got)
	}

	// IPv6-only host dropped from Hosts, AlterHostname kept.
	if _, ok := ov.Hosts["ipv6only.example"]; ok {
		t.Error("expected IPv6-only host to be dropped from Hosts")
	}
	if got, ok := ov.AlterHostname["ipv6only.example"]; !ok || got != "alt.example" {
		t.Errorf("AlterHostname[ipv6only.example] = (%q, %v), want (alt.example, true)", got, ok)
	}

	// Loopback and empty hosts skipped from Hosts.
	if _, ok := ov.Hosts["loopback.example"]; ok {
		t.Error("expected 127.0.0.1 host to be skipped")
	}
	if _, ok := ov.Hosts["emptyip.example"]; ok {
		t.Error("expected null host to be skipped")
	}

	// CertVerify and IgnoreExpiry are untouched by Cealing-Host JSON.
	if len(ov.CertVerify) != 0 || len(ov.IgnoreExpiry) != 0 {
		t.Error("expected Cealing-Host overlay not to populate CertVerify or IgnoreExpiry")
	}
}

func TestParseCealingHostJSON_Invalid(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"empty", ""},
		{"not array", `{"a":1}`},
		{"empty array", `[]`},
		{"bad json", `[invalid`},
		{"wrong tuple len", `[[["a.com"], ""]]`},
		{"bad pattern", `[[["https://a.com/path"], "", "1.2.3.4"]]`},
		{"bare wildcard", `[[["*"], "", "1.2.3.4"]]`},
		{"bad ip", `[[["a.com"], "", "http://bad/ip"]]`},
		{"bad sni", `[[["a.com"], "http://bad/sni", "1.2.3.4"]]`},
		{"only disabled entries", `[[["^disabled.com", "#browser.com"], "", "1.2.3.4"]]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseCealingHostJSON([]byte(tc.body)); err == nil {
				t.Fatalf("ParseCealingHostJSON(%s) expected error, got nil", tc.name)
			}
		})
	}
}

func TestCompose_FourLayerPrecedenceAndExclusions(t *testing.T) {
	upstream, err := ParseCealingHostJSON([]byte(`[
		[["store.steampowered.com"], "", "23.15.142.182"],
		[["*t.me"], "", "169.155.57.97"],
		[["upstream-only.example"], "front.example", "1.1.1.1"]
	]`))
	if err != nil {
		t.Fatalf("ParseCealingHostJSON error: %v", err)
	}

	custom := &Overlay{
		AlterHostname: map[string]string{
			"upstream-only.example": "custom-sni.example",
			"custom.example":        "",
		},
		Hosts: map[string]string{
			"upstream-only.example": "2.2.2.2",
			"custom.example":        "3.3.3.3",
		},
		CertVerify: map[string]interface{}{
			"custom.example": []string{"*.custom-front.example"},
		},
		IgnoreExpiry: map[string]bool{
			"custom.example": true,
		},
		Exclude: []string{"excluded.github.com"},
	}

	r, err := Compose(upstream, custom, []string{"*.excluded.example"})
	if err != nil {
		t.Fatalf("Compose() error = %v", err)
	}

	// Verify built-in singleton was NOT mutated.
	base, _ := LoadRules()
	if got, _ := base.GetHost("store.steampowered.com"); got == "23.15.142.182" {
		t.Fatal("builtinRules was mutated by Compose()")
	}

	// Layer 1 (built-in) preserved when not overridden (including CertVerify & IgnoreExpiry).
	if got, ok := r.GetHost("upload.github.com"); !ok || got != "20.205.243.165" {
		t.Errorf("built-in upload.github.com = (%q, %v), want (20.205.243.165, true)", got, ok)
	}
	if !r.GetIgnoreExpiry("cdn1.cdn-telegram.org") {
		t.Error("expected built-in IgnoreExpiry for cdn1.cdn-telegram.org to be preserved")
	}

	// Layer 2 (upstream) overrides built-in.
	if got, ok := r.GetHost("store.steampowered.com"); !ok || got != "23.15.142.182" {
		t.Errorf("upstream store.steampowered.com = (%q, %v), want (23.15.142.182, true)", got, ok)
	}
	if res := r.Inspect("store.steampowered.com"); res.WinningLayer != LayerUpstream || res.IP.Layer != LayerUpstream {
		t.Errorf("Inspect(store.steampowered.com) = %+v, want LayerUpstream", res)
	}
	// Safety split ensures about.me is NOT hijacked by *t.me.
	if _, ok := r.GetHost("about.me"); ok {
		t.Error("about.me should not match t.me rule")
	}

	// Layer 3 (custom) overrides upstream.
	if got, ok := r.GetHost("upstream-only.example"); !ok || got != "2.2.2.2" {
		t.Errorf("custom override GetHost = (%q, %v), want (2.2.2.2, true)", got, ok)
	}
	if got, ok := r.GetAlterHostname("upstream-only.example"); !ok || got != "custom-sni.example" {
		t.Errorf("custom override GetAlterHostname = (%q, %v), want (custom-sni.example, true)", got, ok)
	}
	if res := r.Inspect("upstream-only.example"); res.WinningLayer != LayerCustom {
		t.Errorf("Inspect(upstream-only.example) winning layer = %q, want %q", res.WinningLayer, LayerCustom)
	}

	// Custom CertVerify and IgnoreExpiry work.
	if pol, ok := r.GetCertVerify("custom.example"); !ok || !pol.Enabled || len(pol.Allowed) != 1 || pol.Allowed[0] != "*.custom-front.example" {
		t.Errorf("GetCertVerify(custom.example) = (%+v, %v)", pol, ok)
	}
	if !r.GetIgnoreExpiry("custom.example") {
		t.Error("GetIgnoreExpiry(custom.example) = false, want true")
	}

	// Layer 4 (excluded) returns no match from all 4 accessors even when wildcard matches.
	for _, host := range []string{"excluded.github.com", "sub.excluded.example", "excluded.example"} {
		if _, ok := r.GetHost(host); ok {
			t.Errorf("GetHost(%s) should be false for excluded host", host)
		}
		if _, ok := r.GetAlterHostname(host); ok {
			t.Errorf("GetAlterHostname(%s) should be false for excluded host", host)
		}
		if _, ok := r.GetCertVerify(host); ok {
			t.Errorf("GetCertVerify(%s) should be false for excluded host", host)
		}
		if r.GetIgnoreExpiry(host) {
			t.Errorf("GetIgnoreExpiry(%s) should be false for excluded host", host)
		}
		res := r.Inspect(host)
		if !res.Excluded || res.WinningLayer != LayerExcluded {
			t.Errorf("Inspect(%s) = %+v, want Excluded + LayerExcluded", host, res)
		}
	}
}

func TestLoadLayered_TOMLAndJSONFiles(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "rules_upstream.json")
	customPath := filepath.Join(dir, "custom_rules.toml")

	if err := os.WriteFile(cachePath, []byte(`[[["cache.example"], "sni.cache", "4.4.4.4"]]`), 0o600); err != nil {
		t.Fatal(err)
	}
	customTOML := `
exclude = ["skip.github.com"]

[hosts]
"custom.local" = "5.5.5.5"

[alter_hostname]
"custom.local" = ""

[cert_verify]
"custom.local" = false

[ignore_expiry]
"custom.local" = true
`
	if err := os.WriteFile(customPath, []byte(customTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	r, err := LoadLayered(LoadOptions{
		UpstreamCachePath: cachePath,
		CustomFilePath:    customPath,
	})
	if err != nil {
		t.Fatalf("LoadLayered() error = %v", err)
	}

	if ip, ok := r.GetHost("cache.example"); !ok || ip != "4.4.4.4" {
		t.Errorf("cache.example IP = (%q, %v)", ip, ok)
	}
	if ip, ok := r.GetHost("custom.local"); !ok || ip != "5.5.5.5" {
		t.Errorf("custom.local IP = (%q, %v)", ip, ok)
	}
	if _, ok := r.GetHost("skip.github.com"); ok {
		t.Error("skip.github.com should be excluded")
	}
}

func TestReload_ConcurrentRaceFreeAndPreservesOnError(t *testing.T) {
	r, err := LoadLayered(LoadOptions{
		CustomJSON: `{"hosts":{"live.example":"10.0.0.1"},"alter_hostname":{"live.example":"sni1.example"}}`,
	})
	if err != nil {
		t.Fatalf("initial LoadLayered error = %v", err)
	}

	// Malformed reload must fail and preserve active rules.
	if next, err := LoadLayered(LoadOptions{CustomJSON: `{"hosts":{"bad://host":"1.2.3.4"}}`}); err == nil {
		r.Reload(next)
		t.Fatal("expected error for malformed custom JSON")
	}
	if ip, ok := r.GetHost("live.example"); !ok || ip != "10.0.0.1" {
		t.Fatalf("active rules corrupted after failed reload: got (%q, %v)", ip, ok)
	}

	// Concurrent reads + hot-reloads under -race.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = r.GetHost("live.example")
					_, _ = r.GetAlterHostname("live.example")
					_, _ = r.GetCertVerify("live.example")
					_ = r.GetIgnoreExpiry("live.example")
					_ = r.Inspect("live.example")
				}
			}
		}()
	}

	for i := 0; i < 20; i++ {
		var payload string
		if i%2 == 0 {
			payload = `{"hosts":{"live.example":"10.0.0.2"},"alter_hostname":{"live.example":"sni2.example"},"cert_verify":{"live.example":false},"ignore_expiry":{"live.example":true}}`
		} else {
			payload = `{"hosts":{"live.example":"10.0.0.3"},"alter_hostname":{"live.example":"sni3.example"},"exclude":["blocked.example"]}`
		}
		next, err := LoadLayered(LoadOptions{CustomJSON: payload})
		if err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("LoadLayered iter %d failed: %v", i, err)
		}
		r.Reload(next)
	}

	close(stop)
	wg.Wait()

	if ip, ok := r.GetHost("live.example"); !ok || ip != "10.0.0.3" {
		t.Fatalf("post-reload GetHost = (%q, %v), want (10.0.0.3, true)", ip, ok)
	}
}

func TestReload_PreinitializedAndUninitialized(t *testing.T) {
	// 1. Guard checks: nil receiver, nil argument, and self-reload must not panic or corrupt state.
	var nilRules *Rules
	nilRules.Reload(NewRules())

	active, err := Compose(nil, &Overlay{
		AlterHostname: map[string]string{"*.first.test": "sni-first.test"},
		Hosts:         map[string]string{"*.first.test": "10.1.0.1"},
		CertVerify:    map[string]interface{}{"*.first.test": false},
		IgnoreExpiry:  map[string]bool{"*.first.test": true},
		Exclude:       []string{"*.skip-first.test"},
	}, nil)
	if err != nil {
		t.Fatalf("Compose(first) error = %v", err)
	}
	active.Reload(nil)
	active.Reload(active)
	if ip, ok := active.GetHost("a.first.test"); !ok || ip != "10.1.0.1" {
		t.Fatalf("guards corrupted active rules: GetHost = (%q, %v)", ip, ok)
	}

	// 2. Reload from a pre-initialized Compose output (also clearing previous excludes).
	nextComposed, err := Compose(nil, &Overlay{
		AlterHostname: map[string]string{"*.second.test": "sni-second.test"},
		Hosts:         map[string]string{"*.second.test": "10.2.0.2"},
		CertVerify:    map[string]interface{}{"*.second.test": "strict"},
		IgnoreExpiry:  map[string]bool{"*.second.test": true},
	}, nil)
	if err != nil {
		t.Fatalf("Compose(second) error = %v", err)
	}
	active.Reload(nextComposed)

	if sni, ok := active.GetAlterHostname("sub.second.test"); !ok || sni != "sni-second.test" {
		t.Fatalf("GetAlterHostname(sub.second.test) = (%q, %v), want (sni-second.test, true)", sni, ok)
	}
	if ip, ok := active.GetHost("sub.second.test"); !ok || ip != "10.2.0.2" {
		t.Fatalf("GetHost(sub.second.test) = (%q, %v), want (10.2.0.2, true)", ip, ok)
	}
	if pol, ok := active.GetCertVerify("sub.second.test"); !ok || !pol.Enabled || !pol.Strict {
		t.Fatalf("GetCertVerify(sub.second.test) = (%+v, %v), want strict policy", pol, ok)
	}
	if !active.GetIgnoreExpiry("sub.second.test") {
		t.Fatal("GetIgnoreExpiry(sub.second.test) = false, want true")
	}
	if _, ok := active.GetHost("a.first.test"); ok {
		t.Fatal("stale rule a.first.test still matched after reload")
	}
	if res := active.Inspect("a.skip-first.test"); res.Excluded {
		t.Fatalf("stale exclude still active after reload: %+v", res)
	}
	if res := active.Inspect("sub.second.test"); res.WinningLayer != LayerCustom || res.IP.Value != "10.2.0.2" || res.SNI.Value != "sni-second.test" {
		t.Fatalf("Inspect(sub.second.test) = %+v, want LayerCustom match", res)
	}
	gotSnap := active.Snapshot()
	wantSnap := nextComposed.Snapshot()
	if !reflect.DeepEqual(gotSnap, wantSnap) {
		t.Fatalf("Snapshot mismatch after pre-initialized reload")
	}
	gotSuf, gotEx := active.ExportDomains()
	wantSuf, wantEx := nextComposed.ExportDomains()
	if !reflect.DeepEqual(gotSuf, wantSuf) || !reflect.DeepEqual(gotEx, wantEx) {
		t.Fatalf("ExportDomains mismatch after pre-initialized reload")
	}

	// 3. Reload from an uninitialized Rules struct with populated maps and excludes.
	uninitPopulated := &Rules{
		AlterHostname: map[string]string{"*.manual.test": "sni-manual.test"},
		Hosts:         map[string]string{"*.manual.test": "10.3.0.3", "exact.manual.org": "10.3.0.4"},
		CertVerify:    map[string]interface{}{"*.manual.test": false},
		IgnoreExpiry:  map[string]bool{"*.manual.test": true},
		Exclude:       []string{"blocked.manual.test"},
	}
	active.Reload(uninitPopulated)

	if sni, ok := active.GetAlterHostname("api.manual.test"); !ok || sni != "sni-manual.test" {
		t.Fatalf("uninit GetAlterHostname(api.manual.test) = (%q, %v)", sni, ok)
	}
	if ip, ok := active.GetHost("api.manual.test"); !ok || ip != "10.3.0.3" {
		t.Fatalf("uninit GetHost(api.manual.test) = (%q, %v)", ip, ok)
	}
	if ip, ok := active.GetHost("exact.manual.org"); !ok || ip != "10.3.0.4" {
		t.Fatalf("uninit GetHost(exact.manual.org) = (%q, %v)", ip, ok)
	}
	if pol, ok := active.GetCertVerify("api.manual.test"); !ok || pol.Enabled {
		t.Fatalf("uninit GetCertVerify(api.manual.test) = (%+v, %v), want disabled", pol, ok)
	}
	if !active.GetIgnoreExpiry("api.manual.test") {
		t.Fatal("uninit GetIgnoreExpiry(api.manual.test) = false, want true")
	}
	if _, ok := active.GetHost("blocked.manual.test"); ok {
		t.Fatal("uninit exclude blocked.manual.test should not match")
	}
	if res := active.Inspect("blocked.manual.test"); !res.Excluded || res.WinningLayer != LayerExcluded {
		t.Fatalf("uninit Inspect(blocked.manual.test) = %+v, want excluded", res)
	}
	if suf, ex := active.ExportDomains(); !reflect.DeepEqual(suf, []string{"manual.test"}) || !reflect.DeepEqual(ex, []string{"exact.manual.org"}) {
		t.Fatalf("uninit ExportDomains() = (%v, %v)", suf, ex)
	}

	// 4. Reload from an uninitialized Rules struct with nil maps.
	uninitNilMaps := &Rules{}
	active.Reload(uninitNilMaps)

	if active.AlterHostname == nil || active.Hosts == nil || active.CertVerify == nil || active.IgnoreExpiry == nil {
		t.Fatal("expected nil maps to be normalized to non-nil after Reload")
	}
	if _, ok := active.GetHost("api.manual.test"); ok {
		t.Fatal("stale rule matched after reload with empty uninitialized Rules")
	}
	if res := active.Inspect("api.manual.test"); res.IP.Matched || res.SNI.Matched || res.Excluded {
		t.Fatalf("expected empty Inspect after nil-map reload, got %+v", res)
	}
	if suf, ex := active.ExportDomains(); len(suf) != 0 || len(ex) != 0 {
		t.Fatalf("expected empty ExportDomains after nil-map reload, got (%v, %v)", suf, ex)
	}
}

func TestReload_ReusesPrebuiltTriesWithoutRebuild(t *testing.T) {
	custom := &Overlay{
		AlterHostname: make(map[string]string, 2000),
		Hosts:         make(map[string]string, 2000),
		CertVerify:    make(map[string]interface{}, 2000),
		IgnoreExpiry:  make(map[string]bool, 2000),
		Exclude:       make([]string, 0, 100),
	}
	for i := 0; i < 2000; i++ {
		pat := fmt.Sprintf("*.svc-%04d.example.test", i)
		custom.AlterHostname[pat] = fmt.Sprintf("sni-%04d.example.test", i)
		custom.Hosts[pat] = "198.51.100.10"
		custom.CertVerify[pat] = false
		custom.IgnoreExpiry[pat] = true
		if i < 100 {
			custom.Exclude = append(custom.Exclude, fmt.Sprintf("*.skip-%04d.example.test", i))
		}
	}

	active, err := Compose(nil, nil, nil)
	if err != nil {
		t.Fatalf("Compose(active) error = %v", err)
	}
	next, err := Compose(nil, custom, nil)
	if err != nil {
		t.Fatalf("Compose(next) error = %v", err)
	}

	active.Reload(next)

	// Verify all five pre-built trie roots are reused directly without rebuilding.
	if active.alterIdx.root == nil || active.alterIdx.root != next.alterIdx.root {
		t.Fatal("alterIdx trie was rebuilt instead of reused")
	}
	if active.certIdx.root == nil || active.certIdx.root != next.certIdx.root {
		t.Fatal("certIdx trie was rebuilt instead of reused")
	}
	if active.hostsIdx.root == nil || active.hostsIdx.root != next.hostsIdx.root {
		t.Fatal("hostsIdx trie was rebuilt instead of reused")
	}
	if active.ignoreIdx.root == nil || active.ignoreIdx.root != next.ignoreIdx.root {
		t.Fatal("ignoreIdx trie was rebuilt instead of reused")
	}
	if active.excludeIdx.root == nil || active.excludeIdx.root != next.excludeIdx.root {
		t.Fatal("excludeIdx trie was rebuilt instead of reused")
	}

	// Regression guard: reloading a 2,000-rule pre-initialized Rules must not
	// allocate trie nodes or copy slices (rebuilding allocates >50,000 objects).
	allocs := testing.AllocsPerRun(50, func() {
		active.Reload(next)
	})
	if allocs > 0 {
		t.Fatalf("Rules.Reload allocated %.1f objects/op on pre-initialized 2000-rule set, want 0 (tries may have been rebuilt)", allocs)
	}
}
