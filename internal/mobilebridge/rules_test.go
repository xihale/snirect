package mobilebridge

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/update"
)

func TestResolveRulePathAndBuildLoadOptions(t *testing.T) {
	absPath := filepath.Join(t.TempDir(), "custom.json")

	if got := UpstreamCachePath(""); got != UpstreamCacheFilename {
		t.Fatalf("UpstreamCachePath(\"\") = %q, want %q", got, UpstreamCacheFilename)
	}
	if got := UpstreamCachePath("/data/snirect"); got != filepath.Join("/data/snirect", UpstreamCacheFilename) {
		t.Fatalf("UpstreamCachePath(/data/snirect) = %q", got)
	}

	if got := ResolveRulePath("/data/snirect", "  "); got != "" {
		t.Fatalf("ResolveRulePath blank = %q, want empty", got)
	}
	if got := ResolveRulePath("/data/snirect", "  custom.json  "); got != filepath.Join("/data/snirect", "custom.json") {
		t.Fatalf("ResolveRulePath relative = %q", got)
	}
	if got := ResolveRulePath("", "custom.json"); got != "custom.json" {
		t.Fatalf("ResolveRulePath empty dir = %q, want custom.json", got)
	}
	if got := ResolveRulePath("/data/snirect", absPath); got != absPath {
		t.Fatalf("ResolveRulePath absolute = %q, want %q", got, absPath)
	}

	opts := BuildRuleLoadOptions("/data/snirect", "overlay.json", `{"hosts":{}}`, []string{"a.example"})
	if opts.UpstreamCachePath != filepath.Join("/data/snirect", UpstreamCacheFilename) {
		t.Fatalf("unexpected UpstreamCachePath: %q", opts.UpstreamCachePath)
	}
	if opts.CustomFilePath != filepath.Join("/data/snirect", "overlay.json") {
		t.Fatalf("unexpected CustomFilePath: %q", opts.CustomFilePath)
	}
	if opts.CustomJSON != `{"hosts":{}}` || !slices.Equal(opts.Exclude, []string{"a.example"}) {
		t.Fatalf("unexpected opts: %+v", opts)
	}
}

func TestParseRuleReloadPayloadAndApply(t *testing.T) {
	if _, ok, err := ParseRuleReloadPayload("   "); err != nil || ok {
		t.Fatalf("expected (ok=false, err=nil) for blank payload, got (%v, %v)", ok, err)
	}
	if _, _, err := ParseRuleReloadPayload("{bad"); err == nil || !strings.Contains(err.Error(), "invalid reload rules JSON") {
		t.Fatalf("expected invalid reload rules JSON error, got %v", err)
	}

	payload, ok, err := ParseRuleReloadPayload(`{
		"custom_rules_path": "local.json",
		"exclude_domains": ["x.test"],
		"rule_update_urls": ["https://example.test/rules.json"]
	}`)
	if err != nil || !ok {
		t.Fatalf("ParseRuleReloadPayload() = (%+v, %v, %v)", payload, ok, err)
	}

	base := RuleState{
		CustomRulesPath: "old.json",
		CustomRulesJSON: `{"hosts":{"keep.test":"1.2.3.4"}}`,
		ExcludeDomains:  []string{"old.test"},
		RuleUpdateURLs:  []string{"https://old.test/rules.json"},
	}
	next := base.Apply(payload)
	if next.CustomRulesPath != "local.json" {
		t.Fatalf("CustomRulesPath = %q, want local.json", next.CustomRulesPath)
	}
	if next.CustomRulesJSON != base.CustomRulesJSON {
		t.Fatalf("CustomRulesJSON should be preserved when omitted, got %q", next.CustomRulesJSON)
	}
	if !slices.Equal(next.ExcludeDomains, []string{"x.test"}) {
		t.Fatalf("ExcludeDomains = %v, want [x.test]", next.ExcludeDomains)
	}
	if !slices.Equal(next.RuleUpdateURLs, []string{"https://example.test/rules.json"}) {
		t.Fatalf("RuleUpdateURLs = %v", next.RuleUpdateURLs)
	}
}

func TestParseRuleURLs(t *testing.T) {
	if urls, err := ParseRuleURLs("  "); err != nil || len(urls) != 0 {
		t.Fatalf("ParseRuleURLs blank = (%v, %v)", urls, err)
	}
	if _, err := ParseRuleURLs("{not-array"); err == nil || !strings.Contains(err.Error(), "invalid rule URLs JSON") {
		t.Fatalf("expected invalid rule URLs JSON error, got %v", err)
	}
	urls, err := ParseRuleURLs(`["https://a.test/r.json","https://b.test/r.json"]`)
	if err != nil || !slices.Equal(urls, []string{"https://a.test/r.json", "https://b.test/r.json"}) {
		t.Fatalf("ParseRuleURLs valid = (%v, %v)", urls, err)
	}
}

func TestReloadSyncAndResetOrchestration(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested-data")

	initial, err := rules.LoadLayered(BuildRuleLoadOptions(dir, "", `{"hosts":{"init.mobile.test":"10.0.0.1"}}`, nil))
	if err != nil {
		t.Fatalf("LoadLayered initial: %v", err)
	}

	// Validate failure must preserve active rules.
	_, err = ReloadRules(ReloadRulesInput{
		DataDir:     dir,
		ConfigJSON:  `{"custom_rules_json":"{\"hosts\":{\"init.mobile.test\":\"10.0.0.2\"}}"}`,
		ActiveRules: initial,
		Validate: func(*rules.Rules) error {
			return errors.New("rejected by validator")
		},
	})
	if err == nil || !strings.Contains(err.Error(), "rejected by validator") {
		t.Fatalf("expected validator error, got %v", err)
	}
	if ip, ok := initial.GetHost("init.mobile.test"); !ok || ip != "10.0.0.1" {
		t.Fatalf("active rules mutated despite validator failure: (%q, %v)", ip, ok)
	}

	// Sync with EnsureDir=true and mirror fallback.
	var sawTimeout bool
	res, err := SyncUpstreamRules(context.Background(), SyncUpstreamRulesInput{
		DataDir:      dir,
		FallbackURLs: []string{"https://primary.test/rules.json", "https://mirror.test/rules.json"},
		Timeout:      10 * time.Second,
		ActiveRules:  initial,
		EnsureDir:    true,
		NewClient: func(r *rules.Rules, dialer *net.Dialer) *update.RuleSyncClient {
			c := update.NewRuleSyncClient(r, dialer)
			c.Do = func(req *http.Request) (*http.Response, error) {
				_, sawTimeout = req.Context().Deadline()
				if req.URL.String() == "https://primary.test/rules.json" {
					return nil, errors.New("primary unavailable")
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`[[["synced.mobile.test"], "sni.sync", "10.20.30.40"]]`)),
				}, nil
			}
			return c
		},
	})
	if err != nil {
		t.Fatalf("SyncUpstreamRules() error = %v", err)
	}
	if !sawTimeout {
		t.Fatal("expected SyncUpstreamRules to apply timeout deadline to request context")
	}
	if res.SourceURL != "https://mirror.test/rules.json" || !res.Changed {
		t.Fatalf("unexpected sync result: %+v", res)
	}
	if _, err := os.Stat(UpstreamCachePath(dir)); err != nil {
		t.Fatalf("expected upstream cache file: %v", err)
	}

	// Reload picks up synced upstream cache and updates active rules in-place.
	reloaded, err := ReloadRules(ReloadRulesInput{
		DataDir:     dir,
		Current:     RuleState{CustomRulesJSON: `{"hosts":{"init.mobile.test":"10.0.0.1"}}`},
		ActiveRules: initial,
	})
	if err != nil {
		t.Fatalf("ReloadRules() error = %v", err)
	}
	if reloaded.Rules == nil {
		t.Fatal("expected non-nil reloaded rules")
	}
	if ip, ok := initial.GetHost("synced.mobile.test"); !ok || ip != "10.20.30.40" {
		t.Fatalf("synced host = (%q, %v), want (10.20.30.40, true)", ip, ok)
	}

	// Reset removes cache file and is idempotent when called twice.
	if err := ResetUpstreamRulesCache(dir); err != nil {
		t.Fatalf("ResetUpstreamRulesCache() error = %v", err)
	}
	if err := ResetUpstreamRulesCache(dir); err != nil {
		t.Fatalf("second ResetUpstreamRulesCache() error = %v", err)
	}
	if _, err := os.Stat(UpstreamCachePath(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected upstream cache file to be removed, stat err = %v", err)
	}
}
