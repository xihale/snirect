package core

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/xihale/snirect/internal/mobilebridge"
	ruleslib "github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/update"
)

// RuleSyncInfo is the gomobile-facing summary returned by SyncUpstreamRules.
type RuleSyncInfo struct {
	SourceURL  string
	HostsCount int
	AlterCount int
	Changed    bool
}

// newAndroidRuleSyncClient is overridden in unit tests to inject a mock transport.
var newAndroidRuleSyncClient = func(r *ruleslib.Rules, dialer *net.Dialer) *update.RuleSyncClient {
	return update.NewRuleSyncClient(r, dialer)
}

// reloadAndroidRules is overridden in unit tests to observe reload invocations.
var reloadAndroidRules = ReloadRules

func loadAndroidRules(cfg *Config) (*ruleslib.Rules, error) {
	appState.mu.Lock()
	dir := appState.dataDir
	appState.mu.Unlock()
	var customPath, customJSON string
	var excludes []string
	if cfg != nil {
		customPath = cfg.CustomRulesPath
		customJSON = cfg.CustomRulesJSON
		excludes = cfg.ExcludeDomains
	}
	return ruleslib.LoadLayered(mobilebridge.BuildRuleLoadOptions(dir, customPath, customJSON, excludes))
}

// ReloadRules validates and atomically hot-reloads the active engine's layered
// ruleset without restarting the VPN or dropping active connections.
//
// configJSON is an optional JSON object:
//
//	{"custom_rules_path": "...", "custom_rules_json": "...", "exclude_domains": ["..."]}
//
// Pass "" or "{}" to re-read the previously configured custom file and upstream
// cache. If validation fails, the previously active ruleset is left untouched.
func ReloadRules(configJSON string) error {
	appState.mu.Lock()
	dataDir := appState.dataDir
	current := mobilebridge.RuleState{
		CustomRulesPath: appState.customRulesPath,
		CustomRulesJSON: appState.customRulesJSON,
		ExcludeDomains:  append([]string(nil), appState.excludeDomains...),
	}
	activeRules := appState.engine.rules
	appState.mu.Unlock()

	res, err := mobilebridge.ReloadRules(mobilebridge.ReloadRulesInput{
		DataDir:     dataDir,
		ConfigJSON:  configJSON,
		Current:     current,
		ActiveRules: activeRules,
	})
	if err != nil {
		return err
	}

	appState.mu.Lock()
	appState.customRulesPath = res.State.CustomRulesPath
	appState.customRulesJSON = res.State.CustomRulesJSON
	appState.excludeDomains = res.State.ExcludeDomains
	appState.mu.Unlock()

	LogInfo("CORE: Rules reloaded")
	return nil
}

// SyncUpstreamRules fetches the latest Cealing-Host rules (trying primary and
// mirror URLs), validates the payload, writes the local cache atomically, and
// hot-reloads the running engine's ruleset in-place when the cache changed.
//
// urlsJSON is an optional JSON array of URLs; pass "" to use the configured
// rule_update_urls or the default GitHub + mirror list.
func SyncUpstreamRules(urlsJSON string) (*RuleSyncInfo, error) {
	urls, err := mobilebridge.ParseRuleURLs(urlsJSON)
	if err != nil {
		return nil, err
	}

	appState.mu.Lock()
	dataDir := appState.dataDir
	activeRules := appState.engine.rules
	bypass := appState.engine.bypassDialer
	fallbackURLs := append([]string(nil), appState.ruleUpdateURLs...)
	appState.mu.Unlock()

	res, err := mobilebridge.SyncUpstreamRules(context.Background(), mobilebridge.SyncUpstreamRulesInput{
		DataDir:      dataDir,
		URLs:         urls,
		FallbackURLs: fallbackURLs,
		Timeout:      60 * time.Second,
		ActiveRules:  activeRules,
		Dialer:       bypass,
		NewClient:    newAndroidRuleSyncClient,
	})
	if err != nil {
		return nil, err
	}

	if !res.Changed {
		LogInfo("CORE: Upstream rules synced from %s (%d hosts, %d SNI; unchanged, reload skipped)", res.SourceURL, res.HostsCount, res.AlterCount)
	} else {
		appState.mu.Lock()
		hasActiveRules := appState.engine.rules != nil
		appState.mu.Unlock()

		if hasActiveRules {
			if err := reloadAndroidRules(""); err != nil {
				return nil, fmt.Errorf("cached upstream rules saved but reload failed: %w", err)
			}
			LogInfo("CORE: Upstream rules synced from %s (%d hosts, %d SNI)", res.SourceURL, res.HostsCount, res.AlterCount)
		} else {
			LogInfo("CORE: Upstream rules synced from %s (%d hosts, %d SNI; engine stopped, reload skipped)", res.SourceURL, res.HostsCount, res.AlterCount)
		}
	}

	return &RuleSyncInfo{
		SourceURL:  res.SourceURL,
		HostsCount: res.HostsCount,
		AlterCount: res.AlterCount,
		Changed:    res.Changed,
	}, nil
}

// ResetUpstreamRules deletes the cached upstream rules snapshot and reloads the
// active ruleset back to built-in defaults plus any local custom overlay.
func ResetUpstreamRules() error {
	appState.mu.Lock()
	dataDir := appState.dataDir
	appState.mu.Unlock()
	if err := mobilebridge.ResetUpstreamRulesCache(dataDir); err != nil {
		return fmt.Errorf("remove upstream rules cache: %w", err)
	}
	return ReloadRules("")
}
