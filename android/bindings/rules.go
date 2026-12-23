package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	ruleslib "github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/update"
)

const androidUpstreamCacheFile = "rules_upstream.json"

// RuleSyncInfo is the gomobile-facing summary returned by SyncUpstreamRules.
type RuleSyncInfo struct {
	SourceURL  string
	HostsCount int
	AlterCount int
	Changed    bool
}

type ruleReloadPayload struct {
	CustomRulesPath *string  `json:"custom_rules_path,omitempty"`
	CustomRulesJSON *string  `json:"custom_rules_json,omitempty"`
	ExcludeDomains  []string `json:"exclude_domains,omitempty"`
}

// newAndroidRuleSyncClient is overridden in unit tests to inject a mock transport.
var newAndroidRuleSyncClient = func(r *ruleslib.Rules, dialer *net.Dialer) *update.RuleSyncClient {
	return update.NewRuleSyncClient(r, dialer)
}

func getUpstreamCachePath() string {
	appState.mu.Lock()
	dir := appState.dataDir
	appState.mu.Unlock()
	if dir == "" {
		return androidUpstreamCacheFile
	}
	return filepath.Join(dir, androidUpstreamCacheFile)
}

func resolveAndroidRulePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	appState.mu.Lock()
	dir := appState.dataDir
	appState.mu.Unlock()
	if dir == "" {
		return p
	}
	return filepath.Join(dir, p)
}

func loadAndroidRules(cfg *Config) (*ruleslib.Rules, error) {
	opts := ruleslib.LoadOptions{
		UpstreamCachePath: getUpstreamCachePath(),
	}
	if cfg != nil {
		opts.CustomFilePath = resolveAndroidRulePath(cfg.CustomRulesPath)
		opts.CustomJSON = cfg.CustomRulesJSON
		opts.Exclude = cfg.ExcludeDomains
	}
	return ruleslib.LoadLayered(opts)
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
	customPath := appState.customRulesPath
	customJSON := appState.customRulesJSON
	excludes := append([]string(nil), appState.excludeDomains...)
	activeRules := appState.engine.rules
	appState.mu.Unlock()

	if trimmed := strings.TrimSpace(configJSON); trimmed != "" {
		var payload ruleReloadPayload
		if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
			return fmt.Errorf("invalid reload rules JSON: %w", err)
		}
		if payload.CustomRulesPath != nil {
			customPath = *payload.CustomRulesPath
		}
		if payload.CustomRulesJSON != nil {
			customJSON = *payload.CustomRulesJSON
		}
		if payload.ExcludeDomains != nil {
			excludes = append([]string(nil), payload.ExcludeDomains...)
		}
	}

	opts := ruleslib.LoadOptions{
		UpstreamCachePath: getUpstreamCachePath(),
		CustomFilePath:    resolveAndroidRulePath(customPath),
		CustomJSON:        customJSON,
		Exclude:           excludes,
	}

	next, err := ruleslib.LoadLayered(opts)
	if err != nil {
		return err
	}

	if activeRules != nil {
		activeRules.Reload(next)
	}

	appState.mu.Lock()
	appState.customRulesPath = customPath
	appState.customRulesJSON = customJSON
	appState.excludeDomains = excludes
	appState.mu.Unlock()

	LogInfo("CORE: Rules reloaded")
	return nil
}

// SyncUpstreamRules fetches the latest Cealing-Host rules (trying primary and
// mirror URLs), validates the payload, writes the local cache atomically, and
// hot-reloads the running engine's ruleset in-place.
//
// urlsJSON is an optional JSON array of URLs; pass "" to use the configured
// rule_update_urls or the default GitHub + mirror list.
func SyncUpstreamRules(urlsJSON string) (*RuleSyncInfo, error) {
	var urls []string
	if trimmed := strings.TrimSpace(urlsJSON); trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &urls); err != nil {
			return nil, fmt.Errorf("invalid rule URLs JSON: %w", err)
		}
	}

	appState.mu.Lock()
	activeRules := appState.engine.rules
	bypass := appState.engine.bypassDialer
	if len(urls) == 0 {
		urls = append([]string(nil), appState.ruleUpdateURLs...)
	}
	appState.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	client := newAndroidRuleSyncClient(activeRules, bypass)
	res, err := client.SyncToFile(ctx, urls, getUpstreamCachePath(), false)
	if err != nil {
		return nil, err
	}

	if err := ReloadRules(""); err != nil {
		return nil, fmt.Errorf("cached upstream rules saved but reload failed: %w", err)
	}

	LogInfo("CORE: Upstream rules synced from %s (%d hosts, %d SNI)", res.SourceURL, res.HostsCount, res.AlterCount)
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
	cachePath := getUpstreamCachePath()
	if err := os.Remove(cachePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove upstream rules cache: %w", err)
	}
	return ReloadRules("")
}
