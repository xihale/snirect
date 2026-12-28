package mobilebridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/update"
)

// UpstreamCacheFilename is the filename used to store cached upstream rules
// inside a mobile platform's data directory.
const UpstreamCacheFilename = "rules_upstream.json"

// RuleReloadPayload is the shared JSON payload accepted by mobile rule reload bridges.
type RuleReloadPayload struct {
	CustomRulesPath *string  `json:"custom_rules_path,omitempty"`
	CustomRulesJSON *string  `json:"custom_rules_json,omitempty"`
	ExcludeDomains  []string `json:"exclude_domains,omitempty"`
	RuleUpdateURLs  []string `json:"rule_update_urls,omitempty"`
}

// RuleState holds the mutable layered rule configuration persisted by a mobile bridge.
type RuleState struct {
	CustomRulesPath string
	CustomRulesJSON string
	ExcludeDomains  []string
	RuleUpdateURLs  []string
}

// Apply merges non-nil fields from payload into a copy of s.
func (s RuleState) Apply(payload RuleReloadPayload) RuleState {
	next := RuleState{
		CustomRulesPath: s.CustomRulesPath,
		CustomRulesJSON: s.CustomRulesJSON,
		ExcludeDomains:  append([]string(nil), s.ExcludeDomains...),
		RuleUpdateURLs:  append([]string(nil), s.RuleUpdateURLs...),
	}
	if payload.CustomRulesPath != nil {
		next.CustomRulesPath = *payload.CustomRulesPath
	}
	if payload.CustomRulesJSON != nil {
		next.CustomRulesJSON = *payload.CustomRulesJSON
	}
	if payload.ExcludeDomains != nil {
		next.ExcludeDomains = append([]string(nil), payload.ExcludeDomains...)
	}
	if payload.RuleUpdateURLs != nil {
		next.RuleUpdateURLs = append([]string(nil), payload.RuleUpdateURLs...)
	}
	return next
}

// UpstreamCachePath returns the path to the cached upstream rules file inside dataDir.
func UpstreamCachePath(dataDir string) string {
	if dataDir == "" {
		return UpstreamCacheFilename
	}
	return filepath.Join(dataDir, UpstreamCacheFilename)
}

// ResolveRulePath resolves a custom rule file path against dataDir when p is relative.
func ResolveRulePath(dataDir, p string) string {
	p = strings.TrimSpace(p)
	if p == "" || filepath.IsAbs(p) || dataDir == "" {
		return p
	}
	return filepath.Join(dataDir, p)
}

// BuildRuleLoadOptions constructs rules.LoadOptions for layered rule loading.
func BuildRuleLoadOptions(dataDir, customPath, customJSON string, excludes []string) rules.LoadOptions {
	return rules.LoadOptions{
		UpstreamCachePath: UpstreamCachePath(dataDir),
		CustomFilePath:    ResolveRulePath(dataDir, customPath),
		CustomJSON:        customJSON,
		Exclude:           excludes,
	}
}

// ParseRuleReloadPayload parses an optional JSON reload payload.
// It returns ok=false when configJSON is empty or whitespace-only.
func ParseRuleReloadPayload(configJSON string) (RuleReloadPayload, bool, error) {
	trimmed := strings.TrimSpace(configJSON)
	if trimmed == "" {
		return RuleReloadPayload{}, false, nil
	}
	var payload RuleReloadPayload
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return RuleReloadPayload{}, false, fmt.Errorf("invalid reload rules JSON: %w", err)
	}
	return payload, true, nil
}

// ParseRuleURLs parses an optional JSON array of upstream rule URLs.
func ParseRuleURLs(urlsJSON string) ([]string, error) {
	trimmed := strings.TrimSpace(urlsJSON)
	if trimmed == "" {
		return nil, nil
	}
	var urls []string
	if err := json.Unmarshal([]byte(trimmed), &urls); err != nil {
		return nil, fmt.Errorf("invalid rule URLs JSON: %w", err)
	}
	return urls, nil
}

// ReloadRulesInput parameterizes a layered rule reload.
type ReloadRulesInput struct {
	DataDir     string
	ConfigJSON  string
	Current     RuleState
	ActiveRules *rules.Rules
	// Validate, if non-nil, is invoked with the newly loaded rules before
	// ActiveRules is updated. Returning an error aborts the reload.
	Validate func(next *rules.Rules) error
}

// ReloadRulesResult contains the loaded rules and updated RuleState after a reload.
type ReloadRulesResult struct {
	Rules *rules.Rules
	State RuleState
}

// ReloadRules parses an optional reload payload, loads the layered ruleset,
// runs optional validation, and atomically reloads ActiveRules in-place.
func ReloadRules(in ReloadRulesInput) (ReloadRulesResult, error) {
	state := RuleState{
		CustomRulesPath: in.Current.CustomRulesPath,
		CustomRulesJSON: in.Current.CustomRulesJSON,
		ExcludeDomains:  append([]string(nil), in.Current.ExcludeDomains...),
		RuleUpdateURLs:  append([]string(nil), in.Current.RuleUpdateURLs...),
	}
	if payload, ok, err := ParseRuleReloadPayload(in.ConfigJSON); err != nil {
		return ReloadRulesResult{}, err
	} else if ok {
		state = state.Apply(payload)
	}

	opts := BuildRuleLoadOptions(in.DataDir, state.CustomRulesPath, state.CustomRulesJSON, state.ExcludeDomains)
	next, err := rules.LoadLayered(opts)
	if err != nil {
		return ReloadRulesResult{}, err
	}
	if in.Validate != nil {
		if err := in.Validate(next); err != nil {
			return ReloadRulesResult{}, err
		}
	}
	if in.ActiveRules != nil {
		in.ActiveRules.Reload(next)
	}
	return ReloadRulesResult{
		Rules: next,
		State: state,
	}, nil
}

// SyncUpstreamRulesInput parameterizes an upstream rule sync to disk.
type SyncUpstreamRulesInput struct {
	DataDir      string
	URLs         []string
	FallbackURLs []string
	Timeout      time.Duration
	ActiveRules  *rules.Rules
	Dialer       *net.Dialer
	// NewClient overrides update.NewRuleSyncClient when non-nil (e.g. in unit tests).
	NewClient func(r *rules.Rules, dialer *net.Dialer) *update.RuleSyncClient
	// EnsureDir creates DataDir with 0o700 permissions before syncing when true.
	EnsureDir bool
}

// SyncUpstreamRules fetches upstream rules and writes them to the platform's
// upstream cache file. Callers are responsible for triggering a subsequent reload.
func SyncUpstreamRules(ctx context.Context, in SyncUpstreamRulesInput) (update.RuleSyncResult, error) {
	urls := append([]string(nil), in.URLs...)
	if len(urls) == 0 {
		urls = append([]string(nil), in.FallbackURLs...)
	}

	if in.EnsureDir && in.DataDir != "" {
		if err := os.MkdirAll(in.DataDir, 0o700); err != nil {
			return update.RuleSyncResult{}, fmt.Errorf("create data dir: %w", err)
		}
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if in.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, in.Timeout)
		defer cancel()
	}

	newClient := in.NewClient
	if newClient == nil {
		newClient = update.NewRuleSyncClient
	}
	client := newClient(in.ActiveRules, in.Dialer)
	defer client.CloseIdleConnections()
	return client.SyncToFile(ctx, urls, UpstreamCachePath(in.DataDir), false)
}

// ResetUpstreamRulesCache removes the cached upstream rules file from dataDir.
// Missing cache files are ignored.
func ResetUpstreamRulesCache(dataDir string) error {
	cachePath := UpstreamCachePath(dataDir)
	if err := os.Remove(cachePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
