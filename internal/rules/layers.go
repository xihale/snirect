package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// RuleLayer identifies which layer provided an effective rule.
type RuleLayer string

const (
	LayerNone     RuleLayer = ""
	LayerBuiltin  RuleLayer = "built-in"
	LayerUpstream RuleLayer = "upstream"
	LayerCustom   RuleLayer = "custom"
	LayerExcluded RuleLayer = "excluded"
)

// Overlay represents a layer of routing overrides (upstream cache or local custom rules).
type Overlay struct {
	AlterHostname map[string]string      `json:"alter_hostname,omitempty" toml:"alter_hostname,omitempty"`
	Hosts         map[string]string      `json:"hosts,omitempty" toml:"hosts,omitempty"`
	CertVerify    map[string]interface{} `json:"cert_verify,omitempty" toml:"cert_verify,omitempty"`
	IgnoreExpiry  map[string]bool        `json:"ignore_expiry,omitempty" toml:"ignore_expiry,omitempty"`
	Exclude       []string               `json:"exclude,omitempty" toml:"exclude,omitempty"`
}

// LoadOptions configures layered rule composition.
type LoadOptions struct {
	// UpstreamCachePath is an optional path to a cached Cealing-Host JSON snapshot.
	UpstreamCachePath string
	// CustomFilePath is an optional path to a local TOML or JSON overlay file.
	CustomFilePath string
	// CustomJSON is optional inline JSON (either Overlay object or Cealing-Host array).
	CustomJSON string
	// Exclude holds additional domain exclusion patterns (e.g. from config.toml or mobile config).
	Exclude []string
}

// FieldMatch describes the effective value and provenance for a single rule field.
type FieldMatch[T any] struct {
	Value   T
	Matched bool
	Pattern string
	Layer   RuleLayer
}

// MatchResult describes the complete layered rule evaluation for a hostname.
type MatchResult struct {
	Host           string
	Excluded       bool
	ExcludePattern string
	IP             FieldMatch[string]
	SNI            FieldMatch[string]
	CertVerify     FieldMatch[CertPolicy]
	IgnoreExpiry   FieldMatch[bool]
	WinningLayer   RuleLayer
}

// RulesSnapshot is a thread-safe copy of the active rule maps and their layer metadata.
type RulesSnapshot struct {
	AlterHostname map[string]string
	Hosts         map[string]string
	CertVerify    map[string]interface{}
	IgnoreExpiry  map[string]bool
	Exclude       []string
	AlterLayers   map[string]RuleLayer
	HostsLayers   map[string]RuleLayer
	CertLayers    map[string]RuleLayer
	IgnoreLayers  map[string]RuleLayer
	ActiveLayers  []RuleLayer
}

// ValidatePattern checks that a rule key is a syntactically valid host or wildcard pattern.
func ValidatePattern(pattern string) error {
	p := normalizeHost(pattern)
	if p == "" {
		return fmt.Errorf("empty host pattern")
	}
	if strings.Contains(p, "://") || strings.ContainsAny(p, " \t\r\n/\\:?#@") {
		return fmt.Errorf("invalid host pattern %q: must be a domain or wildcard without scheme, path, or port", pattern)
	}
	if p == "*" || p == "*." {
		return fmt.Errorf("invalid host pattern %q: wildcard must include a domain suffix", pattern)
	}
	body := p
	if strings.HasPrefix(body, "*.") {
		body = body[2:]
	} else if strings.HasPrefix(body, "*") {
		body = body[1:]
	}
	if body == "" || strings.Contains(body, "*") {
		return fmt.Errorf("invalid host pattern %q: only a single leading wildcard is supported", pattern)
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if !isHostChar(c) {
			return fmt.Errorf("invalid host pattern %q: disallowed character %q", pattern, c)
		}
	}
	return nil
}

// ValidateHostTarget checks that a Hosts map target is a valid IP address or hostname.
func ValidateHostTarget(target string) error {
	t := strings.TrimSpace(target)
	if t == "" {
		return fmt.Errorf("empty host target")
	}
	if strings.Contains(t, "://") || strings.ContainsAny(t, " \t\r\n/\\?#") {
		return fmt.Errorf("invalid host target %q: must be an IP or hostname", target)
	}
	if ip := net.ParseIP(t); ip != nil {
		return nil
	}
	if strings.Contains(t, ":") {
		return fmt.Errorf("invalid host target %q: not a valid IP address or hostname", target)
	}
	norm := normalizeHost(t)
	if norm == "" || strings.Contains(norm, "*") {
		return fmt.Errorf("invalid host target %q", target)
	}
	for i := 0; i < len(norm); i++ {
		if !isHostChar(norm[i]) {
			return fmt.Errorf("invalid host target %q: disallowed character %q", target, norm[i])
		}
	}
	return nil
}

// ValidateSNITarget checks that an AlterHostname target is empty (strip SNI) or a valid hostname.
func ValidateSNITarget(target string) error {
	t := strings.TrimSpace(target)
	if t == "" {
		return nil // empty string means strip SNI
	}
	if strings.Contains(t, "://") || strings.ContainsAny(t, " \t\r\n/\\:?#*") {
		return fmt.Errorf("invalid SNI target %q", target)
	}
	norm := normalizeHost(t)
	if norm == "" {
		return fmt.Errorf("invalid SNI target %q", target)
	}
	for i := 0; i < len(norm); i++ {
		if !isHostChar(norm[i]) {
			return fmt.Errorf("invalid SNI target %q: disallowed character %q", target, norm[i])
		}
	}
	return nil
}

func isHostChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'
}

// Validate checks every pattern and value in the overlay for structural validity.
func (o *Overlay) Validate() error {
	if o == nil {
		return nil
	}
	for k, v := range o.AlterHostname {
		if err := ValidatePattern(k); err != nil {
			return fmt.Errorf("alter_hostname[%q]: %w", k, err)
		}
		if err := ValidateSNITarget(v); err != nil {
			return fmt.Errorf("alter_hostname[%q]: %w", k, err)
		}
	}
	for k, v := range o.Hosts {
		if err := ValidatePattern(k); err != nil {
			return fmt.Errorf("hosts[%q]: %w", k, err)
		}
		if err := ValidateHostTarget(v); err != nil {
			return fmt.Errorf("hosts[%q]: %w", k, err)
		}
	}
	for k, v := range o.CertVerify {
		if err := ValidatePattern(k); err != nil {
			return fmt.Errorf("cert_verify[%q]: %w", k, err)
		}
		if arr, ok := v.([]interface{}); ok {
			for i, item := range arr {
				s, ok := item.(string)
				if !ok || strings.TrimSpace(s) == "" {
					return fmt.Errorf("cert_verify[%q][%d]: expected non-empty string", k, i)
				}
			}
		}
		if _, err := ParseCertPolicy(v); err != nil {
			return fmt.Errorf("cert_verify[%q]: %w", k, err)
		}
	}
	for k := range o.IgnoreExpiry {
		if err := ValidatePattern(k); err != nil {
			return fmt.Errorf("ignore_expiry[%q]: %w", k, err)
		}
	}
	for _, p := range o.Exclude {
		if err := ValidatePattern(p); err != nil {
			return fmt.Errorf("exclude[%q]: %w", p, err)
		}
	}
	return nil
}

// ParseCealingHostJSON parses an upstream Cealing-Host JSON array into an Overlay
// while preserving Snirect's safety adaptations:
//   - skips browser-only (#) and disabled (^) entries
//   - strips leading $ prefixes
//   - expands *t.me -> *.t.me + t.me (and *telegram.me -> *.telegram.me + telegram.me)
//   - skips empty hosts and loopback (127.0.0.1, ::1, 0.0.0.0) from Hosts
//   - drops IPv6-only hosts from Hosts while keeping AlterHostname
//   - does not populate CertVerify or IgnoreExpiry so built-in pins stay intact
func ParseCealingHostJSON(data []byte) (*Overlay, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty Cealing-Host JSON payload")
	}
	if trimmed[0] != '[' {
		return nil, errors.New("invalid Cealing-Host JSON: expected top-level array")
	}

	var rawEntries []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawEntries); err != nil {
		return nil, fmt.Errorf("invalid Cealing-Host JSON syntax: %w", err)
	}
	if len(rawEntries) == 0 {
		return nil, errors.New("Cealing-Host JSON contains no entries")
	}

	ov := &Overlay{
		AlterHostname: make(map[string]string),
		Hosts:         make(map[string]string),
	}

	validRules := 0
	for i, rawEntry := range rawEntries {
		var tuple []json.RawMessage
		if err := json.Unmarshal(rawEntry, &tuple); err != nil {
			return nil, fmt.Errorf("Cealing-Host entry %d: expected array tuple: %w", i, err)
		}
		if len(tuple) != 3 {
			return nil, fmt.Errorf("Cealing-Host entry %d: expected 3 elements [domains, sni, ip], got %d", i, len(tuple))
		}

		var domains []string
		if err := json.Unmarshal(tuple[0], &domains); err != nil {
			return nil, fmt.Errorf("Cealing-Host entry %d: invalid domains list: %w", i, err)
		}

		var sniPtr *string
		if err := json.Unmarshal(tuple[1], &sniPtr); err != nil {
			return nil, fmt.Errorf("Cealing-Host entry %d: invalid sni field: %w", i, err)
		}
		var ipPtr *string
		if err := json.Unmarshal(tuple[2], &ipPtr); err != nil {
			return nil, fmt.Errorf("Cealing-Host entry %d: invalid ip field: %w", i, err)
		}

		sni := ""
		if sniPtr != nil {
			sni = strings.TrimSpace(*sniPtr)
		}
		if err := ValidateSNITarget(sni); err != nil {
			return nil, fmt.Errorf("Cealing-Host entry %d: %w", i, err)
		}

		ip := ""
		if ipPtr != nil {
			ip = strings.TrimSpace(*ipPtr)
		}
		keepHost := false
		if ip != "" && !isLoopbackOrEmptyHost(ip) {
			if err := ValidateHostTarget(ip); err != nil {
				return nil, fmt.Errorf("Cealing-Host entry %d: %w", i, err)
			}
			// Drop IPv6-only hosts from Hosts while still keeping AlterHostname.
			parsedIP := net.ParseIP(ip)
			if parsedIP == nil || parsedIP.To4() != nil {
				keepHost = true
			}
		}

		for _, rawDomain := range domains {
			d := strings.TrimSpace(rawDomain)
			if d == "" {
				continue
			}
			// Skip browser-only (#) and disabled (^) entries.
			if strings.HasPrefix(d, "#") || strings.HasPrefix(d, "^") {
				continue
			}
			// Strip leading $ prefix.
			d = strings.TrimPrefix(d, "$")
			d = normalizeHost(d)
			if d == "" {
				continue
			}

			expanded := expandSafePatterns(d)
			for _, pat := range expanded {
				if err := ValidatePattern(pat); err != nil {
					return nil, fmt.Errorf("Cealing-Host entry %d: %w", i, err)
				}
				ov.AlterHostname[pat] = sni
				if keepHost {
					ov.Hosts[pat] = ip
				}
				validRules++
			}
		}
	}

	if validRules == 0 {
		return nil, errors.New("Cealing-Host JSON produced zero usable rules")
	}
	return ov, nil
}

func isLoopbackOrEmptyHost(ip string) bool {
	switch strings.TrimSpace(ip) {
	case "", "127.0.0.1", "::1", "0.0.0.0":
		return true
	default:
		return false
	}
}

// expandSafePatterns preserves Snirect's safety split for t.me and telegram.me:
// upstream "*t.me" would match unrelated domains like "about.me", so split it
// into "*.t.me" and "t.me".
func expandSafePatterns(pattern string) []string {
	switch pattern {
	case "*t.me":
		return []string{"*.t.me", "t.me"}
	case "*telegram.me":
		return []string{"*.telegram.me", "telegram.me"}
	default:
		return []string{pattern}
	}
}

// ParseOverlay parses a custom overlay in JSON (object or Cealing-Host array) or TOML format.
func ParseOverlay(data []byte, formatHint string) (*Overlay, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return &Overlay{}, nil
	}

	ext := strings.ToLower(strings.TrimSpace(formatHint))
	if ext == ".json" || ext == "json" || trimmed[0] == '{' || trimmed[0] == '[' {
		if trimmed[0] == '[' {
			return ParseCealingHostJSON(trimmed)
		}
		var ov Overlay
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&ov); err != nil {
			return nil, fmt.Errorf("invalid custom rules JSON: %w", err)
		}
		if err := ov.Validate(); err != nil {
			return nil, err
		}
		return &ov, nil
	}

	var ov Overlay
	if err := toml.Unmarshal(trimmed, &ov); err != nil {
		return nil, fmt.Errorf("invalid custom rules TOML: %w", err)
	}
	if err := ov.Validate(); err != nil {
		return nil, err
	}
	return &ov, nil
}

// Compose builds an initialized *Rules from the 4 ordered layers:
//  1. built-in defaults (builtinRules)
//  2. upstream cached snapshot (optional)
//  3. local custom overlay (optional)
//  4. domain exclusions (from custom.Exclude + extraExcludes)
//
// builtinRules is never mutated.
func Compose(upstream, custom *Overlay, extraExcludes []string) (*Rules, error) {
	if err := upstream.Validate(); err != nil {
		return nil, fmt.Errorf("invalid upstream overlay: %w", err)
	}
	if err := custom.Validate(); err != nil {
		return nil, fmt.Errorf("invalid custom overlay: %w", err)
	}
	for _, p := range extraExcludes {
		if err := ValidatePattern(p); err != nil {
			return nil, fmt.Errorf("invalid exclude pattern %q: %w", p, err)
		}
	}

	base, err := LoadRules()
	if err != nil {
		return nil, err
	}

	r := NewRules()
	r.alterLayers = make(map[string]RuleLayer, len(base.AlterHostname))
	r.hostsLayers = make(map[string]RuleLayer, len(base.Hosts))
	r.certLayers = make(map[string]RuleLayer, len(base.CertVerify))
	r.ignoreLayers = make(map[string]RuleLayer, len(base.IgnoreExpiry))
	r.activeLayers = []RuleLayer{LayerBuiltin}

	// Layer 1: Built-in defaults.
	base.mu.RLock()
	for k, v := range base.AlterHostname {
		norm := normalizeHost(k)
		r.AlterHostname[norm] = v
		r.alterLayers[norm] = LayerBuiltin
	}
	for k, v := range base.Hosts {
		norm := normalizeHost(k)
		r.Hosts[norm] = v
		r.hostsLayers[norm] = LayerBuiltin
	}
	for k, v := range base.CertVerify {
		norm := normalizeHost(k)
		r.CertVerify[norm] = cloneCertValue(v)
		r.certLayers[norm] = LayerBuiltin
	}
	for k, v := range base.IgnoreExpiry {
		norm := normalizeHost(k)
		r.IgnoreExpiry[norm] = v
		r.ignoreLayers[norm] = LayerBuiltin
	}
	base.mu.RUnlock()

	applyOverlay := func(ov *Overlay, layer RuleLayer) {
		if ov == nil {
			return
		}
		applied := false
		for k, v := range ov.AlterHostname {
			norm := normalizeHost(k)
			r.AlterHostname[norm] = strings.TrimSpace(v)
			r.alterLayers[norm] = layer
			applied = true
		}
		for k, v := range ov.Hosts {
			norm := normalizeHost(k)
			r.Hosts[norm] = strings.TrimSpace(v)
			r.hostsLayers[norm] = layer
			applied = true
		}
		for k, v := range ov.CertVerify {
			norm := normalizeHost(k)
			r.CertVerify[norm] = cloneCertValue(v)
			r.certLayers[norm] = layer
			applied = true
		}
		for k, v := range ov.IgnoreExpiry {
			norm := normalizeHost(k)
			r.IgnoreExpiry[norm] = v
			r.ignoreLayers[norm] = layer
			applied = true
		}
		if applied {
			r.activeLayers = append(r.activeLayers, layer)
		}
	}

	// Layer 2: Cached upstream snapshot.
	applyOverlay(upstream, LayerUpstream)

	// Layer 3: Local custom overlay.
	applyOverlay(custom, LayerCustom)

	// Layer 4: Domain exclusions.
	excludeSet := make(map[string]struct{})
	if custom != nil {
		for _, p := range custom.Exclude {
			if norm := normalizeHost(p); norm != "" {
				excludeSet[norm] = struct{}{}
			}
		}
	}
	for _, p := range extraExcludes {
		if norm := normalizeHost(p); norm != "" {
			excludeSet[norm] = struct{}{}
		}
	}
	if len(excludeSet) > 0 {
		r.Exclude = make([]string, 0, len(excludeSet))
		for p := range excludeSet {
			r.Exclude = append(r.Exclude, p)
		}
		sort.Strings(r.Exclude)
		r.activeLayers = append(r.activeLayers, LayerExcluded)
	}

	r.Init()
	return r, nil
}

func cloneCertValue(v interface{}) interface{} {
	switch s := v.(type) {
	case []string:
		cp := make([]string, len(s))
		copy(cp, s)
		return cp
	case []interface{}:
		cp := make([]interface{}, len(s))
		copy(cp, s)
		return cp
	default:
		return v
	}
}

// LoadLayered loads and composes rules from the configured optional sources.
// Missing files on disk are skipped cleanly. Invalid files or inline JSON return
// a clear error so callers can preserve previously active rules or fall back.
func LoadLayered(opts LoadOptions) (*Rules, error) {
	var upstream *Overlay
	if p := strings.TrimSpace(opts.UpstreamCachePath); p != "" {
		data, err := os.ReadFile(p)
		if err != nil {
			if !os.IsNotExist(err) {
				return nil, fmt.Errorf("read upstream rules cache %s: %w", p, err)
			}
		} else if len(bytes.TrimSpace(data)) > 0 {
			upstream, err = ParseCealingHostJSON(data)
			if err != nil {
				return nil, fmt.Errorf("parse upstream rules cache %s: %w", p, err)
			}
		}
	}

	var custom *Overlay
	if p := strings.TrimSpace(opts.CustomFilePath); p != "" {
		data, err := os.ReadFile(p)
		if err != nil {
			if !os.IsNotExist(err) {
				return nil, fmt.Errorf("read custom rules file %s: %w", p, err)
			}
		} else if len(bytes.TrimSpace(data)) > 0 {
			custom, err = ParseOverlay(data, filepath.Ext(p))
			if err != nil {
				return nil, fmt.Errorf("parse custom rules file %s: %w", p, err)
			}
		}
	}

	if raw := strings.TrimSpace(opts.CustomJSON); raw != "" {
		inlineOv, err := ParseOverlay([]byte(raw), "json")
		if err != nil {
			return nil, fmt.Errorf("parse inline custom rules: %w", err)
		}
		custom = mergeOverlays(custom, inlineOv)
	}

	return Compose(upstream, custom, opts.Exclude)
}

func mergeOverlays(base, top *Overlay) *Overlay {
	if base == nil {
		return top
	}
	if top == nil {
		return base
	}
	out := &Overlay{
		AlterHostname: make(map[string]string, len(base.AlterHostname)+len(top.AlterHostname)),
		Hosts:         make(map[string]string, len(base.Hosts)+len(top.Hosts)),
		CertVerify:    make(map[string]interface{}, len(base.CertVerify)+len(top.CertVerify)),
		IgnoreExpiry:  make(map[string]bool, len(base.IgnoreExpiry)+len(top.IgnoreExpiry)),
		Exclude:       append(append([]string(nil), base.Exclude...), top.Exclude...),
	}
	for k, v := range base.AlterHostname {
		out.AlterHostname[k] = v
	}
	for k, v := range top.AlterHostname {
		out.AlterHostname[k] = v
	}
	for k, v := range base.Hosts {
		out.Hosts[k] = v
	}
	for k, v := range top.Hosts {
		out.Hosts[k] = v
	}
	for k, v := range base.CertVerify {
		out.CertVerify[k] = v
	}
	for k, v := range top.CertVerify {
		out.CertVerify[k] = v
	}
	for k, v := range base.IgnoreExpiry {
		out.IgnoreExpiry[k] = v
	}
	for k, v := range top.IgnoreExpiry {
		out.IgnoreExpiry[k] = v
	}
	return out
}

// Reload atomically replaces the rule maps and rebuilds tries under r.mu.
// Active readers (ProxyServer, DNS Resolver) immediately observe the new rules.
func (r *Rules) Reload(next *Rules) {
	if r == nil || next == nil || r == next {
		return
	}
	next.mu.RLock()
	alter := next.AlterHostname
	hosts := next.Hosts
	cert := next.CertVerify
	ignore := next.IgnoreExpiry
	exclude := append([]string(nil), next.Exclude...)
	alterLayers := next.alterLayers
	hostsLayers := next.hostsLayers
	certLayers := next.certLayers
	ignoreLayers := next.ignoreLayers
	activeLayers := append([]RuleLayer(nil), next.activeLayers...)
	next.mu.RUnlock()

	r.mu.Lock()
	r.AlterHostname = alter
	r.Hosts = hosts
	r.CertVerify = cert
	r.IgnoreExpiry = ignore
	r.Exclude = exclude
	r.alterLayers = alterLayers
	r.hostsLayers = hostsLayers
	r.certLayers = certLayers
	r.ignoreLayers = ignoreLayers
	r.activeLayers = activeLayers
	r.initLocked()
	r.mu.Unlock()
}

// ReloadFromOptions loads, validates, and composes a fresh ruleset from opts,
// then atomically swaps it into r. If loading or validation fails, r is left untouched.
func (r *Rules) ReloadFromOptions(opts LoadOptions) error {
	next, err := LoadLayered(opts)
	if err != nil {
		return err
	}
	r.Reload(next)
	return nil
}

// Snapshot returns a deep-enough copy of the active rule maps and layer provenance
// safe for concurrent inspection (e.g. `snirect rules list`).
func (r *Rules) Snapshot() RulesSnapshot {
	if r == nil {
		return RulesSnapshot{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	snap := RulesSnapshot{
		AlterHostname: make(map[string]string, len(r.AlterHostname)),
		Hosts:         make(map[string]string, len(r.Hosts)),
		CertVerify:    make(map[string]interface{}, len(r.CertVerify)),
		IgnoreExpiry:  make(map[string]bool, len(r.IgnoreExpiry)),
		Exclude:       append([]string(nil), r.Exclude...),
		AlterLayers:   make(map[string]RuleLayer, len(r.alterLayers)),
		HostsLayers:   make(map[string]RuleLayer, len(r.hostsLayers)),
		CertLayers:    make(map[string]RuleLayer, len(r.certLayers)),
		IgnoreLayers:  make(map[string]RuleLayer, len(r.ignoreLayers)),
		ActiveLayers:  append([]RuleLayer(nil), r.activeLayers...),
	}
	for k, v := range r.AlterHostname {
		snap.AlterHostname[k] = v
	}
	for k, v := range r.Hosts {
		snap.Hosts[k] = v
	}
	for k, v := range r.CertVerify {
		snap.CertVerify[k] = cloneCertValue(v)
	}
	for k, v := range r.IgnoreExpiry {
		snap.IgnoreExpiry[k] = v
	}
	for k, v := range r.alterLayers {
		snap.AlterLayers[k] = v
	}
	for k, v := range r.hostsLayers {
		snap.HostsLayers[k] = v
	}
	for k, v := range r.certLayers {
		snap.CertLayers[k] = v
	}
	for k, v := range r.ignoreLayers {
		snap.IgnoreLayers[k] = v
	}
	return snap
}

func (idx *ruleIndex[T]) lookupWithPattern(host string) (T, string, bool) {
	var zero T
	if host == "" {
		return zero, "", false
	}
	if v, ok := idx.exact[host]; ok {
		return v, host, true
	}
	if idx.root == nil {
		return zero, "", false
	}

	node := idx.root
	bestRank := len(idx.items)
	if node.anyRank >= 0 && node.anyRank < bestRank {
		bestRank = node.anyRank
	}
	if node.dotRank >= 0 && host[len(host)-1] == '.' && node.dotRank < bestRank {
		bestRank = node.dotRank
	}

	for k := len(host) - 1; k >= 0; k-- {
		c := host[k]
		if node.oneChild != nil && node.oneByte == c {
			node = node.oneChild
		} else if node.ascii != nil && c < 128 {
			node = node.ascii[c]
		} else {
			node = node.findNonASCII(c)
		}
		if node == nil {
			break
		}
		if node.anyRank >= 0 && node.anyRank < bestRank {
			bestRank = node.anyRank
		}
		if node.dotRank >= 0 && (k == 0 || host[k-1] == '.') && node.dotRank < bestRank {
			bestRank = node.dotRank
		}
	}

	if bestRank < len(idx.items) {
		item := idx.items[bestRank]
		return item.value, item.pattern, true
	}
	return zero, "", false
}

func layerRank(l RuleLayer) int {
	switch l {
	case LayerBuiltin:
		return 1
	case LayerUpstream:
		return 2
	case LayerCustom:
		return 3
	case LayerExcluded:
		return 4
	default:
		return 0
	}
}

func lookupUninitializedMap[T any](m map[string]T, norm, raw string) (T, bool) {
	var zero T
	if m == nil {
		return zero, false
	}
	if norm != "" {
		if v, ok := m[norm]; ok {
			return v, true
		}
	}
	if v, ok := m[raw]; ok {
		return v, true
	}
	return zero, false
}

func lookupLayer(m map[string]RuleLayer, pattern string) RuleLayer {
	if m != nil {
		if l, ok := m[pattern]; ok {
			return l
		}
	}
	return LayerBuiltin
}

// Inspect evaluates a host against all rule maps and returns the matched values,
// matching patterns, and winning layer provenance.
func (r *Rules) Inspect(host string) MatchResult {
	res := MatchResult{Host: host}
	if r == nil {
		return res
	}
	norm := normalizeHost(host)
	r.mu.RLock()
	defer r.mu.RUnlock()

	if norm == "" {
		return res
	}

	if r.initialized && r.hasExcludes {
		if _, pat, ok := r.excludeIdx.lookupWithPattern(norm); ok {
			res.Excluded = true
			res.ExcludePattern = pat
			res.WinningLayer = LayerExcluded
			return res
		}
	} else if !r.initialized {
		for _, p := range r.Exclude {
			if MatchHost(p, norm) {
				res.Excluded = true
				res.ExcludePattern = normalizeHost(p)
				res.WinningLayer = LayerExcluded
				return res
			}
		}
	}

	if !r.initialized {
		if ip, ok := lookupUninitializedMap(r.Hosts, norm, host); ok {
			res.IP = FieldMatch[string]{Value: ip, Matched: true, Pattern: norm, Layer: LayerBuiltin}
			res.WinningLayer = LayerBuiltin
		}
		if sni, ok := lookupUninitializedMap(r.AlterHostname, norm, host); ok {
			res.SNI = FieldMatch[string]{Value: sni, Matched: true, Pattern: norm, Layer: LayerBuiltin}
			res.WinningLayer = LayerBuiltin
		}
		if rawPol, ok := lookupUninitializedMap(r.CertVerify, norm, host); ok {
			pol, _ := ParseCertPolicy(rawPol)
			res.CertVerify = FieldMatch[CertPolicy]{Value: pol, Matched: true, Pattern: norm, Layer: LayerBuiltin}
			res.WinningLayer = LayerBuiltin
		}
		if ign, ok := lookupUninitializedMap(r.IgnoreExpiry, norm, host); ok {
			res.IgnoreExpiry = FieldMatch[bool]{Value: ign, Matched: true, Pattern: norm, Layer: LayerBuiltin}
			res.WinningLayer = LayerBuiltin
		}
		return res
	}

	if ip, pat, ok := r.hostsIdx.lookupWithPattern(norm); ok {
		layer := lookupLayer(r.hostsLayers, pat)
		res.IP = FieldMatch[string]{Value: ip, Matched: true, Pattern: pat, Layer: layer}
		if layerRank(layer) > layerRank(res.WinningLayer) {
			res.WinningLayer = layer
		}
	}
	if sni, pat, ok := r.alterIdx.lookupWithPattern(norm); ok {
		layer := lookupLayer(r.alterLayers, pat)
		res.SNI = FieldMatch[string]{Value: sni, Matched: true, Pattern: pat, Layer: layer}
		if layerRank(layer) > layerRank(res.WinningLayer) {
			res.WinningLayer = layer
		}
	}
	if pol, pat, ok := r.certIdx.lookupWithPattern(norm); ok {
		layer := lookupLayer(r.certLayers, pat)
		res.CertVerify = FieldMatch[CertPolicy]{Value: pol, Matched: true, Pattern: pat, Layer: layer}
		if layerRank(layer) > layerRank(res.WinningLayer) {
			res.WinningLayer = layer
		}
	}
	if ign, pat, ok := r.ignoreIdx.lookupWithPattern(norm); ok {
		layer := lookupLayer(r.ignoreLayers, pat)
		res.IgnoreExpiry = FieldMatch[bool]{Value: ign, Matched: true, Pattern: pat, Layer: layer}
		if layerRank(layer) > layerRank(res.WinningLayer) {
			res.WinningLayer = layer
		}
	}

	return res
}
